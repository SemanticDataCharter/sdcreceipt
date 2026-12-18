#
# Copyright (c) 2025, Axius SDC, Inc.
# Licensed under the Apache License, Version 2.0.
#
"""
Command line interface.

    sdcreceipt verify  receipt.json --issuer-keys issuer.json --party-keys party.json [--chain DIR]
    sdcreceipt init    --key-id https://vendor.example/.well-known/vsl-key.json
    sdcreceipt settle  payload.xml --party <id> --party <id>
    sdcreceipt trigger receipt.json --key party.pem --key-id <id>

`settle` asks an issuer for a Receipt and is the only verb needing an account.
It prompts for anything it needs and was not given, because two of its fields
are not guessable: the condition is hashed and never stored, and the states
come from a workflow defined in a schema the issuer holds. It exits 2 on a
refused transition, which is recoverable, and 1 on a failure, which is not.

`verify` exits 0 only if every check passed, so it composes in a shell without
anyone having to parse the output.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sdcreceipt import __version__
from sdcreceipt.party import (
    PartyError,
    generate_key,
    strict_json_loads,
    key_document,
    load_key_set_file,
    load_private_key,
    publication_path,
    sign_trigger,
    write_private_key,
)
from sdcreceipt.issue import (
    DEFAULT_ENDPOINT,
    SettleError,
    open_without_redirects,
    SettleRejected,
    check_endpoint,
    check_idempotency_key,
    new_idempotency_key,
    payload_current_state,
    settle,
    split_response,
)
from sdcreceipt.party import KeySet
from sdcreceipt.verify import verify, verify_chain


def _load_json(path: Path, what: str) -> dict:
    try:
        return strict_json_loads(path.read_text())
    except FileNotFoundError:
        raise SystemExit(f"error: no {what} at {path}")
    except ValueError as exc:  # JSONDecodeError, a duplicate key, or too deep
        raise SystemExit(f"error: {path} is not valid JSON: {exc}")


def _load_receipt(path: Path) -> dict:
    """
    The Receipt at ``path``, whether the file is the bare Receipt or an issuer's
    answer that carries it under ``receipt``.

    ★ The issuer's ``/receipt/{id}`` endpoint answers with a status envelope
    (``receipt``, ``status``, ``decision``, ``parties``, ``triggered``,
    ``awaiting``) and ``settle`` answers with another (``receipt``,
    ``governance``, ``verification``, ``wallet``). A reader who downloads either
    and runs ``verify`` on it should not be told ``Receipt version None``; the
    Receipt is the signed document inside, and that is what is verified.
    """
    doc = _load_json(path, "receipt")
    receipt, meta = split_response(doc)
    if meta:
        print(f"read the Receipt out of the issuer's response ({', '.join(sorted(meta))})", file=sys.stderr)
    return receipt


#: Printed when `--keys` is used. Since 4.3.3 the verifier, not the Receipt, says which document is whose.
KEYS_REFUSED = (
    "error: --keys is no longer accepted. Say which document is whose:\n"
    "  --issuer-keys FILE   the issuer's published key document (its signatures)\n"
    "  --party-keys FILE    each party's published key document (their triggers); repeat per party\n"
    "Before 4.3.3 every --keys document was pooled and the Receipt decided which keys counted as the "
    "issuer's, so a party's own document could supply an 'issuer' key (GHSA-gwhr-82j5-883w)."
)


def _key_documents(paths, role: str) -> KeySet:
    """Every key document given for one role, refusing a key_id that two of them claim."""
    keys = KeySet()
    for path in paths or []:
        try:
            keys.add_document(load_key_set_file(Path(path)), f"{role} document {path}")
        except PartyError as exc:
            raise SystemExit(f"error: {exc}")
    return keys


def cmd_verify(args) -> int:
    if args.keys:
        print(KEYS_REFUSED, file=sys.stderr)
        return 2
    if not args.issuer_keys:
        # ★ Without the issuer's document no signature can be checked, so the
        # run could only end NOT VERIFIED. Say so as a usage error, like --keys,
        # rather than letting it look like a verdict about the Receipt (Lee,
        # 4.3.3 review, F-17).
        print(
            "error: --issuer-keys FILE is required: the issuer's published key document "
            "(SDCStudio's is https://sdcstudio.axius-sdc.com/.well-known/sdcstudio-signing-keys.json). "
            "Never take a key from a location inside the Receipt.",
            file=sys.stderr,
        )
        return 2
    chain_files = None
    if getattr(args, "chain", None):
        chain_files = _chain_files(Path(args.chain))
        if chain_files is None:
            print(
                f"error: --chain {args.chain} is neither a directory nor a file. Give the folder "
                "of earlier Receipts you hold, or one Receipt.",
                file=sys.stderr,
            )
            return 2
    receipt = _load_receipt(Path(args.receipt))

    # ★ The roles come from the command line, never from the Receipt. Before
    # 4.3.3 every document was pooled and whichever key ids the Receipt's
    # own `signatures` named were treated as the issuer's, so a party that
    # added a key to its own published document could sign as the issuer
    # and reach VERIFIED (Lee, 4.3.x review, F-01). The library and the MCP
    # tool always took the two sets apart; the CLI now does too.
    issuer_keys = _key_documents(args.issuer_keys, "issuer")
    party_keys = _key_documents(args.party_keys, "party")
    both = sorted(set(issuer_keys) & set(party_keys))
    if both:
        raise SystemExit(
            f"error: key_id {both[0]!r} appears in both an issuer and a party document. "
            "One key has one role; refusing to guess which."
        )
    if not party_keys:
        party_keys = None

    schema = _load_json(Path(args.schema), "schema") if args.schema else None
    governance = (
        _load_json(Path(args.governance), "governance receipt")
        if args.governance
        else None
    )
    payload = Path(args.payload).read_bytes() if args.payload else None

    evidence = dict(
        issuer_keys=issuer_keys,
        party_keys=party_keys,
        schema=schema,
        governance_receipt=governance,
        payload=payload,
    )
    if chain_files is None:
        result = verify(receipt, **evidence)
    else:
        # ★ Earlier Receipts are parameters, like keys: read from what the
        # operator holds, never fetched from the issuer or from anywhere a
        # Receipt names.
        held = [_load_json(path, "receipt") for path in chain_files]
        held = [split_response(doc)[0] if isinstance(doc, dict) else doc for doc in held]
        held = [doc for doc, path in zip(held, chain_files) if path.resolve() != Path(args.receipt).resolve()]
        result = verify_chain(receipt, held=held, **evidence)

    print(result)
    _print_not_checked(receipt, args)
    if result.ok:
        print("\nVERIFIED")
        return 0

    print(f"\nNOT VERIFIED - {len(result.failures)} check(s) failed")
    return 1


def _chain_files(path: Path) -> list[Path] | None:
    """The Receipt files ``--chain`` names: every ``*.json`` in a directory, or the one file. None if neither."""
    if path.is_dir():
        return sorted(p for p in path.glob("*.json") if p.is_file())
    if path.is_file():
        return [path]
    return None


def _print_not_checked(receipt, args) -> None:
    """
    Say what VERIFIED does not cover, so nobody reads it as more than it is.

    ★ Lee's 4.3.x review (F-03, F-11, F-12, F-13): trigger timestamps are not
    signed, and the Receipt's own record of the payload's validation is
    signed but was never shown. Since 4.4.0 key windows are compared with the
    Receipt's time and ``--chain`` follows ``previous_hash``; what remains is
    a party key's ``not_before``, and the chain when ``--chain`` is not given.
    None of these changes the exit code; each is a limit a reader should see.
    """
    if not isinstance(receipt, dict):
        return
    notes = [
        "trigger timestamps are not signed; they are advisory",
        "a party key's not_before is not judged: trigger timestamps are not signed, so nothing "
        "says how late a trigger came",
    ]
    if receipt.get("previous_hash"):
        if getattr(args, "chain", None):
            notes.append("governance and payload evidence apply to this Receipt only, not to the earlier Receipts in the chain")
        else:
            notes.append("previous_hash is not followed; the earlier Receipts in the chain were not checked (--chain)")
    if not args.governance:
        notes.append("no governance Receipt given, so the verdict's binding was not checked (--governance)")
    if not args.payload:
        notes.append("no payload given, so payload_hash was not checked (--payload)")
    validation = receipt.get("validation")
    if isinstance(validation, dict) and "valid" in validation:
        injected = validation.get("ev_injections") or []
        state = "valid" if validation.get("valid") else "not valid as received"
        if validation.get("recovered") and injected:
            state += f"; {len(injected)} value(s) recorded as Exceptional Values"
        notes.append(f"the issuer recorded the payload as {state} (signed, reported here, not judged)")
    print("\nNot covered by this result:")
    for note in notes:
        print(f"  NOTE  {note}")


def cmd_init(args) -> int:
    key_id = args.key_id
    try:
        publish_at = publication_path(key_id)
    except PartyError as exc:
        raise SystemExit(f"error: {exc}")

    key = generate_key()
    private_path = Path(args.out)
    document_path = private_path.with_name(private_path.stem + "-key-document.json")

    try:
        write_private_key(key, private_path)
    except PartyError as exc:
        raise SystemExit(f"error: {exc}")

    document_path.write_text(json.dumps(key_document(key, key_id), indent=2) + "\n")

    print(f"private key      {private_path}  (mode 0600 from the first byte, keep it)")
    print(f"key document     {document_path}")
    print()
    print("Publish the key document so it is reachable, unauthenticated, at:")
    print(f"  {publish_at}")
    print()
    print(
        "Until it is reachable there, a verifier cannot resolve your triggers.\n"
        "Give the issuer this key_id when the settlement is created:\n"
        f"  {key_id}"
    )
    return 0


def cmd_trigger(args) -> int:
    if not args.issuer_keys:
        print(
            "error: --issuer-keys FILE is required: the issuer's published key document "
            "(SDCStudio's is https://sdcstudio.axius-sdc.com/.well-known/sdcstudio-signing-keys.json). "
            "The Receipt is checked against it before your trigger is signed.",
            file=sys.stderr,
        )
        return 2
    receipt = _load_receipt(Path(args.receipt))
    issuer_keys = _key_documents(args.issuer_keys, "issuer")

    try:
        key = load_private_key(Path(args.key))
        trigger = sign_trigger(key, receipt, args.key_id, issuer_keys=issuer_keys)
    except PartyError as exc:
        raise SystemExit(f"error: {exc}")

    body = json.dumps(trigger, indent=2)

    if not args.submit:
        # Default: print and stop. Signing is inert and pipeable; submitting
        # is a side effect and should be asked for.
        print(body)
        print(
            "\n# Not submitted. Send it with --submit <url>, or pipe this to "
            "whatever you use.",
            file=sys.stderr,
        )
        return 0

    try:
        check_endpoint(args.submit, what="--submit URL")
    except SettleError as exc:
        raise SystemExit(f"error: {exc}")

    import urllib.error
    import urllib.request

    request = urllib.request.Request(
        args.submit,
        data=body.encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with open_without_redirects(request, timeout=30) as response:
            print(response.read().decode("utf-8"))
        return 0
    except SettleError as exc:  # a redirect, refused (F-14)
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except urllib.error.HTTPError as exc:
        print(f"error: {exc.code} from {args.submit}", file=sys.stderr)
        print(exc.read().decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"error: could not reach {args.submit}: {exc.reason}", file=sys.stderr)
        return 1


def _ask(prompt: str, *, default: str = "") -> str:
    """
    Ask for one value, or explain why we cannot.

    ★ Only when someone is there to answer. Prompting from a script or a CI
    job hangs forever on a read that will never come, which looks like a
    network stall and is the worst way to learn a flag was missing.
    """
    if not sys.stdin.isatty():
        raise SystemExit(
            f"error: missing --{prompt.split()[0].strip(':').replace('_', '-')} "
            "and stdin is not a terminal, so there is nobody to ask. "
            "Pass it as a flag."
        )
    shown = f"{prompt} [{default}] " if default else f"{prompt} "
    try:
        answer = input(shown).strip()
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("\ncancelled")
    return answer or default


def _ask_secret(prompt: str) -> str:
    """Like `_ask`, for a value that must not appear on the terminal."""
    if not sys.stdin.isatty():
        raise SystemExit(
            "error: missing --token, SDCRECEIPT_TOKEN is unset, and stdin is "
            "not a terminal, so there is nobody to ask. Set the variable."
        )
    import getpass

    try:
        return getpass.getpass(f"{prompt} ").strip()
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("\ncancelled")


def cmd_settle(args) -> int:
    payload_path = Path(args.payload)
    try:
        payload = payload_path.read_text()
    except FileNotFoundError:
        raise SystemExit(f"error: no payload at {payload_path}")

    token = args.token
    if not token:
        import os

        token = os.environ.get("SDCRECEIPT_TOKEN", "")
    if not token:
        # Asked for without echo. Until 4.2.2 this went through `input()`,
        # which prints the token to the terminal as it is typed and leaves it
        # in scrollback (Lee, F-06). The environment variable is the better
        # habit and is named in the prompt.
        token = _ask_secret("API token (or set SDCRECEIPT_TOKEN):")
    if not token:
        raise SystemExit("error: issuing needs a token. Everything else here does not.")

    try:
        check_endpoint(args.endpoint)
    except SettleError as exc:
        raise SystemExit(f"error: {exc}")

    # ★ The payload's own <current-state> is the default, because the issuer
    # treats it as authoritative. Until 4.2.3 an omitted flag was a blind
    # prompt, and the natural answer (Enter) sent an empty state.
    declared = payload_current_state(payload)
    current_state = args.current_state
    if current_state and declared and current_state != declared:
        print(
            f"warning: --current-state {current_state!r} differs from the payload's "
            f"<current-state> {declared!r}; the issuer treats the payload as authoritative.",
            file=sys.stderr,
        )
    if not current_state and declared:
        current_state = declared
        print(f"current_state: {declared} (from the payload's <current-state>)", file=sys.stderr)
    if not current_state:
        current_state = _ask("current_state:")
    target_state = args.target_state or _ask("target_state:")

    if args.condition:
        try:
            condition = json.loads(args.condition)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"error: --condition is not valid JSON: {exc}")
    elif args.condition_file:
        condition = _load_json(Path(args.condition_file), "condition")
    else:
        print(
            "\nThe release condition is hashed by the issuer and never stored, "
            "so it can hold\nterms neither party wants published. Give it as "
            'JSON, e.g. {"on": "goods received"}.',
            file=sys.stderr,
        )
        raw = _ask("condition:")
        try:
            condition = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"error: that is not valid JSON: {exc}")
    if not isinstance(condition, dict):
        raise SystemExit("error: the condition must be a JSON object.")

    parties = list(args.party or [])
    if len(set(parties)) < 2:
        print(
            "\nA settlement needs at least two parties. Each is a key_id URI "
            "that party\ncontrols (https://... or did:web:...), which is what "
            "lets a verifier check\ntheir signature without asking the issuer.",
            file=sys.stderr,
        )
        while len(set(parties)) < 2:
            nth = "first" if not parties else "next"
            value = _ask(f"{nth} party key_id:")
            if value:
                parties.append(value)

    # One key per invocation, reused by every retry inside settle(). Given with
    # --idempotency-key, a rerun of the same command returns the first response.
    try:
        idempotency_key = (
            check_idempotency_key(args.idempotency_key) if args.idempotency_key else new_idempotency_key()
        )
    except SettleError as exc:
        raise SystemExit(f"error: {exc}")

    try:
        receipt = settle(
            payload,
            endpoint=args.endpoint,
            token=token,
            current_state=current_state,
            target_state=target_state,
            condition=condition,
            parties=parties,
            previous_receipt_id=args.previous or "",
            idempotency_key=idempotency_key,
            approval_id=getattr(args, "approval_id", None) or "",
        )
    except SettleRejected as exc:
        # ★ The whole reason the issuer returns this shape. Printing the status
        # code and stopping would throw away the only answer to "then what
        # should I have said?"
        print(exc.explain(), file=sys.stderr)
        return 2
    except SettleError as exc:
        raise SystemExit(f"error: {exc}")

    # ★ The issuer answers with an envelope; the Receipt is the artifact.
    # `--out` (and stdout) carry the Receipt, so `verify` and `trigger` accept
    # the file as written. `--response` keeps the whole envelope for the record.
    response = receipt
    receipt, meta = split_response(response)
    if args.response:
        Path(args.response).write_text(json.dumps(response, indent=2))
    body = json.dumps(receipt, indent=2)
    if args.out:
        Path(args.out).write_text(body)
        print(f"receipt {receipt.get('receipt_id', '')} -> {args.out}", file=sys.stderr)
    else:
        print(body)

    governance = meta.get("governance") or {}
    decision = governance.get("decision") or (receipt.get("governance") or {}).get("decision")
    if decision:
        print(f"governance: {decision}", file=sys.stderr)
    if decision == "DENY":
        # Issued and signed, but it records a refusal: nobody can trigger it.
        # Said on stderr so a script reading stdout still gets the Receipt.
        print(
            "The issuer refused this transition. The Receipt records the refusal "
            "and accepts no triggers.",
            file=sys.stderr,
        )
        allowed = [t.get("target_symbol") for t in governance.get("allowed_transitions") or [] if isinstance(t, dict)]
        if allowed:
            print(f"From {governance.get('current_state')!r} you can go to: {', '.join(allowed)}", file=sys.stderr)
        for path in governance.get("workflow") or []:
            if isinstance(path, dict):
                print(f"  {path.get('path', '(unnamed)')}: {' -> '.join(map(str, path.get('states') or []))}", file=sys.stderr)
    wallet = meta.get("wallet") or {}
    if wallet.get("charged") is not None:
        print(f"charged {wallet.get('charged')}, balance {wallet.get('balance')}", file=sys.stderr)
    elif wallet.get("charged_credits") is not None:
        # The run-time API's answer (a run key) gives credits.
        print(
            f"charged {wallet.get('charged_credits')} credits, balance {wallet.get('balance_credits')} credits",
            file=sys.stderr,
        )
    return 0


def cmd_condition(args) -> int:
    """Project a Settlement Condition record and print its condition_hash (sdcreceipt.condition)."""
    from sdcreceipt.condition import ConditionError, condition_hash, project

    try:
        with open(args.record, "rb") as f:
            data = f.read()
        digest, canon = condition_hash(data, args.cluster)
    except (OSError, ConditionError) as e:
        print(f"sdcreceipt: {e}", file=sys.stderr)
        return 2
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(project(data, args.cluster), f, ensure_ascii=False, indent=2)
            f.write("\n")
    if args.canonical:
        sys.stdout.write(canon.decode("utf-8") + "\n")
    print(digest)
    print(
        "Hash only a record that validates against its published model (sdcvalidator); "
        "this command does not validate it. Settle with the projection as the condition "
        "(--out FILE, then settle --condition-file FILE) and the issuer derives the same hash.",
        file=sys.stderr,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sdcreceipt",
        description="Verify and settle VSL Settlement Receipts.",
    )
    parser.add_argument("--version", action="version", version=f"sdcreceipt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("verify", help="verify a Receipt (no network, no account)")
    p.add_argument("receipt")
    p.add_argument(
        "--issuer-keys",
        dest="issuer_keys",
        action="append",
        metavar="FILE",
        help="the issuer's published key document (JSON); checks the issuer signatures",
    )
    p.add_argument(
        "--party-keys",
        dest="party_keys",
        action="append",
        metavar="FILE",
        help="a party's published key document (JSON); repeat for each party; checks the triggers",
    )
    p.add_argument("--keys", action="append", metavar="FILE", help=argparse.SUPPRESS)
    p.add_argument("--schema", help="the published JSON Schema")
    p.add_argument("--governance", help="the governance Receipt, if held")
    p.add_argument("--payload", help="the payload, if held")
    p.add_argument(
        "--chain",
        metavar="DIR",
        help="earlier Receipts held (a directory of *.json, or one file); follows previous_hash "
        "back to the head and verifies every Receipt on the way",
    )
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("init", help="generate a keypair and the document to publish")
    p.add_argument("--key-id", required=True, help="https:// URL or did:web: identifier")
    p.add_argument("--out", default="vsl-party.pem", help="private key path")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser(
        "settle",
        help="ask an issuer for a Receipt (the one verb that needs an account)",
    )
    p.add_argument("payload", help="the SDC4 XML instance to settle")
    p.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="issuer settle URL")
    p.add_argument("--token", help="API token; or set SDCRECEIPT_TOKEN")
    p.add_argument(
        "--current-state",
        dest="current_state",
        help="defaults to the payload's <current-state>",
    )
    p.add_argument("--target-state", dest="target_state")
    p.add_argument("--condition", help='release condition as JSON, e.g. \'{"on":"goods received"}\'')
    p.add_argument("--condition-file", dest="condition_file", help="the condition, from a file")
    p.add_argument("--party", action="append", help="a party key_id; give it twice or more")
    p.add_argument("--previous", help="receipt_id to chain onto")
    p.add_argument(
        "--idempotency-key",
        dest="idempotency_key",
        help="sent as Idempotency-Key; a repeated request with the same key returns the first "
        "response (default: a new key for this run)",
    )
    p.add_argument(
        "--approval-id",
        dest="approval_id",
        help="after the person approved a settle that waited for approval: the approval id it gave "
        "(run with the same --idempotency-key)",
    )
    p.add_argument("--out", help="write the Receipt here instead of stdout")
    p.add_argument(
        "--response",
        help="also write the issuer's whole response (governance, wallet) here",
    )
    p.set_defaults(func=cmd_settle)

    p = sub.add_parser("trigger", help="sign a trigger for a settlement")
    p.add_argument("receipt")
    p.add_argument("--key", required=True, help="your private key")
    p.add_argument("--key-id", required=True, help="your key_id, as listed on the settlement")
    p.add_argument(
        "--issuer-keys",
        dest="issuer_keys",
        action="append",
        metavar="FILE",
        help="the issuer's published key document (JSON); the Receipt must verify against it before signing",
    )
    p.add_argument("--submit", metavar="URL", help="POST it rather than printing it")
    p.set_defaults(func=cmd_trigger)

    p = sub.add_parser(
        "condition",
        help="project a Settlement Condition record (XML) and print its condition_hash",
    )
    p.add_argument("record", help="the Settlement Condition governed record, as XML")
    p.add_argument("--cluster", required=True, metavar="CT_ID", help="the Settlement Condition cluster's ct_id in the model")
    p.add_argument("--out", help="write the projection (JSON) here, to settle with as --condition-file")
    p.add_argument("--canonical", action="store_true", help="also print the RFC 8785 bytes that are hashed")
    p.set_defaults(func=cmd_condition)

    # ★ The MCP registry launches the package by its bare name (`uvx sdcreceipt`), which is this CLI, so the
    # registry entry passes `mcp` as its one positional argument and lands here. Everything after `mcp` goes to the
    # server's own parser (--key, --key-id, --endpoint, --token), exactly as `sdcreceipt-mcp` takes it.
    p = sub.add_parser("mcp", help="run the MCP stdio server (same arguments as sdcreceipt-mcp)")
    p.set_defaults(func=cmd_mcp)

    return parser


def cmd_mcp(args) -> int:
    # Reached only for a bare `sdcreceipt mcp`; `main()` hands any further arguments straight to the server's parser
    # before this parser sees them, since argparse would otherwise reject the server's options as unknown.
    from sdcreceipt.mcp_server import main as mcp_main

    mcp_main([])
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:]) if argv is None else list(argv)
    if argv[:1] == ["mcp"]:
        # ★ The registry launches `sdcreceipt mcp [server options]`; the server owns those options.
        from sdcreceipt.mcp_server import main as mcp_main

        mcp_main(argv[1:])
        return 0
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
