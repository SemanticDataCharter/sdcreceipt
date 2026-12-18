#
# Copyright (c) 2025, Axius SDC, Inc.
# Licensed under the Apache License, Version 2.0.
#
"""
MCP stdio server for `sdcreceipt`.

`sdcvalidator` and `sdcgovernance` are both registered MCP servers, so an agent
can already validate an instance and evaluate governance over it. It could not
settle, which left the chain one verb short of the thing VSL exists to do. This
closes that gap.

**Three tools, and the two omissions are the design.** The CLI has `verify`,
`init`, `settle` and `trigger`; this exposes `verify_receipt`, `sign_trigger`
and `settle`.

`init` is not exposed because it generates a private key, and a private key
generated inside an agent session has no clear custody story. Key generation
stays a human act at a terminal.

`submit_trigger` is not exposed. It would take a URL from the caller, making it
the one tool that could be pointed at an arbitrary host with a signature in
hand. The SSRF guards that protect party key resolution live on the VSL server,
not here. A signed trigger is inert and safe to hand back; posting it is a side
effect a human or a queue should own.

★ `settle` **is** exposed, and the difference is where the destination comes
from. Its endpoint is fixed at server start-up, exactly like the key, so the
tool can only ever reach the issuer an operator chose. A caller cannot redirect
it. That is what made it acceptable where `submit_trigger` is not, and it is
the property to preserve if anyone extends this file: **no tool may take a URL
as an argument.**

**The signing key is configured at server start, never passed per call.** The
CLI takes `--key party.pem` on each invocation, which is right for a terminal
and wrong here: a key path arriving in tool arguments means the key travels
through the conversation and whatever records it. Binding the key to the server
process at launch keeps it out of the transcript, and means an operator decides
once which identity this server can sign as.

★ **The identity is bound at start-up too, not only the key material.** Until
4.2.1 `sign_trigger` took an optional `key_id` argument that overrode
`--key-id`, so a caller could choose which listed party this server signed as
while the key stayed server-side. The key never travelled; the asserted
identity did, which is the same defect one level up. `key_id` is no longer an
input: a caller may not select the identity, and passing a different one is
refused rather than quietly honoured.

Reuse, do not reimplement: every tool calls the same functions the CLI calls. If
the two interfaces ever produce different bytes for one Receipt, the product is
broken.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from sdcreceipt import __version__
from sdcreceipt.party import (
    KeySet,
    PartyError,
    load_key_set,
    load_private_key,
    sign_trigger,
    strict_json_loads,
)
from sdcreceipt.issue import (
    ApprovalRequired,
    SettleError,
    SettleRejected,
    check_idempotency_key,
    new_idempotency_key,
    settle as _settle,
    split_response,
)
from sdcreceipt.quote import error_text, with_notice
from sdcreceipt.verify import CHAIN_CEILING, verify, verify_chain

JSONRPC_VERSION = "2.0"

#: Newest revision this server implements. `initialize` negotiates rather than
#: asserting, so a client on an older supported revision is honoured.
MCP_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-11-25")

SERVER_NAME = "sdcreceipt"
SERVER_VERSION = __version__

#: Set once by `main()`, never from tool arguments. The key never travels
#: through the conversation, and the endpoint cannot be redirected by a caller.
_SIGNING_KEY_PATH: Path | None = None
_SIGNING_KEY_ID: str | None = None
_ISSUER_ENDPOINT: str | None = None
_ISSUER_TOKEN: str | None = None

#: Ceilings on the optional verify_receipt evidence. The schema is a JSON
#: Schema a few KiB long; the payload is one governed record. Anything far
#: larger is refused before it is parsed into a validator or hashed.
SCHEMA_MAX_BYTES = 256 * 1024
PAYLOAD_MAX_BYTES = 16 * 1024 * 1024
#: The issuer's key document(s), given at start-up. sign_trigger checks a
#: Receipt against these before signing, and is offered only when they are set.
_ISSUER_KEYS: KeySet | None = None


TOOLS = [
    {
        "name": "verify_receipt",
        "description": (
            "Verify a VSL Settlement Receipt. Reports every check it runs, "
            "including the ones that passed, rather than stopping at the first "
            "failure. Which checks run depends on the evidence supplied: the "
            "schema check needs `schema`, the payload_hash check needs "
            "`payload`, the trigger check needs `party_keys`, the governance "
            "binding needs `governance_receipt`, and the chain needs `chain`. "
            "Each is optional, and the result names the ones that did not run "
            "(schema_checked, payload_checked, trigger_signatures_checked, "
            "governance_checked, chain_checked), so an unrun check is never "
            "read as a passed one. Requires no network and no account: the "
            "issuer key document is supplied by the caller. Use this to decide "
            "whether a Receipt you were sent is trustworthy before acting on it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {
                    "type": "object",
                    "description": "The Settlement Receipt document to verify.",
                },
                "issuer_keys": {
                    "type": "object",
                    "description": (
                        "The issuer's published key document, as JSON. Either "
                        "the key-set shape with a `keys` array, or a did:web "
                        "DID document."
                    ),
                },
                "party_keys": {
                    "type": ["object", "array"],
                    "items": {"type": "object"},
                    "description": (
                        "Optional. A party key document, or an array of them (one per "
                        "party; links in one chain can have different parties), to "
                        "verify triggers. A key_id two documents claim is refused. "
                        "Omitting it skips the trigger check, which is honest "
                        "when the keys are not held; the result says so."
                    ),
                },
                "governance_receipt": {
                    "type": "object",
                    "description": "Optional. The governance Receipt, if held.",
                },
                "schema": {
                    "type": "object",
                    "description": (
                        "Optional. The published Settlement Receipt JSON Schema for "
                        "the Receipt's version (settlement-receipt-<version>.schema.json), "
                        "as JSON. When given, the Receipt's shape is checked against it "
                        "first, as the CLI's --schema does. Use the published schema from a "
                        "source you trust, never one that came with the Receipt or from its "
                        "sender: a loose schema such as {} passes this check, so the check is "
                        "only as good as where the schema came from. Never fetched: references "
                        f"are not resolved over the network. At most {SCHEMA_MAX_BYTES // 1024} KiB."
                    ),
                },
                "payload": {
                    "type": "string",
                    "description": (
                        "Optional. The payload the Receipt settled (the SDC4 XML "
                        "instance), as text. It is hashed as its UTF-8 bytes, exactly "
                        "as given, and compared with payload_hash, as the CLI's "
                        "--payload does with the file's bytes. Pass the text unchanged: "
                        "a re-indented or re-encoded copy hashes differently. A payload "
                        "that is not UTF-8 cannot be passed this way; use the CLI. "
                        f"At most {PAYLOAD_MAX_BYTES // (1024 * 1024)} MiB."
                    ),
                },
                "chain": {
                    "type": "array",
                    "items": {"type": "object"},
                    "maxItems": CHAIN_CEILING,
                    "description": (
                        "Optional. Earlier Receipts you hold. When given, previous_hash "
                        "is followed back to the head and every Receipt on the way runs "
                        "the full procedure; an empty array is still a chain, with "
                        "nothing held. Never fetched: only what you pass is used."
                    ),
                },
            },
            "required": ["receipt", "issuer_keys"],
        },
    },
    {
        "name": "sign_trigger",
        "description": (
            "Sign a trigger for a settlement, as the single identity this "
            "server was started with. The Receipt is first checked against the "
            "issuer's key document given at start-up: one that does not verify, "
            "or whose decision is DENY, is refused. Signs {condition_hash, receipt_id}, "
            "which is fixed before either party signs, so parties can sign "
            "alone and in any order while the signature cannot be replayed "
            "into another settlement. The identity is not selectable per call: "
            "it is whichever --key-id the operator configured, and it must be "
            "one of the Receipt's listed parties. Returns the signed trigger "
            "WITHOUT submitting it: submission is not exposed here. Hand the "
            "result to whoever owns it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {
                    "type": "object",
                    "description": "The Receipt whose settlement is being triggered.",
                },
            },
            "required": ["receipt"],
            "additionalProperties": False,
        },
    },
    {
        "name": "settle",
        "description": (
            "Ask the configured VSL issuer to validate, govern, attest and sign "
            "one exchange, returning a Settlement Receipt. This is the one tool "
            "here that needs an account, and it posts only to the endpoint this "
            "server was started with. If the transition is refused, the result "
            "carries the transitions that would have been accepted and the "
            "model's full workflow, so a second attempt can be informed rather "
            "than guessed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload": {
                    "type": "string",
                    "description": "The SDC4 XML instance to settle, as text.",
                },
                "current_state": {
                    "type": "string",
                    "description": "The workflow state the payload is in.",
                },
                "target_state": {
                    "type": "string",
                    "description": "The state being transitioned to.",
                },
                "condition": {
                    "type": "object",
                    "description": (
                        "The release condition. The issuer hashes it and never "
                        "stores it, so it may hold terms neither party wants "
                        "published."
                    ),
                },
                "parties": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 2,
                    "description": (
                        "At least two key_id URIs, each controlled by its party "
                        "(https://... or did:web:...). That control is what lets "
                        "a verifier check a signature without asking the issuer."
                    ),
                },
                "previous_receipt_id": {
                    "type": "string",
                    "description": "Optional. Chain onto an earlier settlement.",
                },
                "idempotency_key": {
                    "type": "string",
                    "description": (
                        "Optional, 1 to 255 printable ASCII characters. Sent as the "
                        "Idempotency-Key header: a repeated request with the same key "
                        "returns the first response. Supply your own so a retry of "
                        "this call can reuse it; generated when omitted, and returned "
                        "in the result and in any error after the retries run out."
                    ),
                },
                "approval_id": {
                    "type": "string",
                    "description": (
                        "Optional. Only after a settle answered approval_required and the "
                        "person said they approved it: the approval_id it gave. Send it with "
                        "the same arguments and the same idempotency_key; it spends once."
                    ),
                },
            },
            "required": ["payload", "current_state", "target_state", "condition", "parties"],
        },
    },
    {
        "name": "condition_hash",
        "description": (
            "Project a Settlement Condition record (a governed record, as XML) to sdc-settlement-condition/1 and "
            "return the projection, its RFC 8785 bytes and condition_hash. Local: no network. Does not validate the "
            "record; validate it against its published model first. Settle with the projection as the condition and "
            "the issuer derives the same hash."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "record": {"type": "string", "description": "The Settlement Condition governed record, as XML."},
                "cluster": {"type": "string", "description": "The Settlement Condition cluster's ct_id in the model."},
            },
            "required": ["record", "cluster"],
        },
    },
]


def _require_object(args: dict[str, Any], name: str, *, optional: bool = False) -> Any:
    """
    A tool argument that must be a JSON object, checked before anything runs.

    ★ Tool arguments are attacker-reachable input. In 4.2.1 a string where an
    object was expected reached `verify()` and surfaced as a Python exception
    text (Lee, F-03); the shape is checked here so the answer is a sentence
    about the argument, and `verify()` checks the Receipt's own shape again.
    """
    value = args.get(name)
    if value is None and optional:
        return None
    if not isinstance(value, dict):
        raise PartyError(f"`{name}` must be a JSON object.")
    return value


def _handle_verify_receipt(args: dict[str, Any]) -> Any:
    if not isinstance(args, dict):
        raise PartyError("arguments must be a JSON object.")
    receipt, _meta = split_response(_require_object(args, "receipt"))   # a bare Receipt or the issuer's envelope around one
    issuer_keys = load_key_set(_require_object(args, "issuer_keys"))

    party_keys = _party_keys(args.get("party_keys"))
    both = sorted(set(issuer_keys) & set(party_keys or {}))
    if both:
        raise PartyError(
            f"key_id {both[0]!r} appears in both the issuer and a party document. "
            "One key has one role; refusing to guess which."
        )

    governance_receipt = _require_object(args, "governance_receipt", optional=True)
    schema = _schema(args)
    payload = _payload(args)
    evidence = dict(
        issuer_keys=issuer_keys,
        party_keys=party_keys,
        governance_receipt=governance_receipt,
        schema=schema,
        payload=payload,
    )
    chain = _chain(args)
    if chain is None:
        result = verify(receipt, **evidence)
    else:
        result = verify_chain(receipt, held=chain, **evidence)

    return {
        "verified": result.ok,
        "checks": [
            {"name": c.name, "passed": c.passed, "detail": c.detail}
            for c in result.checks
        ],
        "failures": [c.name for c in result.failures],
        # Named so a reader cannot mistake an unrun check for a passed one.
        "trigger_signatures_checked": party_keys is not None,
        "schema_checked": schema is not None,
        "payload_checked": payload is not None,
        "governance_checked": governance_receipt is not None,
        "chain_checked": chain is not None,
    }


def _schema(args: dict[str, Any]) -> dict[str, Any] | None:
    """
    The published Receipt JSON Schema, or None when none was given.

    ★ Checked here as an argument before ``verify()`` builds a validator from
    it: a schema that is not a valid JSON Schema is the caller's mistake and
    gets a sentence, not an exception from inside the validator. jsonschema's
    ``referencing`` does not retrieve remote references, so a ``$ref`` to a
    URL cannot make this tool reach the network.
    """
    schema = _require_object(args, "schema", optional=True)
    if schema is None:
        return None
    size = len(json.dumps(schema, ensure_ascii=False).encode("utf-8"))
    if size > SCHEMA_MAX_BYTES:
        raise PartyError(f"`schema` is {size} bytes; at most {SCHEMA_MAX_BYTES} are read.")
    try:
        import jsonschema
    except ImportError:
        return schema  # verify() records the schema check as failed and says why
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.exceptions.SchemaError as exc:
        raise PartyError(f"`schema` is not a valid JSON Schema: {exc.message}") from None
    return schema


def _payload(args: dict[str, Any]) -> bytes | None:
    """
    The payload as the bytes payload_hash commits to, or None when not given.

    The CLI reads ``--payload`` as raw bytes; a JSON argument can only carry
    text, so the text is taken to be the UTF-8 the payload was written in.
    """
    value = args.get("payload")
    if value is None:
        return None
    if not isinstance(value, str):
        raise PartyError("`payload` must be the payload as a string of text.")
    try:
        data = value.encode("utf-8")
    except UnicodeEncodeError:
        raise PartyError("`payload` is not valid Unicode text (it holds a lone surrogate).") from None
    if len(data) > PAYLOAD_MAX_BYTES:
        raise PartyError(f"`payload` is {len(data)} bytes; at most {PAYLOAD_MAX_BYTES} are read.")
    return data


def _party_keys(value: Any) -> KeySet | None:
    """
    One party key document or an array of them, assembled as the CLI does.

    ★ ``add_document``, never a last-wins merge: a later document must not
    replace a key, or clear a revocation, that an earlier one published
    (Lee, 4.3.x review, F-02).
    """
    if not value:
        return None
    documents = value if isinstance(value, list) else [value]
    keys = KeySet()
    for i, document in enumerate(documents):
        if not isinstance(document, dict):
            raise PartyError("`party_keys` must be a JSON object or an array of objects.")
        keys.add_document(load_key_set(document), f"party document {i}")
    return keys


def _chain(args: dict[str, Any]) -> list[dict[str, Any]] | None:
    """
    The held earlier Receipts, or None when no chain was asked for.

    An empty array is a chain with nothing held, not an absent one, and it
    fails if the Receipt names an earlier Receipt: asked for and not
    established. Each entry may be a bare Receipt or the issuer's response
    around one, as ``receipt`` may.
    """
    if "chain" not in args or args["chain"] is None:
        return None
    chain = args["chain"]
    if not isinstance(chain, list) or not all(isinstance(r, dict) for r in chain):
        raise PartyError("`chain` must be an array of Receipt objects.")
    if len(chain) > CHAIN_CEILING:
        raise PartyError(f"`chain` holds {len(chain)} Receipts; at most {CHAIN_CEILING} are read.")
    return [split_response(r)[0] for r in chain]


def _handle_sign_trigger(args: dict[str, Any]) -> Any:
    if _SIGNING_KEY_PATH is None:
        raise PartyError(
            "This server was started without a signing key, so it can verify "
            "but not sign. Restart it with --key <path> --key-id <uri>."
        )

    if not _ISSUER_KEYS:
        raise PartyError(
            "This server was started without the issuer's key document, so it cannot check a "
            "Receipt before signing and will not sign. Restart it with --issuer-keys <file>."
        )

    key_id = _SIGNING_KEY_ID
    if not key_id:
        raise PartyError(
            "This server has a key but no identity. Restart it with "
            "--key <path> --key-id <uri>."
        )

    # Refused rather than ignored. A caller that believed it chose the signer
    # should be told it did not, and a caller that did not expect to send this
    # at all is worth surfacing: on this surface it is an attempt to select an
    # identity, which is the operator's decision and is made once, at start-up.
    asked = args.get("key_id")
    if asked is not None and asked != key_id:
        raise PartyError(
            f"This server signs as {key_id} and the identity is not selectable "
            f"per call, so it will not sign as {asked}. Start a second server "
            "with --key-id if you hold that party's key."
        )

    try:
        key = load_private_key(_SIGNING_KEY_PATH)
    except PartyError:
        # ★ Without the path. `load_private_key` names the file in its
        # message, which is right at a terminal and wrong here: the path was
        # kept out of tool arguments so it would not travel through the
        # conversation, and an error message is part of the conversation
        # (Lee, F-11).
        raise PartyError(
            "The signing key this server was started with can no longer be "
            "read. The operator should check the server's --key; nothing about "
            "it is available to callers."
        ) from None
    receipt, meta = split_response(_require_object(args, "receipt"))
    # The envelope's own decision is not signed, so it can only add a refusal.
    # The settle response carries it under governance, the /receipt/{id} response at the top.
    governance = meta.get("governance") if isinstance(meta.get("governance"), dict) else {}
    if "DENY" in (governance.get("decision"), meta.get("decision")):
        raise PartyError(
            "Not signing: the issuer's response says the decision is DENY, and a DENY Receipt accepts no triggers."
        )
    trigger = sign_trigger(key, receipt, key_id, issuer_keys=_ISSUER_KEYS)

    return {
        "trigger": trigger,
        "submitted": False,
        "next_step": (
            "Not submitted. This server does not reach the network by design. "
            "POST this to the VSL trigger endpoint yourself, or hand it to "
            "whatever owns submission."
        ),
    }


def _handle_settle(args: dict[str, Any]) -> Any:
    if not _ISSUER_ENDPOINT or not _ISSUER_TOKEN:
        raise SettleError(
            "This server was started without an issuer, so it can verify and "
            "sign but not settle. Restart it with --endpoint <url> --token <t>."
        )

    if not isinstance(args.get("payload"), str):
        raise SettleError("`payload` must be the SDC4 XML instance as a string.")
    if not isinstance(args.get("condition"), dict):
        raise SettleError("`condition` must be a JSON object.")
    if not isinstance(args.get("parties"), list):
        raise SettleError("`parties` must be an array of key_id strings.")
    supplied = args.get("idempotency_key")
    if supplied is not None and not isinstance(supplied, str):
        raise SettleError("`idempotency_key` must be a string.")
    key = check_idempotency_key(supplied) if supplied else new_idempotency_key()
    approval_id = args.get("approval_id")
    if approval_id is not None and not isinstance(approval_id, str):
        raise SettleError("`approval_id` must be a string.")

    try:
        receipt = _settle(
            args["payload"],
            endpoint=_ISSUER_ENDPOINT,
            token=_ISSUER_TOKEN,
            current_state=args["current_state"],
            target_state=args["target_state"],
            condition=args["condition"],
            parties=list(args["parties"]),
            previous_receipt_id=args.get("previous_receipt_id", ""),
            idempotency_key=key,
            approval_id=approval_id or "",
        )
    except ApprovalRequired as exc:
        # Returned as a result, like a rejection: nothing was spent, and the
        # caller needs the approval id and the key to settle once approved.
        return {
            "settled": False,
            "approval_required": True,
            "error": str(exc),
            "idempotency_key": key,
            "approval_id": exc.approval_id,
            "estimated_cost_credits": exc.estimated_cost_credits,
        }
    except SettleRejected as exc:
        # ★ Returned as a result rather than raised. This is the recoverable
        # failure: the caller asked for a transition that does not exist, and
        # the answer contains the ones that do. Raising would send it through
        # the isError path, where a model sees a sentence and not the states.
        return {
            "settled": False,
            "rejected": True,
            "error": str(exc),
            "idempotency_key": key,
            "current_state": exc.current_state,
            "allowed_transitions": exc.allowed,
            "workflow": exc.workflow,
            "model_defines_workflow_states": exc.defines_states,
            "hint": exc.hint,
        }

    # ★ The issuer answers with an envelope. `receipt` is the signed Receipt
    # itself (what verify_receipt and sign_trigger take); until 4.2.3 it was the
    # whole envelope, so passing it on failed. `decision` is surfaced because a
    # DENY is issued and signed but accepts no triggers.
    receipt, meta = split_response(receipt)
    governance = meta.get("governance") or {}
    result = {
        "settled": True,
        "idempotency_key": key,
        "receipt": receipt,
        "decision": governance.get("decision") or (receipt.get("governance") or {}).get("decision"),
        "settleable": governance.get("settleable"),
    }
    if meta.get("wallet"):
        result["wallet"] = meta["wallet"]
    if result["decision"] == "DENY":
        result["hint"] = governance.get("hint") or (
            "The issuer refused this transition. The Receipt records the refusal "
            "and accepts no triggers."
        )
        result["allowed_transitions"] = governance.get("allowed_transitions", [])
        result["workflow"] = governance.get("workflow", [])
    return result


def _handle_condition_hash(args: dict[str, Any]) -> Any:
    from .condition import ConditionError, condition_hash, project

    if not isinstance(args, dict) or not isinstance(args.get("record"), str) or not isinstance(args.get("cluster"), str):
        raise PartyError("`record` (XML text) and `cluster` (a ct_id) are required strings.")
    try:
        digest, canon = condition_hash(args["record"], args["cluster"])
        return {"condition_hash": digest, "canonical": canon.decode("utf-8"), "projection": project(args["record"], args["cluster"])}
    except ConditionError as exc:
        raise PartyError(str(exc)) from exc


TOOL_HANDLERS = {
    "condition_hash": _handle_condition_hash,
    "verify_receipt": _handle_verify_receipt,
    "sign_trigger": _handle_sign_trigger,
    "settle": _handle_settle,
}


def _jsonrpc_response(id: Any, result: Any) -> dict:
    """Build a JSON-RPC 2.0 success response."""
    return {"jsonrpc": JSONRPC_VERSION, "id": id, "result": result}


def _jsonrpc_error(id: Any, code: int, message: str, data: Any = None) -> dict:
    """Build a JSON-RPC 2.0 error response."""
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": id, "error": error}


def _handle_request(request: dict) -> dict | None:
    """
    Handle a single JSON-RPC 2.0 request.

    Returns a response dict, or None for notifications (no id).
    """
    if not isinstance(request, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: a JSON-RPC message is a JSON object.")
    method = request.get("method", "")
    params = request.get("params", {})
    req_id = request.get("id")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32600, "Invalid Request: params must be an object.")

    if method == "initialize":
        # Negotiate rather than assert: honour the client's revision when we
        # implement it, otherwise answer with our newest and let the client
        # decide whether to continue.
        requested = params.get("protocolVersion")
        negotiated = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else MCP_PROTOCOL_VERSION
        )
        can_sign = _SIGNING_KEY_PATH is not None
        return _jsonrpc_response(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": (
                    "Verify and settle VSL Settlement Receipts. `verify_receipt` "
                    "needs no network and no account. `sign_trigger` signs with "
                    "the key this server was started with and returns the trigger "
                    "unsubmitted. `settle`, when configured, posts only to the "
                    "issuer this server was started with. No tool takes a URL. "
                    + (
                        f"Signing is available as {_SIGNING_KEY_ID}."
                        if can_sign
                        else "No signing key was configured, so signing is "
                        "unavailable and only verification will work."
                    )
                ),
            },
        )

    elif method == "notifications/initialized":
        return None

    elif method == "tools/list":
        # A server advertises only what it can actually do, rather than
        # offering tools whose every call would fail on missing configuration.
        tools = [TOOLS[0]]
        if _SIGNING_KEY_PATH is not None and _ISSUER_KEYS:
            tools.append(TOOLS[1])
        if _ISSUER_ENDPOINT and _ISSUER_TOKEN:
            tools.append(TOOLS[2])
        tools.append(TOOLS[3])  # condition_hash: local, needs no configuration
        return _jsonrpc_response(req_id, {"tools": tools})

    elif method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments", {})
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_name, str):
            return _jsonrpc_error(req_id, -32602, "Invalid params: name must be a string.")

        handler = TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return _jsonrpc_error(req_id, -32601, f"Unknown tool: {tool_name}")

        try:
            result = handler(tool_args)
            return _jsonrpc_response(
                req_id,
                # Text that came from the arguments or the issuer is quoted under
                # user_text, behind a notice; see sdcreceipt.quote.
                {"content": [{"type": "text", "text": json.dumps(with_notice(result), default=str)}]},
            )
        except (PartyError, SettleError) as exc:
            # SEP-1303: execution and input-validation failures are tool errors,
            # not protocol errors. Returned in the result so the calling model
            # can see what went wrong and correct itself; a JSON-RPC error is
            # invisible to it.
            return _jsonrpc_response(
                req_id,
                {
                    "content": [{"type": "text", "text": error_text(str(exc))}],
                    "isError": True,
                },
            )
        except Exception as exc:
            # Anything else is a defect in this server, not in the caller's
            # input. Say so without the Python traceback: the exception text
            # can name paths and internals that do not belong in a transcript.
            return _jsonrpc_response(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                "Tool execution error: the server could not "
                                f"process this input ({type(exc).__name__}). "
                                "This is a defect worth reporting at "
                                "https://github.com/SemanticDataCharter/sdcreceipt/issues"
                            ),
                        }
                    ],
                    "isError": True,
                },
            )

    elif method == "ping":
        return _jsonrpc_response(req_id, {})

    else:
        if req_id is not None:
            return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")
        return None


def run_stdio() -> None:
    """
    Run the MCP server on stdio.

    Reads JSON-RPC 2.0 messages from stdin (one per line), processes them, and
    writes responses to stdout. stdio and no SDK, matching `sdcgovernance` and
    `sdcvalidator`: that is what made both immune to the MCP 2.0 HTTP transport
    change of 2026-07-28.
    """
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            # The CLI's reader: a repeated object key is refused rather than
            # resolved last-wins, and nesting too deep to read is a parse error.
            request = strict_json_loads(line)
        except ValueError as exc:  # JSONDecodeError is a ValueError
            response = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
            continue

        try:
            response = _handle_request(request)
        except Exception as exc:
            # One message the server cannot handle must not end the session.
            req_id = request.get("id") if isinstance(request, dict) else None
            response = _jsonrpc_error(req_id, -32603, f"Internal error ({type(exc).__name__}).")
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


def main(argv: list[str] | None = None) -> None:
    """Entry point for `sdcreceipt-mcp`."""
    import argparse

    global _SIGNING_KEY_PATH, _SIGNING_KEY_ID, _ISSUER_ENDPOINT, _ISSUER_TOKEN, _ISSUER_KEYS

    parser = argparse.ArgumentParser(
        prog="sdcreceipt-mcp",
        description="MCP stdio server for verifying and settling VSL Receipts.",
    )
    parser.add_argument(
        "--key",
        type=Path,
        help=(
            "Private key PEM to sign triggers with. Configured here rather than "
            "per call so the key never travels through the conversation. "
            "Omit to run verify-only."
        ),
    )
    parser.add_argument(
        "--key-id",
        help="The party key_id this server signs as: a URI you control.",
    )
    parser.add_argument(
        "--issuer-keys",
        dest="issuer_keys",
        action="append",
        type=Path,
        metavar="FILE",
        help=(
            "The issuer's published key document. sign_trigger checks each Receipt against it "
            "before signing, and is offered only when it is given. Repeat for more than one."
        ),
    )
    parser.add_argument(
        "--endpoint",
        help=(
            "VSL issuer settle URL. Fixed here rather than taken per call so a "
            "caller cannot redirect where a payload is sent. Omit to run "
            "without the settle tool."
        ),
    )
    parser.add_argument(
        "--token",
        help="API token for the issuer; or set SDCRECEIPT_TOKEN.",
    )
    args = parser.parse_args(argv)

    if args.key and not args.key_id:
        parser.error("--key needs --key-id: a signature is only meaningful with the URI it is attributed to.")
    if args.key_id and not args.key:
        parser.error("--key-id without --key cannot sign anything.")

    if args.key:
        if not args.key.exists():
            parser.error(f"no such key file: {args.key}")
        # Fail at start rather than on the first call: an operator watching a
        # launch will see this, and an agent mid-task will not.
        try:
            load_private_key(args.key)
        except PartyError as exc:
            parser.error(str(exc))
        _SIGNING_KEY_PATH = args.key
        _SIGNING_KEY_ID = args.key_id
        if not args.issuer_keys:
            print(
                "sdcreceipt-mcp: --key without --issuer-keys: sign_trigger is not offered, because a "
                "Receipt cannot be checked against the issuer's key document before signing.",
                file=sys.stderr,
            )

    if args.issuer_keys:
        from sdcreceipt.party import load_key_set_file

        keys = KeySet()
        for path in args.issuer_keys:
            try:
                keys.add_document(load_key_set_file(path), f"issuer document {path}")
            except PartyError as exc:
                parser.error(str(exc))
        _ISSUER_KEYS = keys

    if args.endpoint:
        import os

        from sdcreceipt.issue import check_endpoint

        try:
            check_endpoint(args.endpoint)
        except SettleError as exc:
            parser.error(str(exc))
        token = args.token or os.environ.get("SDCRECEIPT_TOKEN", "")
        if not token:
            parser.error(
                "--endpoint needs a token: pass --token or set SDCRECEIPT_TOKEN. "
                "Issuing is the one thing here that needs an account."
            )
        _ISSUER_ENDPOINT = args.endpoint
        _ISSUER_TOKEN = token
    elif args.token:
        parser.error("--token without --endpoint has nothing to authenticate to.")

    run_stdio()


if __name__ == "__main__":
    main()
