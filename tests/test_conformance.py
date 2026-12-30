#
# Copyright (c) 2025, Axius SDC, Inc.
# Licensed under the Apache License, Version 2.0.
#
"""
Run the published conformance vectors against this implementation.

★ This is the test that matters. Everything else here checks that the code
does what I meant; this checks that it does what the *specification* means,
using vectors published by the issuer and generated independently of this
tool.

Each invalid vector encodes a real defect. Failing one for the wrong reason
does not count: the manifest names the check that must break, and so does
this test.
"""

import json
import pathlib

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from sdcreceipt.party import KeySet, load_key_set_file
from sdcreceipt.verify import verify, verify_chain

KIT = pathlib.Path(__file__).parent / "conformance"


@pytest.fixture(scope="module")
def kit():
    keys = json.loads((KIT / "keys.json").read_text())
    return {
        "manifest": json.loads((KIT / "manifest.json").read_text()),
        # One schema per Receipt version; a vector is checked against the one
        # its own ``version`` names.
        "schemas": {
            v: json.loads((KIT / f"settlement-receipt-{v}.schema.json").read_text())
            for v in ("1.0", "1.1")
        },
        "issuer_keys": {
            k: load_pem_public_key(v.encode()) for k, v in keys["issuer_keys"].items()
        },
        "party_keys": {
            k: load_pem_public_key(v.encode()) for k, v in keys["party_keys"].items()
        },
        "governance": json.loads((KIT / "governance-receipt.json").read_text()),
        "payload": (KIT / "payload.xml").read_bytes(),
    }


def _documents(spec):
    """
    Keys assembled from the published-shape documents a vector's
    ``key_documents`` names (kit 1.2): ``keys.json`` is a flat map with no
    status or window, so it cannot express the key-window vectors.
    """
    issuer, party = KeySet(), KeySet()
    issuer.add_document(load_key_set_file(KIT / "key-documents" / spec["issuer"]), spec["issuer"])
    for name in spec.get("party", []):
        party.add_document(load_key_set_file(KIT / "key-documents" / name), name)
    return issuer, party


def run(kit, filename, withhold=(), *, key_documents=None, chain=None):
    """
    ``withhold`` names arguments the caller deliberately does not supply.

    Every vector used to run with the full key set, which is why the 4.2.0
    trigger defect shipped: the one arrangement that broke it, a settled
    Receipt verified without party keys, could not be expressed here.

    ``chain`` (kit 1.2) lists held earlier Receipts. An empty list is still a
    chain, with nothing held, so it is told apart from an absent one.
    """
    receipt = json.loads((KIT / filename).read_text())
    issuer_keys, party_keys = (
        _documents(key_documents) if key_documents else (kit["issuer_keys"], kit["party_keys"])
    )
    args = {
        "issuer_keys": issuer_keys,
        "party_keys": party_keys,
        "schema": kit["schemas"][receipt["version"]],
        "governance_receipt": kit["governance"],
        "payload": kit["payload"],
    }
    for name in withhold:
        args[name] = None
    if chain is not None:
        held = [json.loads((KIT / name).read_text()) for name in chain]
        return verify_chain(receipt, held=held, **args)
    return verify(receipt, **args)


def _run_vector(kit, entry):
    return run(kit, entry["file"], entry.get("withhold", ()),
               key_documents=entry.get("key_documents"), chain=entry.get("chain"))


def test_the_kit_is_present(kit):
    assert kit["manifest"]["version"] == "1.5"
    assert len(kit["manifest"]["vectors"]) == 28
    assert len(kit["manifest"]["key_documents"]) == 5
    assert sum("chain" in v for v in kit["manifest"]["vectors"]) == 6
    assert sum("key_documents" in v for v in kit["manifest"]["vectors"]) == 4
    assert len(kit["manifest"]["conditions"]) == 15


def test_no_receipt_in_the_kit_calls_a_recovered_record_valid():
    """Kit 1.5: a recovered record is not valid, so an example that says both teaches the wrong rule."""
    blocks = {str(f.relative_to(KIT)): json.loads(f.read_text()).get("validation") for f in KIT.rglob("*.json")
              if f.parent.name != "conditions"}
    blocks = {name: b for name, b in blocks.items() if isinstance(b, dict)}
    assert len(blocks) == 33
    for name, b in blocks.items():
        assert b["valid"] is not b["recovered"], name
        assert b["recovered"] is bool(b["ev_injections"]), name
    assert blocks["valid-settled-recovered-record.json"]["recovered"] is True


@pytest.mark.parametrize("case", json.loads((KIT / "manifest.json").read_text())["key_documents"],
                         ids=lambda c: c["name"])
def test_every_key_document_case_behaves_as_the_manifest_says(case, tmp_path, capsys):
    """
    The kit's key-document cases (Lee's 4.3.x review, F-01 and F-02), run
    through the real command line: each document given in the role the case
    names, against valid-settled. Accepted means it verifies; refused means
    the CLI stops before any verdict.
    """
    from sdcreceipt import cli

    args = ["verify", str(KIT / "valid-settled.json")]
    for document in case["documents"]:
        args += [f"--{document['role']}-keys", str(KIT / "key-documents" / document["file"])]
    try:
        rc = cli.main(args)
        outcome = "accepted" if rc == 0 else f"exit {rc}"
    except SystemExit as exc:
        outcome = "refused" if str(exc).startswith("error:") else f"exit {exc}"
    assert outcome == case["expect"], capsys.readouterr().out


def test_the_party_key_vector_fails_even_with_the_accepted_documents(capsys):
    """issuer-signature-by-a-party-key must fail with the documents a verifier would really hold."""
    from sdcreceipt import cli

    docs = KIT / "key-documents"
    rc = cli.main(["verify", str(KIT / "issuer-signature-by-a-party-key.json"),
                   "--issuer-keys", str(docs / "issuer.json"),
                   "--party-keys", str(docs / "vendor.json"), "--party-keys", str(docs / "partner.json")])
    out = capsys.readouterr().out
    assert rc == 1 and "no key held for 'https://vendor.example/.well-known/vsl-key.json#k2'" in out


def test_every_vector_behaves_as_the_manifest_says(kit):
    """
    The whole conformance claim in one assertion.

    An invalid vector must fail *on the named check*. A vector that fails for
    some other reason would let this tool look conformant while carrying the
    bug the vector exists to catch.
    """
    problems = []

    for entry in kit["manifest"]["vectors"]:
        result = _run_vector(kit, entry)
        failed = {c.name for c in result.failures}

        if entry["expect"] == "valid":
            if failed:
                problems.append(
                    f"{entry['name']}: expected valid, broke {sorted(failed)}"
                )
        elif entry["breaks"] not in failed:
            problems.append(
                f"{entry['name']}: must break {entry['breaks']!r}, "
                f"broke {sorted(failed) or 'nothing'}"
            )

    assert not problems, "\n".join(problems)


def test_canonicalization_vector_passes(kit):
    """
    Contains a number RFC 8785 renders as 1, not 1.0. Failing this one alone
    means the canonicalization is not conformant, which is why the tool reuses
    sdcgovernance rather than rendering JSON itself.
    """
    assert run(kit, "valid-canonicalization-integral-float.json").ok


def test_a_der_signature_is_rejected(kit):
    """RFC 7518 ES256 requires P1363; DER is neither 64 bytes nor fixed."""
    assert not run(kit, "signature-der-not-p1363.json").ok


def test_a_replayed_trigger_is_rejected(kit):
    """
    A trigger lifted from another Receipt sharing this release condition.
    Repeat trading relationships reuse conditions, so a verifier that checks
    only the condition accepts last month's signature for this month's goods.
    """
    result = run(kit, "trigger-replayed-from-another-receipt.json")
    assert not result.ok
    assert any(c.name.startswith("trigger[") for c in result.failures)


def test_an_unsupported_governance_binding_is_caught(kit):
    """
    Signature and hash both correct; the Receipt commits to different
    governance evidence than the one held. A signed, unsupported verdict.
    """
    result = run(kit, "governance-binding-does-not-match.json")
    assert not result.ok
    assert any(c.name == "governance.receipt_hash" for c in result.failures)


def test_verification_needs_no_network(kit, monkeypatch):
    """
    ★ The property the tool exists to demonstrate, asserted rather than
    claimed. If verification ever reaches the network, it has a dependency
    the format does not.
    """
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("verification attempted a network connection")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)

    assert run(kit, "valid-settled.json").ok


def test_every_check_is_reported_not_just_the_first(kit):
    """
    Stopping early hides the case that matters most: a Receipt whose
    signature verifies but whose governance binding does not.
    """
    result = run(kit, "governance-binding-does-not-match.json")
    names = [c.name for c in result.checks]

    assert "receipt_hash" in names
    assert "governance.receipt_hash" in names
    assert any(c.name == "receipt_hash" and c.passed for c in result.checks)


def test_a_missing_key_is_reported_not_silently_skipped(kit):
    """
    An unverified signature must never read as a verified one.
    """
    receipt = json.loads((KIT / "valid-settled.json").read_text())
    result = verify(receipt, issuer_keys={}, schema=kit["schemas"]["1.0"])

    assert not result.ok
    assert any("no key held" in c.detail for c in result.failures)


def test_a_missing_optional_dependency_is_reported_not_a_traceback(kit, monkeypatch):
    """
    ★ Found by installing from PyPI into a clean venv, which all 15 tests
    missed because the dev environment already had jsonschema.

    Recorded as a failure rather than skipped: a verifier that quietly omits a
    requested check and still says VERIFIED is worse than one that stops,
    because the operator believes the check happened.
    """
    import builtins

    real_import = builtins.__import__

    def no_jsonschema(name, *args, **kwargs):
        if name == "jsonschema":
            raise ImportError("No module named 'jsonschema'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_jsonschema)

    receipt = json.loads((KIT / "valid-settled.json").read_text())
    result = verify(receipt, issuer_keys=kit["issuer_keys"], schema=kit["schemas"]["1.0"])

    assert not result.ok
    detail = next(c.detail for c in result.failures if c.name == "schema")
    assert "sdcreceipt[schema]" in detail


# --- Receipt 1.1: the same content signed twice, ES256 and ML-DSA-65 ---


def test_the_1_1_vector_verifies_with_both_signatures(kit):
    result = run(kit, "valid-settled-1.1.json")
    assert result.ok, result.failures
    names = {c.name for c in result.checks}
    assert "signature[sdcstudio-pq-signing-key-v1]" in names
    assert "signatures.algorithms" in names


def test_a_1_1_receipt_missing_its_mldsa_signature_fails_without_the_schema(kit):
    """The schema catches it first; without one, the version's promise must still be checked."""
    receipt = json.loads((KIT / "valid-settled-1.1.json").read_text())
    receipt["signatures"] = [s for s in receipt["signatures"] if s["alg"] == "ES256"]
    result = verify(receipt, issuer_keys=kit["issuer_keys"], party_keys=kit["party_keys"])
    assert {c.name for c in result.failures} == {"signatures.algorithms"}


def test_a_1_0_receipt_carrying_an_mldsa_signature_is_not_1_0(kit):
    good = json.loads((KIT / "valid-settled.json").read_text())
    extra = json.loads((KIT / "valid-settled-1.1.json").read_text())["signatures"][1]
    good["signatures"].append(extra)
    result = verify(good, issuer_keys=kit["issuer_keys"], party_keys=kit["party_keys"])
    assert not result.ok
    assert any(c.name == "signature[sdcstudio-pq-signing-key-v1]" and "allows ES256" in c.detail for c in result.failures)


def test_an_mldsa_signature_is_decoded_strictly():
    from sdcreceipt.verify import _b64url_to_raw

    with pytest.raises(ValueError, match="4412 unpadded"):
        _b64url_to_raw("A" * 86, "ML-DSA-65")
    with pytest.raises(ValueError, match="86 unpadded"):
        _b64url_to_raw("A" * 4412, "ES256")
    assert len(_b64url_to_raw("A" * 4412, "ML-DSA-65")) == 3309


def test_the_key_document_loader_admits_an_mldsa_key_and_nothing_else_new():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    from sdcreceipt.party import PartyError, load_key_set

    def pem(key):
        return key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")

    keys = load_key_set({"keys": [{"key_id": "pq-v1", "public_key_pem": pem(mldsa.MLDSA65PrivateKey.generate())}]})
    assert isinstance(keys["pq-v1"], mldsa.MLDSA65PublicKey)
    with pytest.raises(PartyError, match="not an ECDSA P-256 or an ML-DSA-65"):
        load_key_set({"keys": [{"key_id": "ed", "public_key_pem": pem(ed25519.Ed25519PrivateKey.generate())}]})


def test_an_es256_key_cannot_check_an_mldsa_signature(kit):
    """A key of the wrong type for the alg is reported on that signature, not as a crash."""
    receipt = json.loads((KIT / "valid-settled-1.1.json").read_text())
    swapped = dict(kit["issuer_keys"])
    swapped["sdcstudio-pq-signing-key-v1"] = kit["issuer_keys"]["sdcstudio-signing-key-v1"]
    result = verify(receipt, issuer_keys=swapped, party_keys=kit["party_keys"])
    failed = {c.name: c.detail for c in result.failures}
    assert list(failed) == ["signature[sdcstudio-pq-signing-key-v1]"]
    assert "not an ML-DSA-65 key" in failed["signature[sdcstudio-pq-signing-key-v1]"]


# --- kit 1.2: chains and key windows, through the real command line ----------------

_KIT_12 = [v for v in json.loads((KIT / "manifest.json").read_text())["vectors"]
           if "chain" in v or "key_documents" in v]


@pytest.mark.parametrize("entry", _KIT_12, ids=lambda v: v["name"])
def test_every_chain_and_window_vector_through_the_command_line(entry, tmp_path, capsys):
    """
    The kit 1.2 vectors as an operator runs them: published key documents in
    their roles, the held Receipts in a folder given to --chain. An invalid
    vector must exit 1 and print FAIL on the check the manifest names.
    """
    from sdcreceipt import cli

    spec = entry.get("key_documents")
    if spec:
        issuer_docs = [KIT / "key-documents" / spec["issuer"]]
        party_docs = [KIT / "key-documents" / name for name in spec.get("party", [])]
    else:
        keys = json.loads((KIT / "keys.json").read_text())
        issuer_docs, party_docs = [tmp_path / "issuer.json"], [tmp_path / "party.json"]
        for path, group in ((issuer_docs[0], keys["issuer_keys"]), (party_docs[0], keys["party_keys"])):
            path.write_text(json.dumps({"keys": [{"key_id": k, "public_key_pem": v, "status": "active"}
                                                 for k, v in group.items()]}))

    args = ["verify", str(KIT / entry["file"]),
            "--governance", str(KIT / "governance-receipt.json"), "--payload", str(KIT / "payload.xml")]
    args += [a for p in issuer_docs for a in ("--issuer-keys", str(p))]
    args += [a for p in party_docs for a in ("--party-keys", str(p))]
    if "chain" in entry:
        held = tmp_path / "held"
        held.mkdir()
        for name in entry["chain"]:
            (held / pathlib.Path(name).name).write_text((KIT / name).read_text())
        args += ["--chain", str(held)]

    rc = cli.main(args)
    out = capsys.readouterr().out
    failed = {line[6:].split(": ", 1)[0] for line in out.splitlines() if line.startswith("FAIL  ")}
    if entry["expect"] == "valid":
        assert rc == 0, out
    else:
        assert rc == 1 and entry["breaks"] in failed, out


# ---------------------------------------------------------------- kit 1.3: Settlement Condition cases
CONDITIONS = json.loads((KIT / "manifest.json").read_text())["conditions"]


@pytest.mark.parametrize("case", CONDITIONS, ids=lambda c: c["name"])
def test_every_condition_case_behaves_as_the_manifest_says(case, capsys):
    """
    Through the real command line: a hash case prints the case's condition_hash and writes the case's
    projection; a refused case exits 2 with nothing on stdout.
    """
    from sdcreceipt import cli

    rc = cli.main(["condition", str(KIT / case["file"]), "--cluster", case["cluster"]])
    out = capsys.readouterr().out.strip()
    if case["expect"] == "refused":
        assert rc == 2 and out == ""
        return
    assert rc == 0 and out == case["condition_hash"]
    from sdcreceipt.condition import project

    assert project((KIT / case["file"]).read_bytes(), case["cluster"]) == json.loads((KIT / case["projection"]).read_text())


def test_the_condition_relations_hold():
    by = {c["name"]: c.get("condition_hash") for c in CONDITIONS}
    for c in CONDITIONS:
        if "same_as" in c:
            assert by[c["name"]] == by[c["same_as"]], c["name"]
        if "differs_from" in c:
            assert by[c["name"]] != by[c["differs_from"]], c["name"]
