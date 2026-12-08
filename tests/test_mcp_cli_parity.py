#
# Copyright (c) 2025, Axius SDC, Inc.
# Licensed under the Apache License, Version 2.0.
#
"""
The MCP verify_receipt tool and the CLI's verify agree on every conformance vector.

Both are given the same evidence: the published key documents, the schema for
the Receipt's version, the governance Receipt, the payload and any chain the
vector names. The CLI runs as `sdcreceipt verify` does, from files; the MCP tool
runs through `tools/call`. Each must report the same failing checks, and those
must include the one the manifest names.

★ Until the tool took `schema` and `payload`, it ran neither check, so on the
schema-break vectors and tampered-payload-hash it reported a different failing
check from the CLI while reaching the same verdict.
"""

import json
import pathlib
import shutil

import pytest

from sdcreceipt import cli, mcp_server

KIT = pathlib.Path(__file__).parent / "conformance"
DOCS = KIT / "key-documents"
MANIFEST = json.loads((KIT / "manifest.json").read_text())
DEFAULT_DOCUMENTS = {"issuer": "issuer.json", "party": ["vendor.json", "partner.json"]}


def _evidence(entry):
    receipt = json.loads((KIT / entry["file"]).read_text())
    docs = entry.get("key_documents", DEFAULT_DOCUMENTS)
    withhold = set(entry.get("withhold", ()))
    return {
        "receipt": receipt,
        "issuer": DOCS / docs["issuer"],
        "party": [] if "party_keys" in withhold else [DOCS / name for name in docs["party"]],
        "schema": KIT / f"settlement-receipt-{receipt['version']}.schema.json",
        "governance": KIT / "governance-receipt.json",
        "payload": KIT / "payload.xml",
        "chain": entry.get("chain"),
    }


def _cli_failures(entry, tmp_path, monkeypatch):
    """Run `sdcreceipt verify` with every piece of evidence; return the failing check names."""
    ev = _evidence(entry)
    captured = {}
    for name in ("verify", "verify_chain"):
        real = getattr(cli, name)

        def recording(*a, _real=real, **kw):
            captured["result"] = _real(*a, **kw)
            return captured["result"]

        monkeypatch.setattr(cli, name, recording)

    argv = ["verify", str(KIT / entry["file"]), "--issuer-keys", str(ev["issuer"]),
            "--schema", str(ev["schema"]), "--governance", str(ev["governance"]),
            "--payload", str(ev["payload"])]
    for path in ev["party"]:
        argv += ["--party-keys", str(path)]
    if ev["chain"] is not None:
        held = tmp_path / "chain"
        held.mkdir()
        for i, name in enumerate(ev["chain"]):
            shutil.copy(KIT / name, held / f"{i:02d}-{pathlib.Path(name).name}")
        argv += ["--chain", str(held)]

    cli.main(argv)
    return sorted(c.name for c in captured["result"].failures)


def _mcp_result(entry):
    ev = _evidence(entry)
    args = {
        "receipt": ev["receipt"],
        "issuer_keys": json.loads(ev["issuer"].read_text()),
        "schema": json.loads(ev["schema"].read_text()),
        "governance_receipt": json.loads(ev["governance"].read_text()),
        "payload": ev["payload"].read_bytes().decode("utf-8"),
    }
    if ev["party"]:
        args["party_keys"] = [json.loads(p.read_text()) for p in ev["party"]]
    if ev["chain"] is not None:
        args["chain"] = [json.loads((KIT / name).read_text()) for name in ev["chain"]]
    response = mcp_server._handle_request({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "verify_receipt", "arguments": args},
    })
    result = response["result"]
    assert not result.get("isError"), result["content"][0]["text"]
    return json.loads(result["content"][0]["text"])


@pytest.mark.parametrize("entry", MANIFEST["vectors"], ids=lambda e: e["name"])
def test_the_mcp_tool_reports_the_same_failing_checks_as_the_cli(entry, tmp_path, monkeypatch):
    cli_failed = _cli_failures(entry, tmp_path, monkeypatch)
    out = _mcp_result(entry)

    assert sorted(out["failures"]) == cli_failed
    assert out["verified"] is (not cli_failed)
    if entry["expect"] == "valid":
        assert cli_failed == []
    else:
        assert entry["breaks"] in cli_failed
    assert out["schema_checked"] and out["payload_checked"] and out["governance_checked"]


def test_every_vector_is_covered():
    assert len(MANIFEST["vectors"]) == 27


def _call(args):
    response = mcp_server._handle_request({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "verify_receipt", "arguments": args},
    })
    return response["result"]


def _base_args():
    return {
        "receipt": json.loads((KIT / "valid-settled.json").read_text()),
        "issuer_keys": json.loads((DOCS / "issuer.json").read_text()),
    }


def test_without_schema_or_payload_the_result_says_neither_ran():
    out = json.loads(_call(_base_args())["content"][0]["text"])
    assert out["schema_checked"] is False and out["payload_checked"] is False
    assert not any(c["name"] in ("schema", "payload_hash") for c in out["checks"])


@pytest.mark.parametrize("bad, words", [
    ({"schema": "not an object"}, "`schema` must be a JSON object"),
    ({"schema": {"type": 12}}, "not a valid JSON Schema"),
    ({"schema": {"description": "x" * (mcp_server.SCHEMA_MAX_BYTES + 1)}}, "at most"),
    ({"payload": {"xml": "<a/>"}}, "`payload` must be the payload as a string"),
    ({"payload": "\ud800"}, "lone surrogate"),
    ({"payload": "a" * (mcp_server.PAYLOAD_MAX_BYTES + 1)}, "at most"),
])
def test_bad_schema_or_payload_is_refused_in_words(bad, words):
    result = _call({**_base_args(), **bad})
    assert result.get("isError") is True
    assert words in result["content"][0]["text"]


def test_a_schema_reference_is_never_fetched(monkeypatch):
    """A $ref to a URL fails the schema check; nothing is retrieved to resolve it."""
    import socket

    def no_network(*a, **kw):
        raise AssertionError("verify_receipt opened a network connection")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    out = json.loads(_call({**_base_args(), "schema": {"$ref": "https://schema.example/receipt.json"}})["content"][0]["text"])
    assert out["verified"] is False and out["failures"] == ["schema"]
    assert "not resolved" in json.dumps(out)


def test_a_repeated_key_inside_the_schema_is_refused_at_parse(monkeypatch, capsys):
    """The stdio reader refuses duplicate keys anywhere in the message, the new arguments included."""
    import io
    line = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify_receipt",'
            '"arguments":{"receipt":{},"issuer_keys":{},"schema":{"type":"object","type":"array"}}}}\n')
    monkeypatch.setattr("sys.stdin", io.StringIO(line))
    mcp_server.run_stdio()
    response = json.loads(capsys.readouterr().out)
    assert response["error"]["code"] == -32700 and "duplicate object key" in response["error"]["message"]


@pytest.mark.parametrize("schema", [
    {"properties": {"receipt_id": {"pattern": "("}}},
    {"patternProperties": {"[": {}}},
], ids=["invalid-pattern", "invalid-pattern-property"])
def test_the_cli_fails_the_schema_check_on_an_invalid_schema(schema, tmp_path, capsys):
    """An invalid regex in a schema fails the check with a reason, rather than raising or being skipped."""
    path = tmp_path / "schema.json"
    path.write_text(json.dumps(schema))
    rc = cli.main(["verify", str(KIT / "valid-settled.json"), "--issuer-keys", str(DOCS / "issuer.json"),
                   "--schema", str(path)])
    out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL" in out and "schema" in out and "not a valid JSON Schema" in out


def test_the_schema_description_says_where_the_schema_must_come_from():
    description = mcp_server.TOOLS[0]["inputSchema"]["properties"]["schema"]["description"]
    assert "source you trust" in description and "never one that came with the Receipt" in description
