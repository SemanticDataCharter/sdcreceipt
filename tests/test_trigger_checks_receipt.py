"""A trigger is signed only for a Receipt that verifies against the issuer's key document and accepts triggers."""

import base64
import copy
import json
import pathlib

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from sdcreceipt import cli, mcp_server
from sdcreceipt.party import (
    PartyError,
    check_issued,
    generate_key,
    load_key_set,
    private_key_pem,
    public_key_pem,
    sign_trigger,
    write_private_key,
)
from sdcreceipt.verify import receipt_digest, trigger_message

KIT = pathlib.Path(__file__).parent / "conformance"
ISSUER_ID = "issuer-test-key"


def _issuer_doc(keys: dict) -> dict:
    return {"keys": [{"key_id": k, "public_key_pem": v} for k, v in keys.items()]}


@pytest.fixture
def kit_issuer():
    return load_key_set(_issuer_doc(json.loads((KIT / "keys.json").read_text())["issuer_keys"]))


@pytest.fixture
def open_receipt():
    receipt = json.loads((KIT / "valid-settled.json").read_text())
    receipt["settlement"]["triggers"] = []
    return receipt


def _signed(receipt: dict, key) -> dict:
    """``receipt`` signed by ``key`` as ISSUER_ID, its hash recomputed."""
    out = copy.deepcopy(receipt)
    out["receipt_hash"] = receipt_digest(out).hex()
    r, s = utils.decode_dss_signature(key.sign(receipt_digest(out), ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
    sig = base64.urlsafe_b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode().rstrip("=")
    out["signatures"] = [{"key_id": ISSUER_ID, "alg": "ES256", "sig": sig}]
    return out


@pytest.fixture
def own_issuer():
    key = ec.generate_private_key(ec.SECP256R1())
    return key, load_key_set(_issuer_doc({ISSUER_ID: public_key_pem(key)}))


class TestLibrary:
    def test_a_genuine_receipt_signs(self, open_receipt, kit_issuer):
        party = open_receipt["settlement"]["parties"][0]
        trigger = sign_trigger(generate_key(), open_receipt, party, issuer_keys=kit_issuer)
        assert trigger["receipt_id"] == open_receipt["receipt_id"]

    def test_an_unsigned_receipt_is_refused(self, open_receipt, kit_issuer):
        open_receipt["signatures"] = []
        with pytest.raises(PartyError, match="does not verify"):
            sign_trigger(generate_key(), open_receipt, open_receipt["settlement"]["parties"][0], issuer_keys=kit_issuer)

    def test_a_receipt_signed_by_another_key_is_refused(self, open_receipt, kit_issuer):
        other = ec.generate_private_key(ec.SECP256R1())
        signed_by_other = _signed(open_receipt, other)
        signed_by_other["signatures"][0]["key_id"] = open_receipt["signatures"][0]["key_id"]
        with pytest.raises(PartyError, match="does not verify"):
            sign_trigger(generate_key(), signed_by_other, signed_by_other["settlement"]["parties"][0], issuer_keys=kit_issuer)

    def test_altered_terms_with_the_real_ids_are_refused(self, open_receipt, kit_issuer):
        """The real receipt_id and condition_hash, other terms changed: the trigger would authorize the real one."""
        altered = copy.deepcopy(open_receipt)
        altered["payload_hash"] = "0" * 64
        with pytest.raises(PartyError, match="receipt_hash"):
            sign_trigger(generate_key(), altered, altered["settlement"]["parties"][0], issuer_keys=kit_issuer)

    def test_a_deny_is_refused(self, open_receipt, own_issuer):
        key, keys = own_issuer
        denied = copy.deepcopy(open_receipt)
        denied["governance"]["decision"] = "DENY"
        denied = _signed(denied, key)
        check_issued(_signed(open_receipt, key), keys)  # the same Receipt with PERMIT passes
        with pytest.raises(PartyError, match="DENY"):
            sign_trigger(generate_key(), denied, denied["settlement"]["parties"][0], issuer_keys=keys)

    def test_the_signed_values_come_from_the_verified_receipt(self, open_receipt, kit_issuer):
        party_key = generate_key()
        party = open_receipt["settlement"]["parties"][0]
        trigger = sign_trigger(party_key, open_receipt, party, issuer_keys=kit_issuer)
        raw = base64.urlsafe_b64decode(trigger["signature"] + "==")
        der = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        message = trigger_message(open_receipt["receipt_id"], open_receipt["settlement"]["condition_hash"])
        party_key.public_key().verify(der, message, ec.ECDSA(hashes.SHA256()))

    def test_omitting_issuer_keys_warns(self, open_receipt):
        with pytest.warns(DeprecationWarning, match="5.0"):
            sign_trigger(generate_key(), open_receipt, open_receipt["settlement"]["parties"][0])


class TestCli:
    def _files(self, tmp_path, receipt):
        key_path = tmp_path / "party.pem"
        write_private_key(generate_key(), key_path)
        (tmp_path / "r.json").write_text(json.dumps(receipt))
        issuer = _issuer_doc(json.loads((KIT / "keys.json").read_text())["issuer_keys"])
        (tmp_path / "issuer.json").write_text(json.dumps(issuer))
        return key_path

    def test_issuer_keys_are_required(self, tmp_path, open_receipt, capsys):
        key_path = self._files(tmp_path, open_receipt)
        rc = cli.main(["trigger", str(tmp_path / "r.json"), "--key", str(key_path),
                       "--key-id", open_receipt["settlement"]["parties"][0]])
        assert rc == 2 and "--issuer-keys" in capsys.readouterr().err

    def test_a_genuine_receipt_signs(self, tmp_path, open_receipt, capsys):
        key_path = self._files(tmp_path, open_receipt)
        rc = cli.main(["trigger", str(tmp_path / "r.json"), "--key", str(key_path),
                       "--key-id", open_receipt["settlement"]["parties"][0],
                       "--issuer-keys", str(tmp_path / "issuer.json")])
        assert rc == 0 and json.loads(capsys.readouterr().out.split("\n#")[0])["receipt_id"]

    def test_an_altered_receipt_is_refused(self, tmp_path, open_receipt):
        open_receipt["payload_hash"] = "0" * 64
        key_path = self._files(tmp_path, open_receipt)
        with pytest.raises(SystemExit, match="does not verify"):
            cli.main(["trigger", str(tmp_path / "r.json"), "--key", str(key_path),
                      "--key-id", open_receipt["settlement"]["parties"][0],
                      "--issuer-keys", str(tmp_path / "issuer.json")])


class TestMcp:
    @pytest.fixture
    def server(self, tmp_path, monkeypatch):
        path = tmp_path / "party.pem"
        path.write_bytes(private_key_pem(generate_key()))
        path.chmod(0o600)
        monkeypatch.setattr(mcp_server, "_SIGNING_KEY_PATH", path)
        monkeypatch.setattr(mcp_server, "_SIGNING_KEY_ID", "https://vendor.example/.well-known/vsl-key.json")
        monkeypatch.setattr(mcp_server, "_ISSUER_ENDPOINT", None)
        monkeypatch.setattr(mcp_server, "_ISSUER_KEYS", None)

    def _list(self):
        response = mcp_server._handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        return {t["name"] for t in response["result"]["tools"]}

    def _sign(self, receipt):
        return mcp_server._handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                           "params": {"name": "sign_trigger", "arguments": {"receipt": receipt}}})

    def test_without_issuer_keys_signing_is_neither_listed_nor_performed(self, server, open_receipt):
        assert "sign_trigger" not in self._list()
        result = self._sign(open_receipt)["result"]
        assert result["isError"] is True and "--issuer-keys" in result["content"][0]["text"]

    def test_with_issuer_keys_a_genuine_receipt_signs(self, server, open_receipt, kit_issuer, monkeypatch):
        monkeypatch.setattr(mcp_server, "_ISSUER_KEYS", kit_issuer)
        assert "sign_trigger" in self._list()
        result = self._sign(open_receipt)["result"]
        assert "isError" not in result
        assert json.loads(result["content"][0]["text"])["trigger"]["receipt_id"] == open_receipt["receipt_id"]

    def test_with_issuer_keys_an_altered_receipt_is_refused(self, server, open_receipt, kit_issuer, monkeypatch):
        monkeypatch.setattr(mcp_server, "_ISSUER_KEYS", kit_issuer)
        open_receipt["payload_hash"] = "0" * 64
        result = self._sign(open_receipt)["result"]
        assert result["isError"] is True and "does not verify" in result["content"][0]["text"]

    def test_a_deny_in_the_issuers_envelope_is_refused(self, server, open_receipt, kit_issuer, monkeypatch):
        monkeypatch.setattr(mcp_server, "_ISSUER_KEYS", kit_issuer)
        for envelope in ({"receipt": open_receipt, "governance": {"decision": "DENY"}},
                         {"receipt": open_receipt, "status": "issued", "decision": "DENY"}):
            result = self._sign(envelope)["result"]
            assert result["isError"] is True and "DENY" in result["content"][0]["text"]

    def test_issuer_keys_are_not_taken_per_call(self, server, open_receipt):
        schema = next(t for t in mcp_server.TOOLS if t["name"] == "sign_trigger")["inputSchema"]
        assert "issuer_keys" not in schema.get("properties", {})

    def test_the_startup_option_loads_the_document(self, tmp_path, monkeypatch):
        doc = _issuer_doc(json.loads((KIT / "keys.json").read_text())["issuer_keys"])
        (tmp_path / "issuer.json").write_text(json.dumps(doc))
        monkeypatch.setattr(mcp_server, "run_stdio", lambda: None)
        monkeypatch.setattr(mcp_server, "_ISSUER_KEYS", None)
        mcp_server.main(["--issuer-keys", str(tmp_path / "issuer.json")])
        assert set(mcp_server._ISSUER_KEYS) == set(doc_id["key_id"] for doc_id in doc["keys"])
