"""
Inputs refused or bounded: key documents, the ECDSA curve, the MCP server's message handling, and settle's retries.
"""

import io
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from sdcreceipt import issue, mcp_server
from sdcreceipt.issue import SettleError, settle
from sdcreceipt.party import PartyError, load_key_set, public_key_pem
from sdcreceipt.verify import _verify_ecdsa



def _pem():
    return public_key_pem(ec.generate_private_key(ec.SECP256R1()))


class TestKeyDocuments:
    def test_a_verification_method_listed_twice_is_refused(self):
        did = {"verificationMethod": [{"id": "did:web:a.example#k", "publicKeyPem": _pem()},
                                      {"id": "did:web:a.example#k", "publicKeyPem": _pem()}]}
        with pytest.raises(PartyError, match="more than once"):
            load_key_set(did)

    def test_a_verification_method_cannot_reuse_a_key_id_from_keys(self):
        doc = {
            "keys": [{"key_id": "https://a.example/k", "public_key_pem": _pem(), "status": "active",
                      "not_before": "2026-01-01T00:00:00Z", "not_after": None}],
            "verificationMethod": [{"id": "https://a.example/k", "publicKeyPem": _pem()}],
        }
        with pytest.raises(PartyError, match="more than once"):
            load_key_set(doc)

    def test_distinct_ids_across_both_lists_still_load(self):
        doc = {"keys": [{"key_id": "https://a.example/k", "public_key_pem": _pem()}],
               "verificationMethod": [{"id": "did:web:a.example#k", "publicKeyPem": _pem()}]}
        assert set(load_key_set(doc)) == {"https://a.example/k", "did:web:a.example#k"}


class TestCurve:
    def test_a_key_on_another_curve_is_refused_by_verify(self):
        key = ec.generate_private_key(ec.SECP256K1()).public_key()
        reason = _verify_ecdsa(key, b"m", "A" * 86, prehashed=False)
        assert reason == "the stated key is not an ECDSA P-256 key"


def _serve(monkeypatch, capsys, lines):
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join(lines) + "\n"))
    mcp_server.run_stdio()
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


PING = '{"jsonrpc":"2.0","id":99,"method":"ping"}'


class TestMcpMessages:
    @pytest.mark.parametrize("line,code", [
        ("[" * 100000, -32700),
        ('{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}', -32700),
        ("[1,2]", -32600),
        ('"text"', -32600),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/list","params":"x"}', -32600),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[1]}', -32600),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["x"]}}', -32602),
    ])
    def test_a_bad_message_gets_an_error_and_the_server_keeps_running(self, monkeypatch, capsys, line, code):
        first, after = _serve(monkeypatch, capsys, [line, PING])
        assert first["error"]["code"] == code
        assert after == {"jsonrpc": "2.0", "id": 99, "result": {}}

    def test_an_unexpected_failure_is_an_internal_error_not_an_exit(self, monkeypatch, capsys):
        def boom(request):
            raise RuntimeError("unexpected")

        real = mcp_server._handle_request
        calls = []

        def first_fails(request):
            calls.append(1)
            return boom(request) if len(calls) == 1 else real(request)

        monkeypatch.setattr(mcp_server, "_handle_request", first_fails)
        first, after = _serve(monkeypatch, capsys, ['{"jsonrpc":"2.0","id":1,"method":"ping"}', PING])
        assert first["error"]["code"] == -32603 and first["id"] == 1
        assert "unexpected" not in first["error"]["message"]
        assert after["result"] == {}

    def test_condition_hash_is_listed(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "_SIGNING_KEY_PATH", None)
        monkeypatch.setattr(mcp_server, "_ISSUER_ENDPOINT", None)
        response = mcp_server._handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = [t["name"] for t in response["result"]["tools"]]
        assert "condition_hash" in names
        assert set(names) <= set(mcp_server.TOOL_HANDLERS)


class TestRetryAfter:
    @pytest.mark.parametrize("value", ["nan", "NaN", "inf", "-inf", "-5", "x", None])
    def test_an_unusable_value_falls_back_to_the_default(self, value):
        assert issue._retry_after(value, 2) == 2

    def test_zero_and_a_cap(self):
        assert issue._retry_after("0", 2) == 0
        assert issue._retry_after("3600", 2) == issue._RETRY_AFTER_CAP


class _Busy:
    """Stands in for the transport: every call raises the given HTTP status with a Retry-After."""

    def __init__(self, status, retry_after, code=""):
        self.calls = 0
        self.status, self.retry_after, self.code = status, retry_after, code

    def __call__(self, request, *, timeout):
        import email.message
        import urllib.error

        self.calls += 1
        headers = email.message.Message()
        headers["Retry-After"] = self.retry_after
        body = json.dumps({"error": "busy", "code": self.code}).encode()
        raise urllib.error.HTTPError(request.full_url, self.status, "busy", headers, io.BytesIO(body))


ARGS = dict(token="t", current_state="draft", target_state="final", condition={"on": "x"},
            parties=["https://a.example/k", "https://b.example/k"])


class TestSettleRetries:
    def test_a_409_with_retry_after_zero_stops(self, monkeypatch):
        busy = _Busy(409, "0", "idempotency_in_progress")
        monkeypatch.setattr(issue, "open_without_redirects", busy)
        monkeypatch.setattr(issue, "_sleep", lambda s: None)
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint="https://issuer.example/settle", idempotency_key="k-zero", **ARGS)
        assert busy.calls == issue.IN_PROGRESS_ATTEMPTS + 1
        assert err.value.code == "idempotency_in_progress"
        assert "k-zero" in str(err.value)

    @pytest.mark.parametrize("value", ["nan", "-1"])
    def test_a_5xx_with_an_unusable_retry_after_uses_the_backoff(self, monkeypatch, value):
        busy = _Busy(503, value)
        slept = []
        monkeypatch.setattr(issue, "open_without_redirects", busy)
        monkeypatch.setattr(issue, "_sleep", slept.append)
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint="https://issuer.example/settle", idempotency_key="k-nan", **ARGS)
        assert slept == list(issue._BACKOFF_SECONDS)
        assert "k-nan" in str(err.value)

    def test_any_other_failure_still_names_the_key(self, monkeypatch):
        def broken(request, *, timeout):
            raise ValueError("something unforeseen")

        monkeypatch.setattr(issue, "open_without_redirects", broken)
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint="https://issuer.example/settle", idempotency_key="k-other", **ARGS)
        assert "k-other" in str(err.value)
