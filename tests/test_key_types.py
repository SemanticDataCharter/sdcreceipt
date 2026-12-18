#
# Copyright (c) 2025, Axius SDC, Inc.
# Licensed under the Apache License, Version 2.0.
#
"""
SDCStudio 4.34.0's keys. A run key (``sdcstudio_run_...``) is refused on the REST settle, so it is
sent to the run-time settle on the same host and its answer put in the REST envelope. A build key's
settle above its approval threshold waits for the person: nothing is spent, and the same settle with
the approval id spends once.
"""

import http.server
import json
import threading

import pytest

from sdcreceipt import cli, issue, mcp_server
from sdcreceipt.issue import ApprovalRequired, SettleError, SettleRejected, settle, settle_target

ARGS = dict(
    current_state="draft",
    target_state="final",
    condition={"on": "goods received"},
    parties=["https://a.example/k", "https://b.example/k"],
)
RUN_KEY = "sdcstudio_run_" + "0" * 48
BUILD_KEY = "sdcstudio_build_" + "0" * 48
RECEIPT = {"version": "1.1", "receipt_id": "r-1"}
VSL_OK = {"receipt": RECEIPT, "governance": {"decision": "PERMIT"}, "wallet": {"charged": "1.00", "balance": "9"}}
RUNTIME_OK = {
    "receipt_id": "r-1",
    "decision": "PERMIT",
    "settleable": True,
    "receipt": RECEIPT,
    "verification": {"how": "sdcreceipt verify"},
    "charged": True,
    "charged_credits": 1000,
    "balance_credits": 9000,
    "next": "Each party triggers with its own key.",
}
APPROVAL_ID = "est_abc123def456"


class Issuer:
    """A loopback SDCStudio: answers each POST with the next scripted step and records what arrived."""

    def __init__(self, steps):
        steps = list(steps)
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                seen.append(
                    {
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "approval": self.headers.get("SDC-Approval"),
                        "key": self.headers.get("Idempotency-Key"),
                        "body": self.rfile.read(length),
                    }
                )
                status, body = steps.pop(0)
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.vsl = self.origin + "/api/v1/vsl/settle"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


@pytest.fixture
def issuer(request):
    server = Issuer(request.param)
    yield server
    server.httpd.shutdown()


def approval_required(url):
    return (
        403,
        {
            "error": "This costs 1,000 credits, above the 500 this key may spend without approval.",
            "error_type": "approval_required",
            "approval_url": url,
            "approval_id": APPROVAL_ID,
            "approval_header": "SDC-Approval",
            "estimated_cost_credits": 1000,
            "approval_threshold_credits": 500,
        },
    )


class TestRunKey:
    def test_a_run_key_goes_to_the_run_time_settle_on_the_same_host(self):
        url, runtime = settle_target("https://sdcstudio.axius-sdc.com/api/v1/vsl/settle", RUN_KEY)
        assert (url, runtime) == ("https://sdcstudio.axius-sdc.com/api/v1/runtime/settle", True)

    def test_a_build_key_and_a_custom_endpoint_are_left_as_given(self):
        assert settle_target("https://h.example/api/v1/vsl/settle", BUILD_KEY) == (
            "https://h.example/api/v1/vsl/settle",
            False,
        )
        assert settle_target("https://h.example/settle", RUN_KEY) == ("https://h.example/settle", False)

    @pytest.mark.parametrize("issuer", [[(201, RUNTIME_OK)]], indirect=True)
    def test_the_run_time_answer_comes_back_in_the_rest_envelope(self, issuer):
        answer = settle("<p/>", endpoint=issuer.vsl, token=RUN_KEY, **ARGS)
        seen = issuer.seen[0]
        assert seen["path"] == "/api/v1/runtime/settle"
        assert seen["auth"] == f"Bearer {RUN_KEY}"
        assert json.loads(seen["body"])["payload"] == "<p/>"
        assert answer["receipt"] == RECEIPT
        assert answer["governance"]["decision"] == "PERMIT" and answer["governance"]["settleable"] is True
        assert answer["wallet"] == {"charged_credits": 1000, "balance_credits": 9000}
        assert answer["verification"] == RUNTIME_OK["verification"]
        receipt, meta = issue.split_response(answer)
        assert receipt == RECEIPT and meta["governance"]["decision"] == "PERMIT"

    @pytest.mark.parametrize(
        "issuer",
        [[(201, {**RUNTIME_OK, "decision": "DENY", "settleable": False,
                 "user_text": {"governance": {"current_state": "draft", "allowed_transitions": [{"target_symbol": "x"}]}}})]],
        indirect=True,
    )
    def test_guidance_under_user_text_is_kept(self, issuer):
        answer = settle("<p/>", endpoint=issuer.vsl, token=RUN_KEY, **ARGS)
        assert answer["governance"]["decision"] == "DENY"
        assert answer["governance"]["allowed_transitions"] == [{"target_symbol": "x"}]

    @pytest.mark.parametrize(
        "issuer",
        [[(422, {"error": "Governance could not evaluate this move.", "error_type": "governance_refused",
                 "said": {"current_state": "draft", "allowed_transitions": [{"target_state": "sent"}], "workflow": []}})]],
        indirect=True,
    )
    def test_a_run_time_refusal_is_a_settle_rejected(self, issuer):
        with pytest.raises(SettleRejected) as err:
            settle("<p/>", endpoint=issuer.vsl, token=RUN_KEY, **ARGS)
        assert err.value.allowed == [{"target_state": "sent"}]
        assert err.value.code == "governance_refused"

    @pytest.mark.parametrize(
        "issuer",
        [[(409, {"error": "still running", "error_type": "idempotency_in_progress", "retry_after_seconds": 0}),
          (201, RUNTIME_OK)]],
        indirect=True,
    )
    def test_the_run_time_in_progress_answer_is_waited_out(self, issuer, monkeypatch):
        monkeypatch.setattr(issue, "_sleep", lambda s: None)
        answer = settle("<p/>", endpoint=issuer.vsl, token=RUN_KEY, **ARGS)
        assert answer["receipt"] == RECEIPT
        assert issuer.seen[0]["key"] == issuer.seen[1]["key"]

    @pytest.mark.parametrize(
        "issuer",
        [[(403, {"detail": "This is a run key (sdcstudio_run_...). Use a build key for the REST API."})]],
        indirect=True,
    )
    def test_a_run_key_refused_on_a_custom_endpoint_is_told_where_it_settles(self, issuer):
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=issuer.origin + "/settle", token=RUN_KEY, **ARGS)
        assert "run-time API" in str(err.value) and "Nothing was spent" in str(err.value)


class TestApproval:
    def test_waits_for_approval_then_spends_once_with_the_same_key_and_body(self):
        # A page given as a route is put on the issuer's host.
        server = Issuer([approval_required("/mcp/approve/" + APPROVAL_ID + "/"), (201, VSL_OK)])
        try:
            with pytest.raises(ApprovalRequired) as err:
                settle("<p/>", endpoint=server.vsl, token=BUILD_KEY, idempotency_key="order-1", **ARGS)
            exc = err.value
            assert exc.code == "approval_required" and exc.approval_id == APPROVAL_ID
            assert exc.estimated_cost_credits == 1000
            assert exc.approval_url == server.origin + "/mcp/approve/" + APPROVAL_ID + "/"
            message = str(exc)
            assert "1,000 credits" in message and "Nothing was spent" in message
            assert exc.approval_url in message and "order-1" in message and APPROVAL_ID in message

            answer = settle(
                "<p/>", endpoint=server.vsl, token=BUILD_KEY, idempotency_key="order-1",
                approval_id=APPROVAL_ID, **ARGS,
            )
            assert answer == VSL_OK
            first, second = server.seen
            assert first["approval"] is None and second["approval"] == APPROVAL_ID
            assert first["path"] == second["path"] == "/api/v1/vsl/settle"
            assert first["auth"] == f"Token {BUILD_KEY}"
            assert first["key"] == second["key"] == "order-1" and first["body"] == second["body"]
        finally:
            server.httpd.shutdown()

    @pytest.mark.parametrize("issuer", [[approval_required("https://elsewhere.example/approve")]], indirect=True)
    def test_an_approval_page_off_the_host_is_quoted_not_offered(self, issuer):
        with pytest.raises(ApprovalRequired) as err:
            settle("<p/>", endpoint=issuer.vsl, token=BUILD_KEY, **ARGS)
        assert '"https://elsewhere.example/approve"' in str(err.value) and "is not on" in str(err.value)

    @pytest.mark.parametrize(
        "issuer, words",
        [
            ([(403, {"error": "x", "error_type": "approval_denied"})], "declined"),
            ([(403, {"error": "x", "error_type": "approval_used"})], "used already"),
            ([(403, {"error": "x", "error_type": "approval_mismatch"})], "not for this request"),
            ([(403, {"error": "x", "error_type": "approval_expired"})], "expired"),
        ],
        indirect=["issuer"],
    )
    def test_an_ended_approval_says_which(self, issuer, words):
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=issuer.vsl, token=BUILD_KEY, approval_id=APPROVAL_ID, **ARGS)
        assert words in str(err.value) and not isinstance(err.value, ApprovalRequired)

    @pytest.mark.parametrize("issuer", [[]], indirect=True)
    def test_a_malformed_approval_id_is_refused_before_any_request(self, issuer):
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=issuer.vsl, token=BUILD_KEY, approval_id="two words", **ARGS)
        assert err.value.code == "approval_id_invalid" and issuer.seen == []

    @pytest.mark.parametrize(
        "issuer",
        [[(403, {"error": "This API key's spending limit is reached.", "error_type": "key_spend_limit"})]],
        indirect=True,
    )
    def test_a_key_past_its_limit_says_so(self, issuer):
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=issuer.vsl, token=BUILD_KEY, **ARGS)
        assert err.value.code == "key_spend_limit" and "spending limit" in str(err.value)


class TestCallers:
    @pytest.mark.parametrize("issuer", [[approval_required("/mcp/approve/x/")]], indirect=True)
    def test_mcp_settle_returns_the_approval_as_a_result(self, issuer, monkeypatch):
        monkeypatch.setattr(mcp_server, "_ISSUER_ENDPOINT", issuer.vsl)
        monkeypatch.setattr(mcp_server, "_ISSUER_TOKEN", BUILD_KEY)
        result = mcp_server._handle_settle({"payload": "<p/>", **ARGS, "idempotency_key": "k-1"})
        assert result["settled"] is False and result["approval_required"] is True
        assert result["approval_id"] == APPROVAL_ID and result["idempotency_key"] == "k-1"
        assert result["estimated_cost_credits"] == 1000

    @pytest.mark.parametrize("issuer", [[(201, VSL_OK)]], indirect=True)
    def test_mcp_settle_sends_the_approval_id(self, issuer, monkeypatch):
        monkeypatch.setattr(mcp_server, "_ISSUER_ENDPOINT", issuer.vsl)
        monkeypatch.setattr(mcp_server, "_ISSUER_TOKEN", BUILD_KEY)
        result = mcp_server._handle_settle({"payload": "<p/>", **ARGS, "approval_id": APPROVAL_ID})
        assert result["settled"] is True and issuer.seen[0]["approval"] == APPROVAL_ID

    @pytest.mark.parametrize("issuer", [[(201, RUNTIME_OK)]], indirect=True)
    def test_cli_settle_with_a_run_key_prints_the_credits(self, issuer, tmp_path, capsys):
        payload = tmp_path / "p.xml"
        payload.write_text("<p><current-state>draft</current-state></p>")
        code = cli.main([
            "settle", str(payload), "--endpoint", issuer.vsl, "--token", RUN_KEY,
            "--target-state", "final", "--condition", '{"on": "x"}',
            "--party", "https://a.example/k", "--party", "https://b.example/k",
            "--approval-id", APPROVAL_ID,
        ])
        assert code == 0
        assert issuer.seen[0]["path"] == "/api/v1/runtime/settle"
        assert issuer.seen[0]["approval"] == APPROVAL_ID
        assert "charged 1000 credits, balance 9000 credits" in capsys.readouterr().err
