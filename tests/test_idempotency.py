#
# Copyright (c) 2025, Axius SDC, Inc.
# Licensed under the Apache License, Version 2.0.
#
"""
Settle accepts an Idempotency-Key header; a repeated request with the same key
returns the first response. These tests hold the client to its side: one key
per call, the same key and the same bytes on every retry, 409 waited out,
a caller's key passed through, an unusable key named before any request.
"""

import http.server
import json
import threading
import time
import uuid

import pytest

from sdcreceipt import issue, mcp_server
from sdcreceipt.issue import SettleError, check_idempotency_key, settle

ARGS = dict(
    token="t",
    current_state="draft",
    target_state="final",
    condition={"on": "goods received"},
    parties=["https://a.example/k", "https://b.example/k"],
)
OK = {"receipt": {"version": "1.1", "receipt_id": "r-1"}, "wallet": {"charged": 1000, "balance": 5}}


class Scripted:
    """A loopback issuer that answers each POST with the next scripted step and records what arrived."""

    def __init__(self, steps):
        steps = list(steps)
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                seen.append({"key": self.headers.get("Idempotency-Key"), "body": self.rfile.read(length)})
                step = steps.pop(0) if steps else (200, OK, {})
                if step == "hang":
                    time.sleep(0.5)
                    step = (200, OK, {})
                status, body, headers = step
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/settle"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


@pytest.fixture
def slept(monkeypatch):
    waits = []
    monkeypatch.setattr(issue, "_sleep", waits.append)
    return waits


@pytest.fixture
def issuer(request):
    server = Scripted(getattr(request, "param", []))
    yield server
    server.httpd.shutdown()


def in_progress():
    return (409, {"error": "still running", "code": "idempotency_in_progress"}, {"Retry-After": "5"})


class TestKey:
    def test_a_key_is_sent_and_is_a_uuid(self, issuer, slept):
        settle("<p/>", endpoint=issuer.url, **ARGS)
        uuid.UUID(issuer.seen[0]["key"])

    def test_each_call_gets_its_own_key(self, issuer, slept):
        settle("<p/>", endpoint=issuer.url, **ARGS)
        settle("<p/>", endpoint=issuer.url, **ARGS)
        assert issuer.seen[0]["key"] != issuer.seen[1]["key"]

    def test_a_callers_key_passes_through_unchanged(self, issuer, slept):
        settle("<p/>", endpoint=issuer.url, idempotency_key="order-42/settle", **ARGS)
        assert issuer.seen[0]["key"] == "order-42/settle"

    @pytest.mark.parametrize("bad", ["   ", "x" * 256, "café", "tab\there"])
    def test_an_unusable_key_is_refused_before_any_request(self, issuer, slept, bad):
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=issuer.url, idempotency_key=bad, **ARGS)
        assert err.value.code == "idempotency_key_invalid"
        assert issuer.seen == []

    def test_whitespace_is_trimmed_as_the_issuer_does(self):
        assert check_idempotency_key("  k-1 ") == "k-1"


class TestRetries:
    @pytest.mark.parametrize("issuer", [[(502, {"error": "bad gateway"}, {}), (503, {"error": "busy"}, {})]], indirect=True)
    def test_a_5xx_is_retried_with_the_same_key_and_bytes(self, issuer, slept):
        assert settle("<p/>", endpoint=issuer.url, **ARGS) == OK
        assert len(issuer.seen) == 3
        assert len({s["key"] for s in issuer.seen}) == 1
        assert len({s["body"] for s in issuer.seen}) == 1
        assert slept == [1, 2]

    def test_a_timeout_is_retried_with_the_same_key_and_bytes(self, monkeypatch, slept):
        server = Scripted(["hang"])
        try:
            real = issue.open_without_redirects
            calls = []

            def first_times_out(request, *, timeout):
                calls.append(1)
                return real(request, timeout=0.1 if len(calls) == 1 else timeout)

            monkeypatch.setattr(issue, "open_without_redirects", first_times_out)
            assert settle("<p/>", endpoint=server.url, **ARGS) == OK
            assert len(server.seen) == 2
            assert server.seen[0]["key"] == server.seen[1]["key"]
            assert server.seen[0]["body"] == server.seen[1]["body"]
        finally:
            server.httpd.shutdown()

    def test_an_unreachable_issuer_names_the_key_to_rerun_with(self, slept):
        server = Scripted([])
        url = server.url
        server.httpd.shutdown()
        server.httpd.server_close()
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=url, idempotency_key="k-unreachable", **ARGS)
        assert "k-unreachable" in str(err.value)
        assert slept == [1, 2, 4]

    @pytest.mark.parametrize("issuer", [[in_progress(), in_progress()]], indirect=True)
    def test_409_in_progress_waits_retry_after_and_asks_again(self, issuer, slept):
        assert settle("<p/>", endpoint=issuer.url, **ARGS) == OK
        assert slept == [5.0, 5.0]
        assert len({s["key"] for s in issuer.seen}) == 1

    @pytest.mark.parametrize("issuer", [[in_progress()] * 20], indirect=True)
    def test_409_that_never_clears_stops_and_names_the_key(self, issuer, slept):
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=issuer.url, idempotency_key="k-busy", timeout=10, **ARGS)
        assert err.value.code == "idempotency_in_progress"
        assert "k-busy" in str(err.value)
        assert sum(slept) <= 30

    @pytest.mark.parametrize("issuer", [[(422, {"error": "reused", "code": "idempotency_key_reused"}, {})]], indirect=True)
    def test_a_reused_key_is_not_retried_and_carries_the_code(self, issuer, slept):
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=issuer.url, **ARGS)
        assert err.value.code == "idempotency_key_reused"
        assert len(issuer.seen) == 1 and slept == []

    @pytest.mark.parametrize("issuer", [[(400, {"error": "bad key", "code": "idempotency_key_invalid"}, {})]], indirect=True)
    def test_the_issuers_400_surfaces(self, issuer, slept):
        with pytest.raises(SettleError) as err:
            settle("<p/>", endpoint=issuer.url, **ARGS)
        assert err.value.code == "idempotency_key_invalid"
        assert "bad key" in str(err.value)

    @pytest.mark.parametrize("issuer", [[(200, OK, {"Idempotent-Replayed": "true"})]], indirect=True)
    def test_a_replay_is_success(self, issuer, slept):
        assert settle("<p/>", endpoint=issuer.url, idempotency_key="k-1", **ARGS) == OK


class TestSurfaces:
    def test_cli_passes_its_key(self, issuer, slept, tmp_path, monkeypatch):
        from sdcreceipt import cli

        payload = tmp_path / "p.xml"
        payload.write_text("<p/>")
        monkeypatch.setenv("SDCRECEIPT_TOKEN", "t")
        code = cli.main([
            "settle", str(payload), "--endpoint", issuer.url, "--current-state", "draft",
            "--target-state", "final", "--condition", '{"on":"x"}',
            "--party", "https://a.example/k", "--party", "https://b.example/k",
            "--idempotency-key", "cli-key-1", "--out", str(tmp_path / "r.json"),
        ])
        assert code == 0
        assert issuer.seen[0]["key"] == "cli-key-1"

    def test_cli_refuses_an_unusable_key(self, tmp_path, monkeypatch):
        from sdcreceipt import cli

        payload = tmp_path / "p.xml"
        payload.write_text("<p/>")
        monkeypatch.setenv("SDCRECEIPT_TOKEN", "t")
        with pytest.raises(SystemExit) as err:
            cli.main([
                "settle", str(payload), "--endpoint", "https://issuer.example/settle", "--current-state", "draft",
                "--target-state", "final", "--condition", '{"on":"x"}',
                "--party", "https://a.example/k", "--party", "https://b.example/k",
                "--idempotency-key", "café",
            ])
        assert "printable ASCII" in str(err.value)

    def test_mcp_returns_the_key_it_used(self, issuer, slept, monkeypatch):
        monkeypatch.setattr(mcp_server, "_ISSUER_ENDPOINT", issuer.url)
        monkeypatch.setattr(mcp_server, "_ISSUER_TOKEN", "t")
        args = {k: v for k, v in ARGS.items() if k != "token"}
        first = mcp_server._handle_settle({"payload": "<p/>", **args})
        uuid.UUID(first["idempotency_key"])
        again = mcp_server._handle_settle({"payload": "<p/>", **args, "idempotency_key": first["idempotency_key"]})
        assert again["idempotency_key"] == first["idempotency_key"]
        assert issuer.seen[0]["key"] == issuer.seen[1]["key"]
        assert issuer.seen[0]["body"] == issuer.seen[1]["body"]


@pytest.mark.parametrize("issuer", [[(503, {"error": "busy"}, {})] * 4], indirect=True)
def test_a_5xx_after_the_retries_names_the_key(issuer, slept):
    with pytest.raises(SettleError) as err:
        settle("<p/>", endpoint=issuer.url, idempotency_key="k-5xx", **ARGS)
    assert "k-5xx" in str(err.value)
    assert len(issuer.seen) == 4
