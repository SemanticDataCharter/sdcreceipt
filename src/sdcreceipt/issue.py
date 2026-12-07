#
# Copyright (c) 2025, Axius SDC, Inc.
# Licensed under the Apache License, Version 2.0.
#
"""
Issuing a Receipt: the one thing here that needs an account.

Every other verb in this tool works with nothing from us. `verify` needs no
network at all. This one posts to a VSL issuer, which means an endpoint, a
token, and a balance, and it is worth being blunt about that rather than
blurring the line the rest of the package draws.

★ Why it belongs here anyway. Before this, getting a Receipt meant
hand-building a POST with five fields, two of which are not guessable:
`condition` is hashed and never stored, and `current_state`/`target_state` come
from a governance workflow defined in a schema that lives on the server. A tool
that handled everything *after* a Receipt existed and nothing about obtaining
one left the first step as the hardest.

The rejection path matters as much as the happy one. A VSL issuer answers a bad
transition with the states that would have worked, and `SettleRejected` carries
that through instead of flattening it to a status code.
"""

from __future__ import annotations

import json
import math
import time
import uuid
from typing import Any

DEFAULT_ENDPOINT = "https://sdcstudio.axius-sdc.com/api/v1/vsl/settle"

#: The header settle accepts; a repeated request with the same key returns the first response.
IDEMPOTENCY_HEADER = "Idempotency-Key"
IDEMPOTENCY_KEY_MAX = 255
#: Retries after a timeout, a dropped connection or a 5xx, with the same key and the same bytes.
RETRIES = 3
_BACKOFF_SECONDS = (1, 2, 4)
#: The longest single wait a Retry-After may ask for.
_RETRY_AFTER_CAP = 30
#: The most times a 409 "still in progress" is asked again, whatever the waits add up to.
IN_PROGRESS_ATTEMPTS = 20
_sleep = time.sleep

#: Fields the issuer requires, in the order a person is asked for them.
REQUIRED = ("current_state", "target_state", "condition", "parties")


class SettleError(Exception):
    """Issuing failed for a reason that is not a governance rejection."""

    def __init__(self, message: str, *, code: str = ""):
        super().__init__(message)
        #: The issuer's error code when it sent one (e.g. ``idempotency_key_reused``), else "".
        self.code = code


def new_idempotency_key() -> str:
    """A fresh key for one settle call: a random UUID."""
    return str(uuid.uuid4())


def check_idempotency_key(key: str) -> str:
    """
    The key as the issuer will read it: trimmed, 1 to 255 printable ASCII characters.

    Checked before the request so a bad key is named here rather than spent on a round trip.
    """
    trimmed = key.strip()
    if not trimmed or len(trimmed) > IDEMPOTENCY_KEY_MAX or not all(" " <= c <= "~" for c in trimmed):
        raise SettleError(
            f"The idempotency key must be 1 to {IDEMPOTENCY_KEY_MAX} printable ASCII characters.",
            code="idempotency_key_invalid",
        )
    return trimmed


def split_response(response: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Separate the Receipt from the rest of an issuer's settle response.

    ★ An issuer answers with an envelope: the signed Receipt under ``receipt``,
    beside ``governance`` (the decision and the workflow), ``verification``
    (how to check it) and ``wallet`` (the charge). Only the Receipt is the
    artifact a party verifies, triggers and passes on. Until 4.2.3 the CLI wrote
    the whole envelope to ``--out``, so ``verify`` and ``trigger`` refused the
    file and the receipt id printed blank.

    A response that is already a bare Receipt (it has ``version`` and no
    ``receipt``) is returned as the Receipt with empty metadata, so an issuer
    that answers either way works.
    """
    inner = response.get("receipt")
    if isinstance(inner, dict):
        meta = {k: v for k, v in response.items() if k != "receipt"}
        return inner, meta
    return response, {}


def payload_current_state(payload: str) -> str:
    """
    The value of the payload's ``<current-state>`` element, or "" if it has none.

    ★ The issuer treats the instance's ``<current-state>`` as authoritative, so
    it is the right default for ``current_state`` rather than a question the
    person has to answer from memory. Read with a pattern, not an XML parser:
    this is a convenience default, and it should not add a parser's attack
    surface to a verb that otherwise only reads the file and posts it.
    """
    import re

    match = re.search(
        r"<(?:[A-Za-z_][\w.-]*:)?current-state\s*>\s*([^<]*?)\s*</(?:[A-Za-z_][\w.-]*:)?current-state\s*>",
        payload,
    )
    return match.group(1) if match else ""


def check_endpoint(url: str, *, what: str = "endpoint") -> str:
    """
    Refuse to send a token, or a signature, anywhere but over HTTPS.

    ★ `--endpoint http://…` would put the API token on the wire in clear
    (Lee, F-07), and a typo is the likeliest way to get there. Loopback is
    the one exception, because a local issuer under development has no
    certificate and no wire.
    """
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme == "https" and host:
        return url
    if parts.scheme == "http" and host in ("localhost", "127.0.0.1", "::1"):
        return url
    raise SettleError(
        f"Refusing {what} {url!r}: it must be an https:// URL (or http:// on "
        "localhost for a local issuer). Anything sent to it carries a token or "
        "a signature, and a plaintext hop discloses it."
    )


def open_without_redirects(request, *, timeout: float):
    """
    Send ``request`` and refuse to follow a redirect.

    ★ ``check_endpoint`` vets the URL a person typed, and urllib's default
    opener then follows any redirect the server answers with, to a host
    nobody checked, possibly over plain http, carrying the ``Authorization``
    header with it (Lee, 4.3.3 review, F-14). An issuer endpoint has no
    reason to redirect a POST, so a redirect is an error that names where it
    pointed, and the person decides whether to use that URL directly.
    """
    import urllib.error
    import urllib.request

    def refuse(url, code, newurl):
        return SettleError(
            f"{url} answered {code} with a redirect to {newurl!r}; refusing "
            "to follow it, because the request carries a token or a signature and "
            "the new host was never checked. If that is the right address, use it "
            "directly."
        )

    class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise refuse(req.full_url, code, newurl)

    try:
        return urllib.request.build_opener(_RefuseRedirect).open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        # A 3xx the handler does not know (308 before Python 3.11) arrives here
        # unfollowed; it is still a redirect, and still refused by name.
        if 300 <= exc.code < 400:
            raise refuse(request.full_url, exc.code, exc.headers.get("Location", "")) from exc
        raise


class SettleRejected(SettleError):
    """
    The issuer refused the transition, and said what it would have accepted.

    Kept distinct from `SettleError` because it is the recoverable one: the
    caller asked for a transition that does not exist, and the answer contains
    the ones that do.
    """

    def __init__(self, body: dict[str, Any]):
        super().__init__(body.get("error", "The issuer rejected the transition."), code=body.get("code") or "")
        self.body = body
        self.current_state = body.get("current_state", "")
        self.allowed = body.get("allowed_transitions") or []
        self.workflow = body.get("workflow") or []
        self.hint = body.get("hint", "")
        #: False when the model constrains no states at all, in which case the
        #: refusal came from a different governance dimension and telling
        #: someone to fix their state would send them the wrong way.
        self.defines_states = body.get("model_defines_workflow_states", True)

    def explain(self) -> str:
        """The rejection as a person should read it."""
        lines = [str(self)]
        if self.hint:
            lines += ["", self.hint]
        if self.allowed:
            targets = ", ".join(
                t.get("target_state", str(t)) if isinstance(t, dict) else str(t)
                for t in self.allowed
            )
            lines += ["", f"From {self.current_state!r} you can go to: {targets}"]
        if self.workflow:
            lines += ["", "This model's workflow:"]
            for path in self.workflow:
                states = " -> ".join(path.get("states", []))
                lines.append(f"  {path.get('path', '(unnamed)')}: {states}")
        return "\n".join(lines)


def settle(
    payload: str,
    *,
    endpoint: str,
    token: str,
    current_state: str,
    target_state: str,
    condition: dict[str, Any],
    parties: list[str],
    previous_receipt_id: str = "",
    timeout: int = 60,
    idempotency_key: str = "",
) -> dict[str, Any]:
    """
    Ask a VSL issuer to validate, govern, attest and sign one exchange.

    Args:
        payload: The SDC4 XML instance, as text.
        endpoint: The issuer's settle URL.
        token: An API token for that issuer.
        current_state: The workflow state the payload is in.
        target_state: The state being transitioned to.
        condition: The release condition. Hashed by the issuer and never
            stored, so it may hold terms neither party wants published.
        parties: At least two `key_id` URIs, each controlled by its party.
        previous_receipt_id: Chain this settlement onto an earlier one.
        timeout: Seconds to wait for each attempt.
        idempotency_key: Sent as the ``Idempotency-Key`` header. A repeated
            request with the same key returns the first response, so a caller
            that retries the whole call passes the same key again. When empty,
            one is generated for this call.

    ★ Every retry inside this call (a timeout, a dropped connection, a 5xx, a
    409 while the first attempt is still running) resends the same key and the
    same bytes. A new key, or a body serialized again, would be a different
    request to the issuer.

    Raises:
        SettleRejected: The transition was refused, with what would work.
        SettleError: Anything else, including transport failures. ``code``
            carries the issuer's error code when it sent one.
    """
    if len(set(parties)) < 2:
        # Caught here rather than after a round trip, and stated as the reason
        # rather than the rule: a settlement with one party is a signature.
        raise SettleError(
            f"A settlement needs at least two distinct parties; got {len(set(parties))}. "
            "Each is a key_id URI that party controls, which is what lets a "
            "verifier check their signature without asking us."
        )

    endpoint = check_endpoint(endpoint)
    key = check_idempotency_key(idempotency_key) if idempotency_key else new_idempotency_key()

    body = {
        "payload": payload,
        "current_state": current_state,
        "target_state": target_state,
        "condition": condition,
        "parties": parties,
    }
    if previous_receipt_id:
        body["previous_receipt_id"] = previous_receipt_id
    data = json.dumps(body).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Token {token}",
        IDEMPOTENCY_HEADER: key,
    }

    import urllib.error
    import urllib.request

    failures = 0
    waited = 0.0
    in_progress = 0
    while True:
        request = urllib.request.Request(endpoint, data=data, headers=headers, method="POST")
        try:
            with open_without_redirects(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
            if not isinstance(parsed, dict):
                parsed = None
            code = (parsed or {}).get("code") or ""

            if exc.code == 409 and code == "idempotency_in_progress":
                # The first attempt is still running at the issuer; waiting and
                # asking again with the same key returns its response.
                pause = _retry_after(exc.headers.get("Retry-After"), 5)
                # Bounded by count as well as by time: a Retry-After of 0 adds
                # nothing to `waited`.
                if in_progress < IN_PROGRESS_ATTEMPTS and waited + pause <= max(timeout, 30):
                    waited += pause
                    in_progress += 1
                    _sleep(pause)
                    continue
                raise SettleError(
                    f"{endpoint} is still working on this request. Run it again with "
                    f"the same idempotency key ({key}) to get its response.",
                    code=code,
                ) from exc
            if exc.code >= 500 and failures < RETRIES:
                _sleep(_retry_after(exc.headers.get("Retry-After"), _BACKOFF_SECONDS[failures]))
                failures += 1
                continue

            if parsed is None:
                message = f"{exc.code} from {endpoint}: {raw[:400]}"
                if exc.code >= 500:
                    message += f" Run it again with the same idempotency key ({key}) to get the first response."
                raise SettleError(message) from exc
            if exc.code == 422 and "allowed_transitions" in parsed:
                raise SettleRejected(parsed) from exc
            if exc.code == 401:
                raise SettleError(
                    f"{endpoint} rejected the token. Issuing is the one verb here "
                    "that needs an account; everything else works without one."
                ) from exc
            if exc.code == 402:
                raise SettleError(
                    f"Insufficient balance at {endpoint}: {parsed.get('error', raw[:200])}",
                    code=code,
                ) from exc
            message = f"{exc.code} from {endpoint}: {parsed.get('error', raw[:400])}"
            if exc.code >= 500:
                message += f" Run it again with the same idempotency key ({key}) to get the first response."
            raise SettleError(message, code=code) from exc
        except SettleError:
            raise
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            if failures < RETRIES:
                _sleep(_BACKOFF_SECONDS[failures])
                failures += 1
                continue
            reason = getattr(exc, "reason", exc)
            raise SettleError(
                f"Could not reach {endpoint}: {reason}. Run it again with the same "
                f"idempotency key ({key}) to get the first response."
            ) from exc
        except Exception as exc:
            # Whatever went wrong after the request may have been sent, the
            # caller still needs the key to recover the first response.
            raise SettleError(
                f"Settling at {endpoint} failed ({type(exc).__name__}: {exc}). Run it again "
                f"with the same idempotency key ({key}) to get the first response."
            ) from exc


def _retry_after(value: str | None, default: float) -> float:
    """
    Seconds a Retry-After header asks for (the delta form), capped.

    ``default`` when absent, unreadable, negative or not a finite number.
    """
    try:
        seconds = float(value) if value is not None else default
    except ValueError:
        seconds = default
    if not math.isfinite(seconds) or seconds < 0:
        seconds = default
    return min(seconds, _RETRY_AFTER_CAP)
