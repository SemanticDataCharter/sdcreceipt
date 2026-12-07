#
# Copyright (c) 2025, Axius SDC, Inc.
# Licensed under the Apache License, Version 2.0.
#
"""
The party side: hold a key, publish it, sign a trigger.

A settlement identifies each party by a ``key_id`` that **the party controls**,
either an ``https://`` URL or a ``did:web:`` identifier. That keeps
verification independent of the issuer, and it means the party has to publish
one JSON file. This module reduces that to a single command.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from sdcreceipt.verify import parse_instant, trigger_message

#: Owner read/write only. A private key readable by other accounts on a shared
#: machine is a private key you no longer control.
PRIVATE_KEY_MODE = stat.S_IRUSR | stat.S_IWUSR


class PartyError(Exception):
    """Raised when key material or a settlement is not usable."""


def generate_key() -> ec.EllipticCurvePrivateKey:
    """A P-256 key, which is what ES256 means."""
    return ec.generate_private_key(ec.SECP256R1())


def private_key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    """
    Serialize a private key, unencrypted.

    Unencrypted is a deliberate, narrow choice: a passphrase this tool prompts
    for would be typed into scripts and CI, which is worse than a file with
    correct permissions and an honest warning. Use a KMS or an HSM if the key
    matters more than that, and this tool will sign with whatever key you
    hand it.
    """
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_pem(key) -> str:
    public = key.public_key() if hasattr(key, "public_key") else key
    return public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def write_private_key(key: ec.EllipticCurvePrivateKey, path: Path) -> Path:
    """
    Write a private key with owner-only permissions, refusing to clobber.

    ★ Created with the final mode, not chmod'ed after. Until 4.2.2 the file
    was written with the process umask and tightened a moment later, which
    left a window in which another account on a shared machine could read
    it. `O_EXCL` also makes the refusal to overwrite atomic rather than a
    check followed by a write.
    """
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_KEY_MODE)
    except FileExistsError:
        raise PartyError(
            f"{path} already exists. Refusing to overwrite a private key: if "
            "it is in use, replacing it invalidates every signature made with "
            "it. Move it aside deliberately if you mean to rotate."
        ) from None
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_key_pem(key))
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    # The umask cannot widen the mode passed to open(), but a permissive one
    # cannot be relied on to narrow it either, so set it explicitly as well.
    os.chmod(path, PRIVATE_KEY_MODE)
    return path


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    """
    Load a P-256 private key, warning if the file is readable by others.

    The warning is a `UserWarning`, so a caller that wants it fatal can turn
    warnings into errors and one that has its own policy can filter it.
    """
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError as exc:
        raise PartyError(f"Could not read a private key from {path}: {exc}") from exc
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        import warnings

        warnings.warn(
            f"{path} is readable by other accounts (mode {mode:04o}). A "
            "private key readable by others is a private key you no longer "
            f"control; chmod {PRIVATE_KEY_MODE:o} it.",
            UserWarning,
            stacklevel=2,
        )

    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except Exception as exc:
        raise PartyError(f"Could not read a private key from {path}: {exc}") from exc

    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise PartyError(
            f"{path} is not an ECDSA P-256 key, which is the only curve VSL "
            "signatures use (alg ES256)."
        )
    return key


def key_document(key, key_id: str, *, not_before: str | None = None) -> dict[str, Any]:
    """
    The document a party publishes at their ``key_id``.

    Shaped like the issuer's published key set so one verifier reads both,
    window included: ``not_before`` is when the key was made (now, unless
    given) and ``not_after`` is null while the key is in use. A verifier fails
    a trigger whose key's ``not_after`` is at or before the Receipt's
    ``timestamp``, so setting it when the key is retired keeps every earlier
    trigger verifying and stops the key from authorizing anything newer.
    """
    if not_before is None:
        from datetime import datetime, timezone

        not_before = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    parse_instant(not_before)  # the Z form a verifier requires, or ValueError
    return {
        "issuer": key_id,
        "keys": [
            {
                "key_id": key_id,
                "algorithm": "EC_SIGN_P256_SHA256",
                "alg": "ES256",
                "public_key_pem": public_key_pem(key),
                "status": "active",
                "not_before": not_before,
                "not_after": None,
            }
        ],
    }


def publication_path(key_id: str) -> str:
    """
    Where the key document has to be reachable for `key_id` to resolve.

    Returned so `init` can tell the operator exactly what to publish, rather
    than leaving them to infer it from a specification.
    """
    if key_id.startswith("https://"):
        return key_id
    if key_id.startswith("did:web:"):
        remainder = key_id[len("did:web:"):]
        segments = remainder.split(":")
        domain = segments[0].replace("%3A", ":")
        if len(segments) == 1:
            return f"https://{domain}/.well-known/did.json"
        return f"https://{domain}/{'/'.join(segments[1:])}/did.json"
    raise PartyError(
        f"Unsupported key_id {key_id!r}. It must be an https URL or a did:web "
        "identifier, so that you control it and verification does not route "
        "through the issuer."
    )


#: The checks that establish a Receipt as the issuer's, run before a trigger is
#: signed for it. The trigger and completeness checks are not among them: a
#: settlement awaiting this trigger is not complete yet.
ISSUER_CHECKS = ("shape", "version", "receipt_hash", "signatures", "signatures.algorithms")


def check_issued(receipt: Any, issuer_keys: KeySet | dict) -> None:
    """
    Refuse a Receipt that is not the issuer's, or that accepts no triggers.

    Runs the issuer-side checks of `verify` against the issuer's key document:
    the shape and version, ``receipt_hash``, and every issuer signature with
    its key's status and window. A Receipt whose decision is ``DENY`` is
    refused as well, since it accepts no triggers.

    Raises:
        PartyError: Naming the first check that failed.
    """
    from sdcreceipt.verify import verify

    if not isinstance(receipt, dict):
        raise PartyError("A Receipt is a JSON object.")
    if not issuer_keys:
        raise PartyError("No issuer keys were given, so the Receipt cannot be checked before signing.")
    result = verify(receipt, issuer_keys=issuer_keys)
    issuer = [c for c in result.checks if c.name in ISSUER_CHECKS or c.name.startswith("signature[")]
    failed = [c for c in issuer if not c.passed]
    if failed or not issuer:
        first = failed[0] if failed else None
        raise PartyError(
            "Not signing: the Receipt does not verify against the issuer's key document"
            + (f" ({first.name}: {first.detail})." if first else ".")
        )
    decision = (receipt.get("governance") or {}).get("decision")
    if decision == "DENY":
        raise PartyError(
            "Not signing: the issuer's decision on this Receipt is DENY, and a DENY Receipt accepts no triggers."
        )


def sign_trigger(
    key: ec.EllipticCurvePrivateKey,
    receipt: dict[str, Any],
    key_id: str,
    *,
    issuer_keys: KeySet | dict | None = None,
) -> dict[str, Any]:
    """
    Produce a trigger for a Receipt, after checking the Receipt is the issuer's.

    Signs ``{condition_hash, receipt_id}``. Both are fixed before either party
    signs, so the two can sign alone and in any order, while the signature
    still cannot be replayed into another settlement.

    Args:
        key: The party's private key.
        receipt: The Receipt being triggered.
        key_id: The party's key_id, as listed on the settlement.
        issuer_keys: The issuer's published key document, as a
            :class:`KeySet`. The Receipt is checked against it first
            (:func:`check_issued`), and ``receipt_id`` and ``condition_hash``
            are read from the Receipt that verified. Omitting it signs without
            that check and raises a ``DeprecationWarning``; it will be required
            in 5.0.

    Raises:
        PartyError: If the Receipt does not verify against `issuer_keys`, its
            decision is DENY, or `key_id` is not a party to this settlement.
    """
    if issuer_keys is None:
        import warnings

        warnings.warn(
            "sign_trigger without issuer_keys signs a Receipt that has not been checked against the "
            "issuer's key document. Pass issuer_keys; it will be required in 5.0.",
            DeprecationWarning,
            stacklevel=2,
        )
    if not isinstance(receipt, dict):
        raise PartyError("A Receipt is a JSON object.")
    settlement = receipt.get("settlement")
    if not settlement:
        raise PartyError("This Receipt has no settlement block to trigger.")
    if issuer_keys is not None:
        check_issued(receipt, issuer_keys)

    parties = settlement.get("parties", [])
    if key_id not in parties:
        raise PartyError(
            f"{key_id} is not a party to this settlement. Listed parties:\n  "
            + "\n  ".join(parties)
        )

    already = {t.get("key_id") for t in settlement.get("triggers", [])}
    if key_id in already:
        raise PartyError(
            f"{key_id} has already triggered this settlement. A second "
            "trigger adds no authorization."
        )

    message = trigger_message(receipt["receipt_id"], settlement["condition_hash"])
    der = key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)

    import base64

    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    signature = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    from datetime import datetime, timezone

    return {
        "receipt_id": receipt["receipt_id"],
        "key_id": key_id,
        "signature": signature,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


class KeySet(dict):
    """
    ``{key_id: public_key}`` plus what the key document said about each key.

    A plain dict would lose ``status``. A key the document marks ``revoked``
    must not verify anything, and before 4.2.2 it verified like an active one
    because only the PEM was kept.
    """

    def __init__(self) -> None:
        super().__init__()
        self.status: dict[str, str] = {}
        #: ``{key_id: {"not_before": str | None, "not_after": str | None}}``
        #: for every key whose document states either bound. Kept as the
        #: document wrote them; each was checked to be the ``Z`` form on load.
        self.windows: dict[str, dict[str, str | None]] = {}

    def revoked(self, key_id: str) -> bool:
        return self.status.get(key_id, "active") == "revoked"

    def window(self, key_id: str) -> dict[str, str | None] | None:
        """The validity window the key document published for this key, or None if it stated none."""
        return self.windows.get(key_id)

    def merge(self, other: "KeySet") -> "KeySet":
        self.update(other)
        self.status.update(other.status)
        self.windows.update(getattr(other, "windows", {}))
        return self

    def add_document(self, other: "KeySet", source: str) -> "KeySet":
        """
        Add one key document's keys, refusing any key_id already held.

        ★ ``merge`` is last-wins: a document read later could replace a key
        an earlier one published under the same key_id, or clear its
        ``revoked`` status, and the verifier would never know (Lee, 4.3.x
        review, F-02). A verifier holding several documents uses this
        instead. A key_id is one key, published once; two documents claiming
        it is a conflict to be resolved by a person, not by load order.
        """
        clash = sorted(set(self) & set(other))
        if clash:
            raise PartyError(
                f"{source} publishes key_id {clash[0]!r}, which another key document "
                "already supplied. A key_id must come from exactly one document; "
                "refusing rather than letting one replace the other."
            )
        return self.merge(other)


def _public_key(pem: Any, key_id: str):
    """
    Load one PEM and insist it is the key type the signatures require.

    ★ ES256 means ECDSA over P-256, and `verify` asks the key object to check
    an ECDSA signature. Handing it an RSA or Ed25519 key raised a `TypeError`
    from deep inside `cryptography` (Lee, F-02); worse, a key on another curve
    would make a verification "succeed" against a key nobody claimed to sign
    with. The curve is checked here, once, for every key that enters. Since
    Receipt 1.1 an issuer also publishes an ML-DSA-65 key (`alg` ML-DSA-65),
    which is the other type admitted; `verify` checks that a signature's key
    is the type its `alg` needs.
    """
    if not isinstance(pem, str):
        raise PartyError(f"Key {key_id!r}: public_key_pem must be a PEM string.")
    try:
        key = serialization.load_pem_public_key(pem.encode("ascii"))
    except Exception as exc:
        raise PartyError(f"Key {key_id!r}: not a readable PEM public key ({exc}).") from exc
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:  # cryptography < 48
        mldsa = None
    if mldsa is not None and isinstance(key, mldsa.MLDSA65PublicKey):
        return key
    raise PartyError(
        f"Key {key_id!r} is not an ECDSA P-256 or an ML-DSA-65 public key. ES256 "
        "signatures can only be checked against P-256 and ML-DSA-65 signatures "
        "against ML-DSA-65, so this key cannot verify a Receipt and will not be loaded."
    )


def _window(entry: dict[str, Any], key_id: str) -> dict[str, str | None] | None:
    """
    The ``not_before`` / ``not_after`` a key entry states, or None if neither.

    ★ A bound that is present and not the RFC 3339 UTC ``Z`` form the
    Receipt's own ``timestamp`` uses refuses the document, as a key listed
    twice does: two verifiers must not read one window two ways. A revoked
    key's window is not read, because a revoked key fails whatever its
    window says (the conformance kit's assembly drops it altogether).
    """
    window = {bound: entry.get(bound) for bound in ("not_before", "not_after")}
    for bound, value in window.items():
        if value is not None:
            try:
                parse_instant(value)
            except ValueError as exc:
                raise PartyError(f"Key {key_id!r} {bound}: {exc}.") from None
    return window if any(v is not None for v in window.values()) else None


def load_key_set(document: Any) -> KeySet:
    """
    Turn a published key document into a :class:`KeySet`.

    Accepts the issuer key-set shape and a did:web DID document, so a party
    does not have to publish a second document just for this tool. Every key
    is checked to be ECDSA P-256; a key marked ``revoked`` is kept, and
    recorded as revoked, so a signature made with it fails for that reason
    rather than as "no key held".
    Each key's ``not_before`` / ``not_after`` is kept as its window.
    """
    if not isinstance(document, dict):
        raise PartyError(
            "A key document is a JSON object with a `keys` array (key_id, "
            "public_key_pem) or a DID document with verificationMethod."
        )
    keys = KeySet()

    entries = document.get("keys", [])
    if not isinstance(entries, list):
        raise PartyError("`keys` must be an array.")
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        pem = entry.get("public_key_pem")
        key_id = entry.get("key_id")
        if pem and isinstance(key_id, str):
            if key_id in keys:
                # The same last-wins problem inside one document (F-02).
                raise PartyError(f"Key {key_id!r} is listed more than once in one key document.")
            keys[key_id] = _public_key(pem, key_id)
            status = entry.get("status")
            if isinstance(status, str):
                keys.status[key_id] = status
            if status != "revoked":
                window = _window(entry, key_id)
                if window:
                    keys.windows[key_id] = window

    methods = document.get("verificationMethod", [])
    if not isinstance(methods, list):
        raise PartyError("`verificationMethod` must be an array.")
    for method in methods:
        if not isinstance(method, dict):
            continue
        pem = method.get("publicKeyPem")
        key_id = method.get("id")
        if pem and isinstance(key_id, str):
            if key_id in keys:
                # One key_id, one entry, across `keys` and `verificationMethod`
                # alike: a repeat would replace the earlier key and inherit its
                # status and window.
                raise PartyError(f"Key {key_id!r} is listed more than once in one key document.")
            keys[key_id] = _public_key(pem, key_id)

    if not keys:
        raise PartyError(
            "No usable keys in that document. Expected a `keys` array with "
            "key_id and public_key_pem, or a DID document verificationMethod."
        )
    return keys


def strict_json_loads(text: str):
    """
    ``json.loads``, refusing what two parsers could read differently.

    ★ Python keeps the last of two identical object keys; another
    implementation may keep the first, and then the two read different
    documents from the same bytes (Lee, 4.3.x review, F-06). Nesting deep
    enough to exhaust the parser is refused as a ValueError rather than
    surfacing as a RecursionError traceback (F-05).
    """
    def no_duplicates(pairs):
        seen = {}
        for key, value in pairs:
            if key in seen:
                raise ValueError(f"duplicate object key {key!r}")
            seen[key] = value
        return seen

    try:
        return json.loads(text, object_pairs_hook=no_duplicates)
    except RecursionError:
        raise ValueError("nested too deeply to read") from None


def load_key_set_file(path: Path) -> KeySet:
    try:
        return load_key_set(strict_json_loads(path.read_text()))
    except ValueError as exc:  # JSONDecodeError is a ValueError
        raise PartyError(f"{path} is not valid JSON: {exc}") from exc
    except FileNotFoundError:
        raise PartyError(f"no key document at {path}") from None
