# VSL conformance kit (1.5)

*The issuer builds this kit and copies it here, unchanged, so anyone can check a verifier against it without an
account. `sdcreceipt`'s own suite runs every vector, every key-document case and every condition case (`tests/test_conformance.py`).*

Everything needed to build a Settlement Receipt verifier **and prove it is
correct**, without asking us and without trusting us.

This document is ordered deliberately: **how to check an implementation comes
before how to write one.** A verifier that is subtly wrong does not fail
loudly, it accepts bad receipts, and that is worse than having no verifier
because it manufactures confidence. Run the vectors first.

---

## 1. Start here: prove your implementation is correct

`manifest.json` lists every vector, what it should do, and why.

```
for each vector in manifest.json:
    evidence = keys.json + governance-receipt.json + payload.xml
    schema   = the schema the vector's own `version` names (1.0 or 1.1)
    if vector.key_documents:            # kit 1.2, see below
        replace keys.json with the keys and windows those documents give
    for each name in vector.withhold:   # usually absent
        drop that piece of evidence

    if vector.chain is present:         # kit 1.2, see below; [] still counts
        result = your_chain_verifier(<file>, held = vector.chain, evidence)
    else:
        result = your_verifier(<file>, evidence)

    if vector.expect == "valid":    result must PASS
    if vector.expect == "invalid":  result must FAIL, on vector.breaks
```

**A runner that does not implement `chain` or `key_documents` must report
those vectors as not run, never as passed.** Run without its chain, a chain
vector's Receipt verifies on its own; run with `keys.json`, a key-window
vector's does too. Either way the check the vector exists for never ran.

**`withhold` matters.** A vector that names it must be run *without* the
evidence it lists. The runner used to supply every key to every vector, so the
one arrangement that broke the verifier, a settled Receipt checked without
party keys, could not be expressed, and the defect shipped (see the last row
below).

**Failing an `invalid` vector for the wrong reason does not count.** That is
the difference between "my code rejected it" and "my code rejected it for the
reason that matters," and only the second means the bug is caught.

You are conformant when all 28 vectors and all 5 key-document cases (below) behave as documented, and, if
your tool derives `condition_hash` from a Settlement Condition record, all 15 condition cases (kit 1.3 and 1.4, below). Our own kit build refuses
to write a vector that does not, so the file you have has been held to the
same standard.

### What each vector is for

Every `invalid` vector is **a mistake that was actually made building VSL**,
not a hypothetical. That is what makes this a regression suite rather than a
demonstration.

| Vector | Expect | What it catches |
|---|---|---|
| `valid-settled` | valid | The happy path: signed, bound, fully triggered. |
| `valid-settled-recovered-record` | valid | ★ The Receipt verifies and the record it describes is **not** valid: one value broke its type, and the record was kept with an Exceptional Value beside it. `validation.valid` is false and `validation.recovered` is true; the two are never both true. `expect` is about the Receipt. Do not fail it for this, and do not report the record as valid. (1.5) |
| `valid-canonicalization-integral-float` | **valid** | ★ Your canonicalization. Contains a number RFC 8785 renders as `1`, not `1.0`. **If this is the only vector you fail, that is your bug.** |
| `signature-der-not-p1363` | invalid | A DER signature where ES256 requires P1363 `r‖s`. The exact defect found in our XMLDSig signer. |
| `signature-over-hex-string` | invalid | Signed over the *hex text* of `receipt_hash` rather than the 32 raw bytes. Both readings are plausible; one is correct. |
| `governance-binding-does-not-match` | invalid | Signature and hash both fine, but the Receipt commits to different governance evidence than the one held. A signed, unsupported verdict. |
| `trigger-replayed-from-another-receipt` | invalid | ★ A trigger lifted from another Receipt sharing this release condition. |
| `tampered-payload-hash` | invalid | `payload_hash` edited after signing. Must be caught without holding the payload. |
| `duplicate-trigger-from-one-party` | invalid | One party triggering twice with different timestamps. Count *distinct parties*, not signatures. |
| `missing-canonicalization-field` | invalid | Nothing states which rules produced the hash. |
| `unsupported-alg` | invalid | `alg` is not `ES256`, so nothing pins the curve or the encoding. |
| `valid-settled-1.1` | valid | **Receipt 1.1.** The same content signed twice: an `ES256` and an `ML-DSA-65` signature over the same 32-byte digest, both of which must verify. Pure ML-DSA signs the digest bytes as its message; the signature is the raw FIPS 204 byte string, 4412 base64url characters. Checked against `settlement-receipt-1.1.schema.json`. |
| `missing-mldsa-signature-1.1` | invalid | A Receipt that says 1.1 with only its `ES256` signature. 1.1 is the promise that both are there. The 1.1 schema catches it first; without schema validation you must still fail at `signatures.algorithms`. |
| `mldsa-signature-over-hex-string-1.1` | invalid | The `ML-DSA-65` signature is over the hex text of `receipt_hash` while the `ES256` one is correct. One signature verifying must not carry the other. |
| `mldsa-signature-wrong-length-1.1` | invalid | A 64-byte `ML-DSA-65` signature. The `alg` fixes the length (3309 bytes); the schema catches it first, the decode must catch it without. |
| `mldsa-signature-unknown-key-1.1` | invalid | The `ML-DSA-65` signature names a `key_id` the key document does not hold. A signature that cannot be checked is a failure, not a skip. |
| `issuer-signature-by-a-party-key` | invalid | ★ The issuer signature is genuine, made with a second key the vendor publishes in **its own** key document, and the content is untouched. The only reason to refuse is the role: a key you hold as a party's is never an issuer key, whatever the Receipt's `signatures` name. Run with every key in `keys.json`, the vendor's second key included, and you must still fail at that signature. This was the `sdcreceipt` command-line defect GHSA-gwhr-82j5-883w (found by Timothy Lee, October 2026). |
| `valid-chain-of-three` | valid, **`chain`** | Head, middle and tip of one sequence, each signed and settled, verified from the tip with the other two held. Every link runs the full procedure. |
| `chain-broken-link` | invalid, **`chain`** | The tip's `previous_hash` names a Receipt other than the one held. |
| `chain-earlier-link-tampered` | invalid, **`chain`** | ★ The middle Receipt was edited after signing; the tip alone verifies. Index held Receipts by their *recorded* `receipt_hash` and you accept the chain. |
| `chain-link-not-held` | invalid, **`chain: []`** | A chain is asked for and the earlier Receipt is not held. That is a failure, not a pass on the tip alone. |
| `chain-out-of-order` | invalid, **`chain`** | The earlier link's signed `timestamp` is after the tip's. Every hash joins; only the order is wrong. |
| `chain-two-documents-one-hash` | invalid, **`chain`** | Two documents hash to the value the tip names: the same Receipt with its triggers in another order and time, which the hash excludes. Refuse rather than pick. |
| `issuer-key-expired-before-timestamp` | invalid, **`key_documents`** | The issuer's key is retired, its `not_after` before the Receipt's `timestamp`. The signature is genuine and outside the window the issuer published. |
| `issuer-key-not-yet-valid` | invalid, **`key_documents`** | The Receipt's `timestamp` is before the issuer key's `not_before`. |
| `retired-key-inside-window` | **valid**, **`key_documents`** | ★ The issuer's key is retired and the `timestamp` is inside its window. Rotation must not break the Receipts a key signed: `retired` is not a reason to refuse, `revoked` is. |
| `party-key-retired-before-receipt` | invalid, **`key_documents`** | The vendor's key `not_after` is before the Receipt's `timestamp`. A trigger signs `receipt_id`, which did not exist before that time. |
| `triggers-forged-no-party-keys` | invalid, **`withhold: party_keys`** | ★ Every trigger signature is well formed and wrong, and you are run **without party keys**. Party and trigger `key_id` sets still match, so a verifier that decides completeness by comparing strings says VERIFIED over fabricated authorization. `settlement.complete` must be recorded as unestablished. This shipped in `sdcreceipt` 4.2.0 and in our own reference verifier. |

### Key-document cases: assembling the keys before reading a Receipt

A verifier holds several published key documents: the issuer's, and one per party. How it puts them together
decides what a Receipt can get away with, so the kit tests that too. `manifest.json` lists the cases under
`key_documents`; the documents are in `key-documents/`.

```
for each case in manifest.key_documents:
    documents = [(entry.role, key-documents/<entry.file>) for entry in case.documents]
    outcome   = your_key_assembly(documents)       # "accepted" or "refused"
    outcome must equal case.expect
```

Roles come from **you**, never from a Receipt. The rules the cases hold you to:

| Case | Expect | Why |
|---|---|---|
| `issuer-and-two-parties` | accepted | The ordinary arrangement. The vendor's document publishes a second key; that is allowed, and it is a party key. With these keys `valid-settled` verifies and `issuer-signature-by-a-party-key` does not. |
| `same-key-id-in-two-documents` | refused | The vendor's document publishes a different key under the issuer's key_id. Merging documents last-wins would replace the issuer's key. A key_id comes from exactly one document. |
| `revocation-cleared-by-a-later-document` | refused | A later document lists a revoked key as active. Last-wins would clear the revocation. |
| `key-id-listed-twice-in-one-document` | refused | Which of two entries a parser keeps depends on the parser. Refuse the document. |
| `one-document-in-both-roles` | refused | The issuer's document given as a party document too. One key has one role. |

These come from Timothy Lee's release assurance review of `sdcreceipt` 4.3.x (findings F-01 and F-02), where the
verifier's command line pooled every document it was given. `sdcreceipt` 4.3.3 and later pass them.

### Chains: a vector's `chain` (kit 1.2)

`chain` lists held earlier Receipts, files under `chain/`. Verify the vector's Receipt **and every
earlier Receipt its `previous_hash` reaches**, using only what is held. An empty list is a chain with nothing
held, not an absent chain: `chain-link-not-held` must fail.

The rules, each of which a vector holds you to:

1. **Index held Receipts by recomputed hash, never the recorded one.** Otherwise a document claims a place in
   the chain by writing a `receipt_hash` it does not have (`chain-earlier-link-tampered`). Byte-identical
   copies are one document; two *different* documents with one hash (they can differ only in `signatures` or
   `settlement.triggers`) mean the chain cannot say which is the Receipt, and it fails
   (`chain-two-documents-one-hash`).
2. **Walk back until `previous_hash` is null**, the head. Give up after 10,000 links.
3. **Run the full procedure on every earlier link** with the same keys, windows and schema. Governance and
   payload evidence apply to the Receipt named, not to earlier links. An earlier link that was never fully
   triggered fails the chain: VERIFIED over a chain means every settlement in it completed.
4. **Check each join twice**: `previous_hash` names a held Receipt, and the earlier signed `timestamp` is not
   after the later one (`chain-out-of-order`).

Checks from earlier links are named with a prefix for the link and the hash it was named by, then the check:
`chain.link[1 3fa9c1d2…] receipt_hash` for the Receipt one back, `chain.link[2 …]` for the one before it, and
`chain.head` when the head is reached. The prefix is `chain.link[`, the link number, a space, the first 8
characters of the `previous_hash` that named it, `…` (U+2026) and `]`. A join's checks are
`<prefix> previous_hash` and `<prefix> timestamp`. A chain that cannot be established fails on the bare
prefix: the named Receipt is not held, two documents share its hash, or the ceiling is reached. When the named
Receipt is not held but other held Receipts are left over, the join fails on `<prefix> previous_hash`
instead (`chain-broken-link`): you were given an earlier Receipt and this one names a different one. When a
left-over Receipt *records* the named hash without hashing to it, examine it anyway, so the failure says which
link was edited; it fails on its own `receipt_hash` and on the join.

### Key windows: a vector's `key_documents` (kit 1.2)

`keys.json` is a flat map of keys with no status or window, so it cannot express these vectors. A vector with
`key_documents` names published-shape documents in `key-documents/`:
`{"issuer": file, "party": [files]}`. Assemble keys from them as for the key-document cases above, keeping each
key's `not_before` and `not_after`, and use them instead of `keys.json`.

- **Issuer signatures:** `not_before <= timestamp < not_after`, comparing the Receipt's own signed
  `timestamp`. Half-open, because a retired key's `not_after` is its successor's `not_before`. A null bound is
  no bound; a key with no window stated has nothing to check. A signature made outside its key's window fails
  on that signature, `signature[<key_id>]`.
- **`retired` inside its window passes; `revoked` fails whatever its window says.** A compromised key can write
  any timestamp, so a revoked key is never held.
- **Party triggers:** a trigger's own timestamp is not signed, but a trigger signs `receipt_id`, which did not
  exist before the Receipt's `timestamp`. A party key whose `not_after <= timestamp` fails the trigger,
  `trigger[<key_id>]`. `not_before` is not judged.
- **Bounds are RFC 3339 UTC ending in `Z`**, the form the Receipt's `timestamp` uses. A bound in any other form
  refuses the document, as a key listed twice does.

Neither addition changes the Receipt format: `previous_hash` and `timestamp` are inside `receipt_hash` in 1.0
and 1.1.

### Settlement Conditions: `conditions` (kit 1.3, 1.4)

A Receipt commits to its release condition by `condition_hash`, SHA-256 over RFC 8785 of the condition. When
the condition is a **Settlement Condition record** (an instance of the published Settlement Condition model,
`dm-bbkd5gtq1lc3h8l829enszax`), the condition hashed is the record's canonical projection,
`sdc-settlement-condition/1`:

```json
{"projection": "sdc-settlement-condition/1", "model": "<model ct_id>", "condition": "<cluster ct_id>",
 "terms": {"<ct_id>": "<value>", "<cluster ct_id>": {...}, "<quantity ct_id>": {"value": "...", "units": "..."}}}
```

- **Only the terms inside the named cluster.** Labels, prefixes, `instance_id`, audit and everything outside
  the cluster are not hashed.
- **Keys are ct_ids**: the `ms-<ct_id>` element name, compared by namespace, never by prefix. An adapter holding
  one member stands for it; a member holding members is an object; anything else is a leaf.
- **Values are lexical**, exactly as written. `1250.0` and `1250.00` are different conditions.
- **An Exceptional Value is projected as `{"ev": "<ev-name>"}`**, and beside a value as
  `{"ev": "<ev-name>", "value": "<value>"}`, never the Exceptional Value alone.
- **Refuse** a DOCTYPE, a record whose root is not an SDC4 model, a cluster absent or present twice, and a leaf
  with neither a value nor an Exceptional Value.
- **Refuse, inside a member** (kit 1.4): text beside its elements, an element from a namespace other than none or
  SDC4, a value element given twice, a value element with elements inside it, and a value beside nested members.
- **Validate the record against its model first.** The projection does not validate; a schema check is what
  enforces the per-kind rules (an XSD 1.1 validator; an XSD 1.0 validator ignores assertions).

```
for each case in manifest.conditions:
    record = <case.file>
    if case.expect == "refused":  your_projection(record, case.cluster) must refuse
    else:
        projection = your_projection(record, case.cluster)
        projection must equal <case.projection>      # as JSON values
        SHA-256(RFC 8785(projection)) must equal case.condition_hash
        if case.same_as:       the hash equals that case's
        if case.differs_from:  the hash differs from that case's
```

| Case | Expect | Why |
|---|---|---|
| `ledger-account` | hash | The base: a Release to Payee on a Ledger Account, escrow 42. |
| `other-escrow` | hash, differs | Escrow 43. A Receipt for one escrow cannot release another. |
| `other-prefix` | hash, same | Another namespace prefix. Names are compared by namespace. |
| `outside-the-condition` | hash, same | A new `instance_id` and audit. Only the cluster is hashed. |
| `lexical-amount` | hash, differs | `1250.0` for `1250.00`. Values are lexical. |
| `exceptional-value-beside-value` | hash, differs | Keeping only the Exceptional Value would let one hash cover every escrow. |
| `doctype` | refused | An entity could put text into a term the parties never saw. |
| `cluster-absent` | refused | Never an empty projection. |
| `cluster-twice` | refused | Which one was agreed is not for the tool to choose. |
| `empty-leaf` | refused | Not hashed as nothing. |
| `mixed-content` | refused | Which text is the term is not for the tool to choose. (1.4) |
| `foreign-namespace-value` | refused | A value element has no namespace; the local name alone is not enough. (1.4) |
| `value-twice` | refused | First or last would give two hashes. (1.4) |
| `element-inside-value` | refused | Part of a value is not the term the parties wrote. (1.4) |
| `value-beside-members` | refused | A cluster projection would drop the value from the hash. (1.4) |

The issuer's build checks every case two ways: `sdcreceipt` (4.5.0 and later, 4.7.0 for the 1.4 cases; `sdcreceipt condition`) projects
the record, and the issuer's `compute_condition_hash` must give the same hash over that projection. These cases do
not change when the keys are regenerated.

### The two that catch the most implementations

**Canonicalization.** RFC 8785 requires ECMAScript `Number::toString`. Python's
`json.dumps` emits `1.0` where the standard requires `1`, `1e+16` where it
requires `10000000000000000`, and `1e-07` where it requires `1e-7`. A single
float anywhere is enough to compute a different `receipt_hash`, and the
failure looks exactly like tampering. Conformance vectors for canonicalization
alone are published separately in
[`sdcgovernance/test-vectors/`](https://github.com/SemanticDataCharter/sdcgovernance).

**Trigger replay.** A trigger signs `{condition_hash, receipt_id}`, never the
condition alone. Repeat trading relationships reuse the same release
condition, so a verifier checking only the condition accepts last month's
signature for this month's shipment. This is not exotic; it is the normal case.

**The check that was never run.** Party keys are optional in the sense that
the issuer signature and `receipt_hash` can be checked without them, and
**not** in the sense that a settled Receipt means anything without them.
Whether every party triggered is a claim about authorization. With no key to
check a signature against, `settlement.complete` must read as unestablished
and the Receipt must not verify. A verifier that quietly omits a requested
check and still says VERIFIED is worse than one that stops, because the
operator believes the check ran.

---

## 2. What is in the kit

| File | |
|---|---|
| `settlement-receipt-1.0.schema.json` | The frozen format. Normative. |
| `settlement-receipt-1.1.schema.json` | The 1.1 revision: the same content with two required signatures, `ES256` and `ML-DSA-65`. Normative for a Receipt that says `1.1`. |
| `manifest.json` | Every vector, its expectation, and why it exists. |
| `keys.json` | Public keys for the vectors. Vectors only, used nowhere else. `party_keys` includes the vendor's second key (`#k2`). |
| `key-documents/` | Published-shape key documents for the key-document cases and the key-window vectors (status, `not_before`, `not_after`). |
| `chain/` | Held earlier Receipts for the chain vectors. |
| `conditions/` | Settlement Condition records and their expected projections, for the condition cases. |
| `governance-receipt.json` | The governance Receipt the vectors bind to. |
| `payload.xml` | The payload the vectors commit to, for the optional payload check. |


---

## 3. The verification procedure

In order:

1. **Resolve the issuer key** by `key_id`, from
   `/.well-known/sdcstudio-signing-keys.json` **or a copy retained earlier**.
   Verification must work from a cached key; if your verifier needs the
   network, it has a dependency the format does not. **Never resolve the key
   from a location carried inside the Receipt** (see §4).
2. **Recompute `receipt_hash`** over the RFC 8785 canonical form of the
   Receipt with `receipt_hash`, `signatures` and `settlement.triggers`
   removed.
3. **Verify each signature** in `signatures` as ECDSA P-256 over **the raw 32
   bytes** of `receipt_hash`: the same digest, not its hex text.
4. **Verify each trigger** over the canonical form of
   `{condition_hash, receipt_id}`, confirm every `key_id` is a listed party,
   and confirm no party appears twice. **If you hold no party keys and the
   Receipt carries triggers, record `settlement.complete` as unestablished**;
   do not decide it by comparing `key_id` strings.
5. **If the governance Receipt is held**, confirm its own `receipt_hash`
   equals `governance.receipt_hash` and its decision matches.
6. **If the payload is held**, recompute `payload_hash` and re-run the
   recorded validator version.
7. **If a chain is held**, follow `previous_hash` back to the head, running the full procedure on every
   link, as set out under *Chains* above.

Throughout, a key's published window counts: an issuer signature, or a trigger, made with a key outside its
window fails, as set out under *Key windows* above.

Steps 5 to 7 are conditional by design. Holding only the Receipt, steps 2 to 4
still establish that a conformant, authorized, dual-triggered exchange
occurred. That is the audit-without-the-payload property.

### Why triggers are outside `receipt_hash`

They arrive after the Receipt is hashed and signed, sometimes days later. If
the hash covered them, appending one would invalidate the issuer signature and
the parties could not sign independently. Each trigger carries its own
signature and is bound to the Receipt through `receipt_id`.

---

## 4. Implementation notes

**Do not write a second canonicalizer.** Use an existing RFC 8785 library, or
[`sdcgovernance`](https://pypi.org/project/sdcgovernance/), which is
Apache-2.0 and differential-tested against a real ECMAScript engine. A second
implementation can disagree with the first, and the disagreement is silent.

**Refuse rather than guess.** Integers beyond ±(2⁵³−1) cannot round-trip
through an IEEE 754 double, and `NaN`/`Infinity` have no JSON representation.
Emitting something for these yields a hash that looks fine and fails only in
someone else's verifier.

**Report every check, not just the first failure.** An implementer running
these vectors learns one thing per run otherwise, and the case that matters
most (a Receipt whose signature verifies but whose governance binding does
not) is invisible if you stop early.

**Check the curve.** A signature verified against a key on an unexpected curve
proves nothing about the party you believe signed.

### ★ Never take the key from the document you are verifying

Resolve `key_id` against the published key set, or against a copy you retained
earlier. **Do not follow a key location carried inside the artifact.**

XML-Signature has `ds:RetrievalMethod`, JOSE has `jku` and `x5u`, and other
formats have equivalents. They all say the same thing: *here is where my key
lives.* But that pointer was written by whoever produced the document, so
resolving it asks the document to nominate the key that will be used to judge
it. A forged document simply nominates the forger's key, and verification
"succeeds."

This is not theoretical, and the failure is quiet. A pointer can name a domain
that was correct when the document was signed and has since been allowed to
lapse; anyone who then registers it can serve a key at that path and every
verifier that follows the pointer will trust documents they signed. Nothing
about the document looks wrong, because nothing about it *is* wrong: the
verifier was simply asked where to look and did as it was told.

The rule that avoids all of it:

> The set of keys you will accept is decided **before** you read the document,
> and the document cannot change it.

Concretely, for a Settlement Receipt: `key_id` is a **lookup key, not a
location**. Look it up in a key set you fetched independently, or one you
already hold. If `key_id` is absent from that set, the correct outcome is
"cannot verify", never "fetch it from wherever the Receipt says."

The same applies to party keys in `settlement.triggers`. Those `key_id`s are
URIs the counterparty controls, which is deliberate: it keeps verification
independent of the issuer. But *deliberate* is not *unconditional*. Resolve
them over HTTPS only, from an identifier recorded in a Receipt you already
trust, and cache the result: a party who later loses control of a domain must
not be able to retroactively change what their old signatures mean.

---

## 5. Where the kit comes from

The issuer generates the kit and copies it here unchanged. Keys are regenerated on every build, so a new kit version
changes every vector file. The build **refuses to write a vector or a key-document case that does not behave as
documented**, which is the property that makes the kit worth trusting. To check a copy, run `sdcreceipt`'s suite
(`pytest tests/test_conformance.py`), or your own implementation against `manifest.json`.

---

*Apache-2.0. Part of the Verifiable Settlement Layer; `sdcreceipt` (this repository) is the open party tool that
implements this procedure.*
