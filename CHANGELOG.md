# Changelog

All notable changes to `sdcreceipt` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/); MAJOR tracks the SDC
reference model (see README, Versioning).

## [Unreleased]

### Changed
- The conformance kit is now 1.5, from SDCStudio. Its ordinary Receipts record a valid payload; until now they said
  both `valid` and `recovered`, which an issuer never writes, because a recovered record is not valid. A new vector,
  `valid-settled-recovered-record`, is a Receipt that verifies for a record that is not valid. Twenty-eight vectors.
  The Receipt format, the schemas and this tool's behavior do not change.

## [4.9.0] - 2026-12-18

SDCStudio 4.34.0's build and run keys.

### Added
- A run key (`sdcstudio_run_...`) given SDCStudio's REST settle (`/api/v1/vsl/settle`, the default endpoint) is sent
  to the run-time settle on the same host (`/api/v1/runtime/settle`) with `Authorization: Bearer`, since SDCStudio
  refuses a run key on its REST API. The run-time answer is returned in the REST envelope (`receipt`, `governance`,
  `verification`, `wallet` with `charged_credits` and `balance_credits`), so `--out`, `--response`, the MCP result
  and `split_response` work as before. A run-time refusal with the moves allowed is a `SettleRejected`, and its
  `idempotency_in_progress` is waited out like the REST one.
- A settle that waits for the person's approval (403 `approval_required` on a build key) raises `ApprovalRequired`
  with the approval page, the `approval_id` and the cost; nothing is spent. `settle --approval-id ID` (and
  `approval_id` in `settle()` and the MCP `settle` tool) sends it as `SDC-Approval` with the same body and the same
  idempotency key, and spends once. The MCP tool returns the approval as a result, like a rejection. A denied,
  used, mismatched or expired approval says which.

### Changed
- Any other 403 (a key past its spending limit, a run key on a custom endpoint) gives the issuer's words and says
  nothing was spent; for a run key, where it settles.

## [4.8.0] - 2026-12-09

MCP `verify_receipt` takes the same optional evidence as the CLI: the Receipt JSON Schema and the payload.

### Added
- MCP `verify_receipt` accepts optional `schema` (the published Receipt JSON Schema) and `payload` (the payload as
  text, hashed as its UTF-8 bytes), passed to the same procedure as the CLI's `--schema` and `--payload`. The result
  reports `schema_checked`, `payload_checked` and `governance_checked` beside `trigger_signatures_checked` and
  `chain_checked`. Both are size-limited, and a schema that is not a valid JSON Schema is refused in words.
- A test runs every conformance vector through the MCP tool and the CLI with the same evidence and requires the same
  failing checks from both.

### Changed
- The `verify_receipt` description says which checks need which evidence, instead of saying every check runs.
- A schema `$ref` that cannot be resolved locally fails the schema check with a reason; nothing is fetched to
  resolve it. So does a schema that is not a valid JSON Schema (an invalid `pattern`, for one), in the CLI as over
  MCP, instead of stopping with an exception.
- The `schema` argument's description and the README say to take the schema from a trusted source, never from the
  Receipt's sender.

## [4.7.0] - 2026-12-07

A trigger is signed only for a Receipt that verifies against the issuer's key document. Stricter reading of key
documents, MCP messages and Settlement Condition records; bounded settle retries; MCP results quote text from the
arguments and the issuer.

**Operator change:** `sdcreceipt trigger` needs `--issuer-keys`, and `sdcreceipt-mcp` offers `sign_trigger` only
when started with `--issuer-keys`.
No Receipt, trigger or key-document format change.

### Changed
- Signing a trigger checks the Receipt first, against the issuer's key document: its shape and version,
  `receipt_hash`, and every issuer signature with its key's status and window. A Receipt that does not verify, or
  whose decision is `DENY`, is refused. `receipt_id` and `condition_hash` are read from the Receipt that verified.
  - CLI: `sdcreceipt trigger` requires `--issuer-keys FILE` (repeatable, the same document `verify` takes).
  - MCP: `sdcreceipt-mcp --issuer-keys FILE` (repeatable). `sign_trigger` is listed only when the server has
    both a signing key and issuer keys, and refuses otherwise; issuer keys are not taken per call. Started with
    `--key` and no `--issuer-keys`, the server says so on stderr. The MCP `sign_trigger` also accepts the
    issuer's envelope around a Receipt, as `verify_receipt` does, and refuses one whose decision there is `DENY`.
  - Library: `sign_trigger(..., issuer_keys=...)`, keyword-only. Omitting it signs without the check and raises
    a `DeprecationWarning`; it will be required in 5.0. `party.check_issued(receipt, issuer_keys)` runs the
    check on its own.
- A key document that lists one key_id more than once, across `keys` and `verificationMethod` alike, is refused.
  `verificationMethod` entries were previously last-wins.
- `verify` checks that an ES256 key is on P-256 for keys supplied directly by a library caller, as `load_key_set`
  already did for keys it loads.
- MCP server: messages are read with the CLI's strict JSON reader (a repeated object key is refused). Nesting too
  deep to read is a parse error (-32700); a message or `params` that is not an object is an invalid request
  (-32600); a tool `name` that is not a string is invalid params (-32602); any other failure handling one message
  is an internal error (-32603). In every case the server keeps running.
- MCP `tools/list` includes `condition_hash`, which was callable but not listed.
- `settle`: a 409 while the first attempt is still running is asked again at most 20 times, whatever `Retry-After`
  says. A `Retry-After` that is negative or not a finite number uses the default wait. Any failure after the request
  may have been sent is a `SettleError` naming the idempotency key.
- `condition`: a record must be UTF-8 (a UTF-8 byte order mark is accepted); another declared encoding is refused,
  and DOCTYPE and entity declarations are refused by the XML parser as well as before it. Inside a member, text
  beside elements, an element from a namespace other than none or SDC4, a value element given twice, a value
  element with elements inside it, and a value beside nested members are refused rather than resolved.
- MCP tool results: text that came from the arguments or from the issuer (check details, error and hint text,
  any name or state that is not one token) is moved under `user_text`, each value cut to 500 characters with
  the cut fields listed under `truncated`, and every result starts with a `notice` saying it is data, not
  instructions. Ids, hashes, states and check names stay in place. `receipt`, `trigger`, `projection` and
  `canonical` are returned whole, since they are signed or hashed as they are, and the notice names them. A tool
  error's message is JSON-quoted and followed by the same notice.
- Conformance kit 1.4, copied from the issuer's build: five more refused Settlement Condition cases
  (`mixed-content`, `foreign-namespace-value`, `value-twice`, `element-inside-value`, `value-beside-members`).
  The kit is rebuilt, so every vector file changes; the suite runs all 15 condition cases.
- Release workflow: no token permissions by default, each job granted only what it uses. Dependabot waits seven
  days before proposing a new release.

## [4.6.0] - 2026-12-05

Settle accepts an Idempotency-Key header. No Receipt, trigger or key-document format change; `verify` is unchanged.
Release tags are signed from this release on.

### Added
- Settle accepts an Idempotency-Key header; a repeated request with the same key returns the first response.
  `settle()` takes `idempotency_key` and generates one per call when it is empty. Every retry inside the call
  (a timeout, a dropped connection, a 5xx, a 409 while the first attempt is still running, honouring
  `Retry-After`) resends the same key and the same request bytes.
- `sdcreceipt settle --idempotency-key KEY`; a new key per run when omitted.
- MCP `settle`: optional `idempotency_key`; the result carries the key used.
- `SettleError.code`: the issuer's error code when it sent one (for example `idempotency_key_reused`).

## [4.5.0] - 2026-11-17

`condition`: the Settlement Condition projection, so that every party, the issuer and the holder derive the same
`condition_hash` from one Settlement Condition record (Business Documents library, model `bbkd5gtq1lc3h8l829enszax`).
No Receipt, trigger or key-document format change; `verify` is unchanged.

### Added
- `sdcreceipt.condition`: the projection `sdc-settlement-condition/1`, specified in the module docstring so that
  it can be reimplemented from the text. The terms of the Settlement Condition cluster are keyed by member ct_id:
  each leaf's value is taken lexically, a quantity as `{value, units}`, an Exceptional Value as `{"ev": name}`, and an Exceptional Value beside a value as `{"ev", "value"}` (if only the EV were kept, the value would drop out of the hash).
  Labels, validity times and placeholders are left out. The model and cluster ct_ids are bound in. The result is
  RFC 8785, then SHA-256. A DOCTYPE, a missing or repeated cluster, and a leaf with neither a value nor an
  Exceptional Value are refused. It does not validate the record; validate it first with sdcvalidator.
- `sdcreceipt condition RECORD.xml --cluster CT_ID [--out FILE] [--canonical]` prints the hash, and writes the
  projection to settle with (`settle --condition-file FILE`).
- MCP tool `condition_hash` (local, no network).
- `tests/condition/`: a vector built from a record that validates against the published model, plus a test that
  two escrows give two hashes. The vector moves into the VSL conformance kit at its next version.

## [4.4.0] - 2026-11-16

`verify` follows the chain and checks key validity windows: two of the limits it printed under "Not covered by this
result" (Timothy Lee's 4.3.x review, F-03 and F-11 to F-13). Check names follow the VSL conformance kit 1.2. No
Receipt format change.

### Added
- **`verify --chain DIR` follows `previous_hash` (#26).** Give the folder of earlier Receipts you hold (or one file)
  and every Receipt back to the head runs the full procedure. Held Receipts are found by recomputed hash, never the
  recorded one, and are never fetched. Each join checks `previous_hash` and that the earlier signed `timestamp` is not
  after the later one. A link not held, two different documents with one hash, or more than 10,000 links fails;
  so does an earlier Receipt that was never fully triggered. Check names follow the VSL conformance kit 1.2:
  `chain.link[<n> <first 8 of previous_hash>…] <check>` and `chain.head`. Library: `verify_chain()`. `--chain` that
  names nothing is a usage error (exit 2).
- **Key validity windows are compared with the Receipt's `timestamp` (#27).** `KeySet` keeps each key's
  `not_before`/`not_after`. An issuer signature outside `not_before <= timestamp < not_after` fails on that signature;
  a party key whose `not_after` is at or before the Receipt's `timestamp` fails its trigger. `retired` inside its
  window passes; `revoked` fails as before. A bound not in RFC 3339 UTC `Z` form refuses the key document. Always on.
  These were two of the limits `verify` printed under "Not covered by this result" (Lee, 4.3.x review, F-03 and F-11
  to F-13); the NOTE lines now say only what remains.

- **MCP `verify_receipt` has the chain and per-party key documents (#28).** `chain` takes the earlier Receipts held
  (an empty array is still a chain), `party_keys` takes one document or an array, assembled with `add_document`, and
  the result adds `chain_checked`. The tool calls `verify_chain()`, so it and the CLI cannot disagree.

- **`init` writes the key's window into the party key document (#29).** `not_before` is when the key was made and
  `not_after` is null, so the party rule in #27 has a window to read for keys made with this tool. README: how a
  party changes keys (a new `key_id`, the old key `retired` with `not_after` set, kept published).

### Changed
- MCP `verify_receipt` refuses a key_id given in both the issuer and a party document, as the CLI has since 4.3.3.
- A Receipt signed by a key outside the window its issuer published, which verified before, now fails. That is the
  window the issuer itself states; nothing about the Receipt format changes.

### Tests
- **Conformance kit 1.2 (#30)**, from SDCStudio: 27 vectors and 5 key-document cases. Six new vectors hold chains
  (`chain`, files under `chain/`) and four check key windows against published key documents (`key_documents`).
  Every vector runs through the library; the ten new ones also run through the command line and the MCP tool.
- The conformance kit is now 1.1, from SDCStudio: 17 vectors, including `issuer-signature-by-a-party-key` (F-01), and 5
  key-document cases (F-01, F-02), run here through the real command line. The new vector verifies on 4.3.2 with the old
  pooled `--keys` and fails on 4.3.3 and later. From Timothy Lee's review of 4.3.3, finding F-16.

## [4.3.4] - 2026-10-26

From Timothy Lee's release assurance review of 4.3.3 (October 2026), which confirmed the 4.3.3 fixes.

### Security
- **F-14.** `settle` and `trigger --submit` followed HTTP redirects to hosts nobody had checked, possibly over plain
  http, and urllib carried the `Authorization` header with them. A redirect is now refused with an error naming
  where it pointed (`open_without_redirects`), so a token or signature only ever goes to the URL that was checked.

### Changed
- **F-17.** `verify` without `--issuer-keys` is a usage error (exit 2), like `--keys`, rather than a NOT VERIFIED that
  reads like a verdict about the Receipt.

### CI
- **F-08.** Every GitHub Action is pinned to a commit SHA; Dependabot keeps the pins current.
- A `pip-audit` job checks the installed dependency tree on every push (RA-5).

## [4.3.3] - 2026-10-26

From Timothy Lee's release assurance review of 4.3.x (October 2026). The library (`verify()` with separate
`issuer_keys` and `party_keys`) and the MCP verify tool were not affected by F-01 or F-02.

### Security
- **F-01 (GHSA-gwhr-82j5-883w).** `verify` pooled every `--keys` document and treated whichever key ids the Receipt's
  own `signatures` named as the issuer's, so a party that added a key to its own published document could sign a
  Receipt as the issuer and reach VERIFIED. The CLI now takes `--issuer-keys` and `--party-keys` separately; the
  Receipt never decides a key's role. `--keys` is refused with instructions (exit 2).
- **F-02.** Key documents merged last-wins, so a later document could replace a key or clear a `revoked` status.
  A key_id supplied by two documents, listed twice in one, or given in both roles is now refused.

### Fixed
- **F-04.** An ES256 signature is accepted only in its canonical base64url spelling; 16 spellings of the last
  character decoded to the same bytes.
- **F-05.** A signature or trigger naming a key of the wrong type, and JSON nested too deeply to read, end in a FAIL
  line or an error message instead of a traceback.
- **F-06.** A Receipt or key document with a duplicate object key is refused; two parsers could otherwise read
  different documents from the same bytes.

### Added
- After its checks, `verify` lists what VERIFIED does not cover (F-03, F-11, F-12, F-13): trigger timestamps are not
  signed, key validity windows are not compared with the Receipt's time, `previous_hash` is not followed, the payload
  and governance Receipt are checked only when given, and the issuer's signed record of the payload's validation.
  The exit code is unchanged.

## [4.3.2] - 2026-10-25

### Security
- Rebuilt with pip 26.2.2 pinned by hash in CI and the release job (the eMudhra/emSign CA compromise: pip before 26.2.2 trusts the compromised root through its vendored certifi). No change to the package.

## [4.3.1] - 2026-10-13

Fixed: the MCP registry launches a package by its bare command, and `sdcreceipt` is the CLI, so a
registry launch (`uvx sdcreceipt`) opened the CLI's usage text instead of the server. The CLI gains an
`mcp` subcommand that runs the server with the same arguments as `sdcreceipt-mcp`, and `server.json`
passes `mcp` as its one positional argument. No change to verification, signing or settlement.

## [4.3.0] - 2026-10-09

Receipt 1.1: the same content signed twice, `ES256` and `ML-DSA-65` (FIPS 204,
post-quantum), by the issuer over the same 32-byte digest. Receipt 1.0 is
unchanged and verifies exactly as before. The issuer's design is in SDCStudio
`design_docs/vsl/receipt-1.1-post-quantum-PRD.md`.

### Added

- **`verify` accepts Receipt 1.1.** Every listed signature must verify with
  the algorithm its `alg` names; a signature this tool does not implement, or
  one the version does not allow, is a failure, not a skip. A new check,
  `signatures.algorithms`, fails a Receipt that says `1.1` without both an
  `ES256` and an `ML-DSA-65` signature, even when no schema is passed.
- **ML-DSA-65 keys load from a key document.** The issuer publishes a second
  key (`alg` `ML-DSA-65`) beside the P-256 one; `--keys` admits it, and a
  signature whose key is the wrong type for its `alg` is reported on that
  signature. ML-DSA-65 signatures are decoded as strictly as ES256 ones: 4412
  unpadded base64url characters, 3309 bytes, nothing else.
- **Five 1.1 conformance vectors** (sixteen in all) and the 1.1 schema, from
  the issuer's kit.

### Changed

- `cryptography>=50.0` (was 42): ML-DSA-65 verification arrived in 48.0.0.

## [4.2.4] - 2026-10-03

One `verify` defect found while writing the instructions a reader follows on
the day the Verifiable Settlement Layer is announced. No wire-format change;
Receipt 1.0 is unchanged.

### Fixed

- **`verify` and `trigger` read the Receipt out of an issuer's response.** The
  issuer's `/receipt/{id}` endpoint answers with a status envelope (`receipt`,
  `status`, `decision`, `parties`, `triggered`, `awaiting`), and `settle`
  answers with another. A reader who downloaded either and ran `verify` on it
  was told `Receipt version None`. Both verbs now take the bare Receipt or
  either envelope, say on stderr when they unwrapped one, and verify the signed
  document inside. The MCP `verify_receipt` tool does the same.

## [4.2.3] - 2026-09-28

Two `settle` defects found on the first settlement with an outside party. Both
were in the client; the issuer, the Receipt and the verifier were correct. No
wire-format change; Receipt 1.0 is unchanged.

### Fixed

- **`settle --out` writes the Receipt, not the issuer's response.** An issuer
  answers with an envelope (`receipt`, `governance`, `verification`,
  `wallet`). The CLI wrote the whole envelope, so `verify` and `trigger`
  refused the file (`Receipt version None`) and the receipt id printed blank.
  The earlier tests mocked the issuer as if it answered with a bare Receipt,
  which is why none of them caught it. `--out` and stdout now carry the Receipt;
  the new `--response FILE` keeps the whole envelope for the record.
- **A DENY is said plainly.** The decision is printed to stderr, and a DENY
  says the Receipt records a refusal and accepts no triggers, with the model's
  workflow paths, so nobody triggers or forwards it by mistake.
- **`--current-state` defaults to the payload's `<current-state>`.** The issuer
  treats the instance's value as authoritative, but an omitted flag was a blind
  prompt whose natural answer (Enter) sent an empty state. A flag that differs
  from the payload is honored with a warning. Read with a pattern, not an XML
  parser, so the convenience adds no parser to the verb.
- **The MCP `settle` tool returns the Receipt itself** under `receipt` (the
  same envelope defect), plus `decision`, `settleable` and `wallet`; on a DENY,
  `hint`, `allowed_transitions` and `workflow`. A bare-Receipt response from an
  issuer still works in both places (`split_response`).

## [4.2.2] - 2026-09-16

The hardening pass from Timothy Lee's independent review of 4.2.0 (findings
F-02, F-03, F-05, F-06, F-07, F-09, F-10, F-11, F-15, F-16) plus two checks
from the VSL rollout inventory. No wire-format change; Receipt 1.0 is unchanged.

### Fixed

- **Key type and curve are checked when a key document is loaded (F-02).** An
  RSA or non-P-256 key previously reached `cryptography` and raised a
  `TypeError`; it is now refused with the offending `key_id` named.
- **A malformed Receipt is reported, never raised (F-03).** Every place the
  procedure indexes into the document is shape-checked first; the result
  carries a single `shape` failure. Over MCP the answer is a sentence about the
  input, and an unexpected exception is reported by class name without its
  text, which could carry paths.
- **The private key file is owner-only from its first byte (F-05).** Created
  with `O_EXCL` and mode 0600 rather than written and then chmod'ed.
- **The API token is read without echo (F-06)**, through `getpass`.
- **Nothing sensitive goes over plaintext (F-07).** `--endpoint`, `--submit`
  and the MCP server's `--endpoint` must be `https://`; loopback `http://` is
  the one exception, for a local issuer.
- **Signatures are decoded strictly (F-09):** exactly 86 unpadded base64url
  characters. Lenient decoding dropped characters outside the alphabet.
- **`load_private_key` now does what its docstring said (F-10):** it warns when
  the file is readable by other accounts.
- **The signing key's path stays out of MCP error text (F-11).**
- **A key marked `revoked` in its key document fails the signature it is named
  on,** for issuer and party keys alike. `load_key_set` returns a `KeySet` that
  keeps each key's published `status`; a plain `{key_id: key}` dict still works.
- **An unsupported Receipt `version` is refused** before any 1.0 rule is
  applied.

### Added

- `sdcreceipt verify --keys` may be repeated, one file per key document, so
  the issuer's and each party's documents no longer have to be merged by hand.
- `server.json` and a `publish-mcp` release job: `sdcreceipt-mcp` is published
  to the MCP registry beside `sdcvalidator` and `sdcgovernance`.
- `SECURITY.md` and this changelog.

### Changed

- `sdcgovernance` is pinned `>=4.2.0,<5` (F-16).
- README: the MCP section says three tools; the walkthrough shows the party
  key documents a settled Receipt needs to verify; the dependency section
  states the Python range, the pin and that a clean install resolves the
  transitive set (F-15).

## [4.2.1] - 2026-09-01

- A verifier that skipped the trigger check because no party keys were
  supplied still said VERIFIED (F-01). `settlement.complete` is now recorded as
  unestablished in that case and the Receipt does not verify.
- `sign_trigger` over MCP no longer accepts a caller-chosen `key_id` (F-04).
- The conformance kit ships in the sdist (F-08).
- Conformance vector 11, `triggers-forged-no-party-keys`.

## [4.2.0] - 2026-08-30

- `settle` verb, in the CLI and over MCP.

## [4.1.0]

- MCP stdio server: `verify_receipt`, `sign_trigger`.

## [4.0.0] - [4.0.1]

- First release: `verify`, `init`, `trigger`; ten published conformance
  vectors.
