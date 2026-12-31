# Execution-Time Gate Decisions for Agent Tool Calls

**draft-chambers-agent-tool-gate-01**

- **Author:** Sean Chambers, Phantom Ventures LLC
- **Email:** security@cxp.dev
- **Date:** 23 December 2026
- **Intended status:** Informational
- **Expires:** 26 June 2027

**Abstract**

This document specifies a fail-closed decision procedure for one exact agent
tool call at execution time. The gate consumes call bytes, a trusted canonical
authorization view, a server-side tool contract, a live-state snapshot covering
key status, revocation, circuit breakers, proof replay, and velocity or spend
capacity, and a named gate configuration. It returns a decision, a stable
reason code, and a receipt bound to those inputs. Issuance, signature and
proof verification, delegation-chain verification, and transport bindings are
upstream. Two implementations given the same named inputs, evaluation time, and
store results return the same decision and reason code. The store results are
the atomic check-and-reserve result, when step 10 performs the store operation,
and, when step 11 marks a proof, the proof-mark result.

**Status of This Memo**

This Internet-Draft is submitted in full conformance with the provisions of
BCP 78 and BCP 79.

Internet-Drafts are working documents of the Internet Engineering Task Force
(IETF). Note that other groups may also distribute working documents as
Internet-Drafts. The list of current Internet-Drafts is at
https://datatracker.ietf.org/drafts/current/.

Internet-Drafts are draft documents valid for a maximum of six months and may
be updated, replaced, or obsoleted by other documents at any time. It is
inappropriate to use Internet-Drafts as reference material or to cite them
other than as "work in progress."

This Internet-Draft will expire on 17 June 2027.

**Copyright Notice**

Copyright (c) 2026 IETF Trust and the persons identified as the document
authors. All rights reserved.

This document is subject to BCP 78 and the IETF Trust's Legal Provisions
Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect
on the date of publication of this document. Please review these documents
carefully, as they describe your rights and restrictions with respect to this
document. Code Components extracted from this document must include Revised
BSD License text as described in Section 4.e of the Trust Legal Provisions and
are provided without warranty as described in the Revised BSD License.

## 1. Introduction and Non-Goals

An authorization artifact can be valid when issued and unusable when executed.
A signing key may be revoked or replaced, the key epoch may have changed, a
circuit breaker may be active, a revocation view may be stale, a proof may
already have been consumed, a spend window may be exhausted, or a side-effect
tool may receive an argument the authorization never allowed. A gate that
checks only the artifact answers a different question from the one execution
requires.

This document specifies only the execution-time question: may this exact call
proceed now, given the effective authorization result, the server-side tool
contract, live state, and the gate's named configuration? Upstream producers
verify artifacts, proofs, network skew, and delegation chains and emit a
canonical authorization view. The gate validates that view, binds it to the
call, and enforces it against live state.

Non-goals: token issuance, delegation formats, delegation-chain monotonicity,
constraint-language negotiation, signature or proof verification algorithms,
HTTP header formats, Merkle logs, witness quorums, break-glass procedures, and
receipt signature interoperability.

## 2. Conventions and Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" are to
be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when,
they appear in all capitals.

- **Call bytes:** the exact UTF-8 JSON text received for the call. A pre-parsed
  object is not accepted.
- **Call digest:** lowercase hexadecimal SHA-256 [RFC6234] of the UTF-8 bytes
  of the RFC 8785 canonical JSON of the parsed call value.
- **Canonical authorization view (view):** closed-schema JSON object defined in
  Section 6, received as exact JSON text from the configured view provider.
- **View digest (`view_sha256`):** lowercase hexadecimal SHA-256 of
  the UTF-8 bytes of the RFC 8785 canonical JSON of the parsed view, computed
  by the gate over the accepted view.
- **View provider:** gate-configured trusted component producing the view. A
  caller-supplied view is a hint and is never used.
- **Tool contract:** server-side closed-schema JSON definition registered for
  the exact tool identity.
- **Live-state snapshot:** gate-obtained closed-schema JSON object containing
  key, revocation, breaker, replay, and velocity state.
- **Gate configuration:** closed-schema JSON object of deployment parameters
  listed in Section 9, received as exact JSON text.
- **Evaluation time:** a single RFC 3339 UTC instant using the `Z` suffix,
  fixed once at the start of the procedure.
- **Disposition:** `enforce` or `audit_only`.
- **Decision:** `allow` or `deny`.
- **Reason code:** one stable lowercase string from Section 13.
- **Leaf path:** a dot-separated path from the call root to a present value that
  is not a JSON object. An empty object contributes no leaf path. An array is a
  leaf value for surface enumeration; traversal through an array during
  extraction fails with `argument_type_mismatch`.
- **Whitespace-only string:** a string all of whose characters have the Unicode
  `White_Space` property.

## 3. Inputs and the Interoperability Boundary

The decision inputs are exactly:

1. call bytes;
2. canonical view bytes from the configured view provider;
3. tool contract bytes;
4. live-state snapshot bytes from the configured state provider;
5. gate configuration;
6. evaluation time;
7. disposition.

The snapshot bytes do not determine two store outcomes that the procedure
consumes:

1. the atomic check-and-reserve result, when step 10 performs the store
   operation;
2. the proof-mark result, when step 11 performs the mark.

Given the same call bytes, canonical view bytes, contract, snapshot, gate
configuration, evaluation time, and disposition, and the same store results,
two gates return the same decision and the same reason code. The closed store
result classes are defined in Section 10. The snapshot check is not a store
result: the snapshot, configuration, and evaluation time determine it.

For an `enforce` store failure or unknown check-and-reserve result, reservation
final state is determined by the three confirmation facts: confirmed no
reservation created records `null`; confirmed created and confirmed released
records `released`; creation or release not confirmed records `committed`.
`audit_only` records reservation `null`. Other decisions follow the commit and
release rules in Sections 11 and 12: no reservation created records `null`,
including after confirmed dispatch, unknown dispatch outcome, or TTL expiry;
confirmed dispatch of a created reservation records `committed`; confirmed
pre-dispatch release of a created reservation records `released`; when no
reservation was created, the receipt stays `null`; unconfirmed release after a
created reservation records `committed`; unknown dispatch outcome or TTL expiry
of a created reservation records `committed`. Two gates with the
same inputs, store results, disposition, and applicable confirmation facts
record the same reservation final state. Applicable confirmation facts include
creation, release, and dispatch confirmation.

The view provider and state provider are inside the gate's trust boundary. The
gate accepts a view only from the configured view provider and state only from
the configured state provider. Caller-supplied headers, claims, query
parameters, or metadata are hints and MUST NOT supply the view, state, or
configuration. A caller-supplied view is a hint and is never used: if the
provider view is absent, the gate denies `authorization_view_invalid`; if the
provider view is present and invalid, the gate denies
`authorization_view_invalid` from the provider view; a caller view beside a
valid provider view does not change the decision. A required snapshot that
exists only in caller-supplied data is missing state.

Evaluation time and disposition are decision inputs. Evaluation time MUST be an
RFC 3339 UTC instant using the `Z` suffix as defined in Section 4.2; a numeric
offset, a missing `Z`, or an unparsable instant produces no gate decision and no
conforming receipt. Disposition MUST be exactly `enforce` or `audit_only`; a
missing, mistyped, or other value produces no gate decision and no conforming
receipt. Neither invalid input has a reason code.

Artifact signature verification, holder proof-of-possession, upstream replay
tracking, network clock-skew handling, delegation-chain monotonicity, and AAT
verification are upstream. The view records their effective results so the
gate can compare them with the call and live state.

## 4. Parsing, JSON, Numbers, and Time

The call, view, contract, snapshot, and configuration are each received as
exact JSON text. The gate MUST parse the received text itself and MUST NOT
accept an already parsed object. JSON parsing follows [RFC8259] and I-JSON
[RFC7493] number and duplicate-name constraints.

For every JSON input:

- input MUST be valid UTF-8 with no trailing content, and MUST NOT begin with a
  UTF-8 byte order mark (U+FEFF);
- duplicate member names at any object nesting level MUST be rejected during
  parsing, comparing the unescaped member names so that `"a"` and `"\u0061"`
  are duplicates;
- every JSON string MUST be serializable under RFC 8785; a string that cannot
  be canonicalized, including a lone surrogate escape, MUST be rejected;
- every number token MUST pass the admissible-number rule below;
- the parsed value MUST satisfy the closed schema for that input.

### 4.1 Numbers

Parsed JSON numbers are IEEE 754 double-precision values. Equality and hashing
use the RFC 8785 form of the parsed value; thus `50`, `50.0`, and `5e1` denote
the same value and the same call digest, and `-0` and `0` also denote the same
value and serialize as `0`. The gate MUST NOT require a received number token
to already be in canonical spelling.

Before a number token is accepted, the gate MUST compare the mathematical value
denoted by the original token with the value recovered by parsing it. If the
RFC 8785 serialization of the parsed value does not denote the same
mathematical value as the original token, the input is rejected. For example,
`9007199254740993` parses to `9007199254740992` and is rejected. NaN, Infinity,
or any value that cannot be serialized under RFC 8785 is rejected.

Values used as integers (`epoch`, call `limit`, `window_seconds`, call-window
`committed` and `reserved` balances, and configuration `max_age` and
`reservation_ttl`) MUST parse to a whole number within `-(2^53 - 1)` through
`2^53 - 1` inclusive. Spend limits, spend-window `committed` and `reserved`
balances, and spend `requested_amount` are admissible numbers, not restricted
to integers.

Rejection uses the input's own failure code: `call_malformed` for the call,
`authorization_view_invalid` for the view, `contract_invalid` for the contract,
`live_state_invalid` for the snapshot. Non-conforming configuration produces no
gate decision and no conforming receipt, as described in Section 9.

### 4.2 Timestamps

Timestamps, including the evaluation-time input, are RFC 3339 UTC
instants using the `Z` suffix only; numeric offsets are rejected. Fractional
seconds are permitted. Timestamps are compared as instants. Differences such as
`evaluation_time - as_of` are measured in seconds and may include fractional
seconds even when `max_age` is an integer. A timestamp later than evaluation
time is invalid where the schema requires it not to be future-dated.

### 4.3 Strings and Paths

A string is missing for presence checks when absent, null, empty, or
whitespace-only.

A dot path is a sequence of object member names separated by `.`; paths under
`arguments` begin with `arguments`. Resolution uses own properties only. No
default value is substituted. Path matching is exact and case-sensitive.

Leaf paths are enumerated only over objects: a present value that is not an
object is one leaf path; an empty object contributes no leaf path. Surface
enumeration does not fail on arrays: a present array is treated as a leaf value
for surface checking. Extraction resolves the full path; if resolution
traverses through an array or a segment named `__proto__`, `constructor`, or
`prototype`, it fails closed with `argument_type_mismatch`. Surface enumeration
descends into nested objects and reports each present non-object value at its
full dot path; a nested object itself contributes no leaf. Extraction resolves
the full dot path through nested objects.

Whitespace-only strings are a missing required argument, not a type mismatch.
Zero and false are valid values.

## 5. Call Bytes and Call Digest

The call is parsed from its exact received JSON text under Section 4. The
parsed call MUST be an object whose members are exactly `tool`, `caller`,
`audience` (strings), and `arguments` (object). Missing or extra members,
duplicate members, invalid numbers, or wrong types deny with `call_malformed`.

The call digest is lowercase hexadecimal SHA-256 [RFC6234] of the UTF-8 bytes
of the RFC 8785 canonical JSON of the parsed object:

`{"arguments":...,"audience":...,"caller":...,"tool":...}`

The gate dispatches the parsed call value that was hashed. The executor MUST
receive that parsed value, or bytes that parse to that exact same value. The
gate MUST NOT approve one spelling of the call and later execute a different
argument object.

## 6. Canonical Authorization View

The view is exact JSON text received from the configured view provider, parsed
under Section 4. Only the provider view is used; a caller-supplied view is a
hint and is never used. If the provider view is absent, deny
`authorization_view_invalid`; if the provider view is present and invalid, deny
`authorization_view_invalid` from the provider view; a caller view beside a
valid provider view does not change the decision. The view is a closed
schema: unknown members, missing required members, wrong types, duplicate
members, duplicate key identifiers, duplicate limit identifiers, invalid
timestamps, or invalid numbers anywhere deny with
`authorization_view_invalid`. The gate computes the view digest over its RFC
8785 canonical form.

Required members:

- `version`: integer `0`.
- `issuer`: non-empty string. Checked against configuration `trusted_issuers`
  at step 3.
- `caller`: non-empty string.
- `audience`: non-empty string.
- `valid_from`, `valid_until`: UTC `Z` timestamps. The effective window after
  upstream skew handling.
- `key_refs`: non-empty array of unique objects
  `{"kid": non-empty string, "epoch": integer}`.
- `tools`: array of unique strings; duplicates deny with
  `authorization_view_invalid`.
- `constraints`: array of constraint objects. Each has `constraint_type`
  (string), `path` (string beginning with `arguments`), and the following
  allowed members only: `value`, `min`, `max`. Every constraint object is
  closed to those members plus `constraint_type` and `path`; an unknown member
  denies with `authorization_view_invalid` at step 2. For a `constraint_type`
  in the named set, step 2 also validates exact shape: `exact` requires
  `value` and forbids `min` and `max`; `range` requires both `min` and `max`,
  forbids `value`, and requires `min <= max`. A missing required member, a
  forbidden member, or a `range` with `min > max` for a named type denies with
  `authorization_view_invalid` at step 2. An object
  whose `constraint_type` is outside the named set is not otherwise
  shape-validated at step 2 and denies with `unknown_constraint_type` at step
  9. Duplicate constraint paths are allowed;
  multiple constraints on one path are evaluated together in view order. A
  constraint `path` MUST appear in the contract's `allowed_paths` or the
  contract is invalid at step 4.
- `limits`: array of unique limit objects. A call limit has `id`, `kind:
  "calls"`, `limit` (integer `>= 0`), and `window_seconds` (positive integer).
  A negative call limit denies with `authorization_view_invalid` at step 2;
  zero is a valid call-count ceiling. A spend limit has `id`, `kind:
  "spend"`, `limit` (admissible number `>= 0`), `extractor` (path beginning
  with `arguments`), `unit_extractor` (path beginning with `arguments`), `unit`
  (non-empty string), and `window_seconds` (positive integer). A negative spend
  limit denies with `authorization_view_invalid` at step 2; zero is a valid
  spend ceiling.
- `call_digest`: lowercase hexadecimal 64-character string, required.
- `proof`: required object `{"id": non-empty string}` naming the proof
  identifier used for replay state.

Optional member: `artifact_sha256`, opaque lowercase hexadecimal 64-character
string supplied by the producer for audit. The gate does not recompute an
artifact hash; the field is opaque view content covered by the view digest.

The view carries the effective tools, constraints, and limits after upstream
verification and delegation-chain attenuation. The gate does not receive a
delegation chain. AAT top-level argument constraint names map to
`arguments.<name>`; no AAT closed-world rule is imported.

Fields that are present, well formed, and disagree with the call or
configuration retain specific reason codes: `authorization_issuer_untrusted`,
`authorization_caller_mismatch`, `authorization_audience_mismatch`,
`authorization_not_yet_valid`, `authorization_expired`, `tool_not_allowed`, and
`call_binding_mismatch`.

## 7. Tool Contract and Argument Surface

The contract is exact JSON text selected for the exact call `tool`. Absent or
empty contract text denies with `unregistered_tool_contract`; present non-empty
text that fails parsing or violates the schema denies with `contract_invalid`.
The contract is a closed schema: unknown members, missing required members,
wrong types, duplicate members, invalid numbers, or paths outside `arguments`
deny with `contract_invalid`.

Required members:

- `version`: integer `0`.
- `contract_id`: non-empty string.
- `tool`: string equal to the call `tool`.
- `constraint_set`: object `{"id": string, "version": string}` equal to the
  configured `constraint_set`.
- `allowed_paths`: array of distinct dot paths, each beginning with
  `arguments`. It names every argument path the tool is allowed to receive.
- `extractors`: array of objects `{"path": path, "type": string}`. Each path
  MUST appear in `allowed_paths`.

The contract has no `limits` member. Every constraint path in the view MUST
appear in `allowed_paths`; otherwise `contract_invalid` at step 4. A contract
path containing a segment named `__proto__`, `constructor`, or `prototype`
denies with `contract_invalid` at step 4. Duplicate extractor paths deny with
`contract_invalid` at step 4. Limit extractor and unit-extractor paths MUST
have contract extractors; otherwise `unknown_extractor` at step 9. Allowed
paths do not require extractors; unconstrained named leaf values are permitted.

The allowed argument surface is enumerated from the call `arguments` object
using leaf paths as defined in Section 4.3. Every present leaf path MUST be
named in `allowed_paths`; a present path absent from `allowed_paths` denies
with `unexpected_argument`. Naming an argument in the contract records that
the gate considered it, even when no constraint further restricts it.

Extraction uses contract extractors in array order. An extractor type not
defined by the named constraint set denies with `unknown_extractor`. A missing
path, null value, or whitespace-only string denies with
`missing_required_argument`. A value of the wrong type denies with
`argument_type_mismatch`.

## 8. Live-State Snapshot

The snapshot is exact JSON text obtained from the configured state provider,
parsed under Section 4. Only provider state is used. A caller snapshot never
replaces or repairs provider state: it is a hint and MUST NOT be used. If the
provider snapshot is absent, the gate denies with `live_state_missing` before
schema validation. Present empty snapshot text is present text that does not
parse and denies `live_state_invalid`. If the provider snapshot is present and
invalid -- it does not parse, or violates the closed schema (unknown members,
missing required members, wrong types, duplicate members, invalid numbers) --
the gate ignores
any caller snapshot and denies with `live_state_invalid`. A caller snapshot
beside a present provider snapshot does not change the decision. Missing
required top-level components, key entries, limit windows, or replay entries
deny with `live_state_missing`.

Required top-level members: `version` (integer `0`), `snapshot_id`
(non-empty string), `observed_at`, `key`, `revocation`, `breakers`, `replay`
(conditionally), `velocity`. `version` MUST be present and equal to `0`.

`observed_at` is informational and MUST NOT be used for freshness. A future
`observed_at`, or any component `as_of` later than `observed_at`, denies with
`live_state_invalid`. Freshness uses each component `as_of`:
`as_of <= evaluation_time` and `evaluation_time - as_of <= max_age` for the
component class. A stale component denies with `live_state_stale`.

- `key`: `{"as_of", "entries": [entry]}`. Entry members are `kid`, `epoch`
  (integer), `status` (`active`, `grace`, or `revoked`), `not_before`,
  `not_after`, and `grace_until` (required only for `grace`). Duplicate `kid`
  entries deny with `live_state_invalid`. Every view `key_refs` member MUST
  have an entry; extra snapshot key entries are permitted and ignored. Key
  validity is `not_before <= evaluation_time <
  not_after`. `status: "grace"` requires `grace_until`, and the key MUST also
  satisfy `evaluation_time < grace_until`; a grace key without `grace_until`
  denies with `key_not_valid` at step 6. `status: "active"` and
  `status: "revoked"` require `grace_until` to be absent; a non-grace key
  carrying `grace_until` is contradictory state and denies with
  `live_state_invalid` at step 5 before key checks.
- `revocation`: `{"as_of", "complete": boolean, "authorization_status":
  "valid" | "revoked"}`. `complete: false` denies with `live_state_invalid`.
- `breakers`: `{"as_of", "complete": boolean, "entries": [{"scope", "target",
  "active": boolean, "effective_at"}]}`. Allowed scopes are exactly `caller`,
  `tool`, `audience`, and `key`; an unknown scope denies with
  `live_state_invalid`. `target` is a non-empty string matched exactly.
  `complete: false` denies with `live_state_invalid`.
- `replay`: `{"as_of", "complete": boolean, "proof_id", "status": "unseen" |
  "seen"}`. Required when the call tool is in configuration `side_effect_tools`.
  When the tool is not a side-effect tool, `replay` MAY be absent or present in
  either disposition; if present, its `proof_id` MUST equal view `proof.id` and
  step 8 is still skipped. When present, `complete: false` denies with
  `live_state_invalid`. An absent optional `replay` component skips replay
  presence and replay freshness: it denies neither `live_state_missing` nor
  `live_state_stale`. A present optional `replay` component is subject to replay
  freshness at step 5.4. For a side-effect tool, an absent `replay` denies
  `live_state_missing` at step 5.2 before freshness.
- `velocity`: `{"as_of", "store_id", "windows": [{"id", "kind", "committed",
  "reserved"}]}`. The velocity component MUST be present even when no limits
  are configured. Snapshot windows contain only `id`, `kind`, `committed`, and
  `reserved`; they do not carry limit values or window lengths. For a `calls`
  window, `committed` and `reserved` are integers `>= 0`; for a `spend` window,
  they are admissible numbers `>= 0`. A negative or wrong-type balance denies
  with `live_state_invalid`. Window ids MUST be unique and MUST correspond
  exactly to the view limit ids: when there are no limits, `windows` MUST be
  empty. A missing window denies with `live_state_missing` and an extra or
  unknown window denies with `live_state_invalid`. `kind` MUST match the view
  limit `kind`.

## 9. Gate Configuration and Constraint Set

Configuration is exact JSON text parsed under Section 4 and is a closed
schema. The gate MUST validate configuration at load. A missing or invalid
configuration, or unknown members, is a non-conforming deployment; the gate
MUST refuse to process calls. Non-conforming configuration produces no gate
decision and no conforming receipt; there is no reason code for it. Valid
configuration members are:

- `trusted_issuers`: non-empty array of distinct non-empty issuer strings,
  matched by exact string equality.
- `max_age`: object with exactly `key`, `revocation`, `breakers`, `replay`,
  and `velocity` members, each a non-negative integer (seconds).
- `constraint_set`: object `{"id": "cxp-gate-1", "version": "1"}` exactly.
  Any other set is invalid configuration and produces no decision and no
  conforming receipt.
- `reservation_ttl`: positive integer (seconds).
- `side_effect_tools`: array of strings compared by exact match with the call
  `tool`; duplicate entries are harmless.

No algorithm allowlist is present because the gate verifies no signature.

Constraint set `cxp-gate-1` version `1` is defined by this document. Extractor
types are `string`, `number`, and `boolean`. Constraint types are:

- `exact`: requires member `value`, an admissible JSON value. Passes when the
  extracted value's RFC 8785 serialization equals `value`'s RFC 8785
  serialization. If the extracted value and `value` have different JSON types,
  or either cannot be canonicalized, the predicate evaluates false and denies
  with `argument_constraint_failed`.
- `range`: requires members `min` and `max`, both admissible numbers, with
  `min <= max` validated at step 2. Passes for a numeric extracted value `v`
  when `min <= v <= max`. A `range` constraint requires a `number` extractor;
  if the extractor type is not `number`, the gate denies with
  `argument_type_mismatch`.

The member shape of each `exact` and `range` constraint is validated at view
step 2 as specified in Section 6. A constraint type outside the named set
denies with `unknown_constraint_type` at step 9. A constraint path with no
contract extractor denies with `unknown_extractor`. A spend limit amount
`extractor` MUST resolve to a contract extractor of type `number`, and its
`unit_extractor` MUST resolve to a contract extractor of type `string`;
otherwise the gate denies with `argument_type_mismatch` at step 9. A failed
predicate denies with `argument_constraint_failed`.

## 10. Decision Procedure

The gate fixes evaluation time once at the start and executes these steps in
order. Each step has the fixed internal order given below; the first failure
determines decision and reason code. A step that cannot be evaluated denies
with that step's invalid or missing code. In `audit_only`, the same steps and
reasons are recorded; only physical action and state mutation differ.

1. **Parse the call bytes and compute the call digest.** Apply Sections 4 and
   5. Pass: parsed call and digest. Fail: `call_malformed`.

2. **Validate the view from the configured view provider.** Exact view text
   only from the provider; apply Section 6 closed-schema validation, including
   rejecting a negative call limit or a negative spend limit; compute view
   digest. Pass: valid view and digest. Fail: `authorization_view_invalid`.

3. **Bind the view to the call.** Fixed substep order:
   3.1 `issuer` in configuration `trusted_issuers` -- else
       `authorization_issuer_untrusted`;
   3.2 `caller` equals call `caller` -- else `authorization_caller_mismatch`;
   3.3 `audience` equals call `audience` -- else
       `authorization_audience_mismatch`;
   3.4 `valid_from <= evaluation_time` -- else `authorization_not_yet_valid`;
   3.5 `evaluation_time < valid_until` -- else `authorization_expired`;
   3.6 call `tool` in view `tools` -- else `tool_not_allowed`;
   3.7 view `call_digest` equals computed call digest -- else
       `call_binding_mismatch`.

4. **Load and validate the contract.** Select contract for exact call `tool`.
   Validate Section 7 closed schema, `tool`, `constraint_set` equality with
   configuration, distinct `allowed_paths`, and every view constraint path in
   `allowed_paths`. Pass: valid contract. Fail:
   `unregistered_tool_contract`, `contract_invalid`.

5. **Load and validate the snapshot.** Exact snapshot text only from the
   configured state provider; a caller-supplied snapshot is ignored. Fixed
   substep order:
   5.1 provider snapshot text present -- else `live_state_missing` before
       schema validation; then parse, Section 8 closed schema, `version` equals
       `0` -- else `live_state_invalid`;
   5.2 required components, key entries, limit windows, and required replay
       entry present -- else `live_state_missing`;
   5.3 semantic validity: `complete` flags, breaker scopes, timestamps,
       `observed_at` consistency, key status/`grace_until` consistency,
       typed non-negative velocity balances, window-id correspondence, proof
       identifier equality -- else `live_state_invalid`;
   5.4 freshness in component order `key`, `revocation`, `breakers`, `replay`,
       `velocity` -- else `live_state_stale`. `replay` participates in freshness
       order only when it is present.

6. **Check keys and revocation.** Iterate view `key_refs` in array order. For
   each reference, in order: epoch equality (`key_epoch_mismatch`), status not
   `revoked` (`key_revoked`), validity window and grace (`key_not_valid`).
   After all keys, check fresh `revocation.authorization_status` -- `revoked`
   denies `authorization_revoked`. First failure wins.

7. **Check circuit breakers.** Iterate snapshot breaker `entries` in array
   order. An entry applies when `scope`/`target` exactly matches call `caller`,
   call `tool`, call `audience`, or a view `key_refs.kid`. If an applicable
   entry has `active: true` and `effective_at <= evaluation_time`, deny with
   `circuit_breaker_active`. Schema already validated scope and timestamp.

8. **Check replay state.** If call `tool` is not in `side_effect_tools`, skip
   this step and record it as `pass` with null reason. Otherwise require the
   fresh replay entry (presence at 5.2) and deny `proof_replayed` when `status`
   is `seen`.

9. **Arguments, extraction, constraints, spend unit.** Fixed substep order:
   9.1 surface: enumerate leaf paths under call `arguments`; any path absent
       from contract `allowed_paths` denies `unexpected_argument`;
   9.2 extractor recognition: contract extractors in array order with unknown
       type deny `unknown_extractor`; then limit extractor and unit-extractor
       existence in view limit array order, then constraint paths in view
       constraint array order; any missing extractor denies `unknown_extractor`;
   9.3 extraction: contract extractors in array order; missing path/null/
       whitespace-only denies `missing_required_argument`; wrong type denies
       `argument_type_mismatch`;
   9.4 constraint typing: view constraint array order; unknown type denies
       `unknown_constraint_type`; `range` over a non-`number` extractor denies
       `argument_type_mismatch`; a spend limit whose amount `extractor` does
       not resolve to a `number` extractor, or whose `unit_extractor` does not
       resolve to a `string` extractor, denies `argument_type_mismatch`;
   9.5 spend units: spend limits in view limit array order; exact extracted
       unit equality with limit `unit` else `spend_unit_mismatch`;
   9.6 predicates: view constraint array order; failed predicate denies
       `argument_constraint_failed`; then spend limits in view limit array
       order, where a negative extracted amount denies
       `argument_constraint_failed`.

10. **Reserve velocity or spend capacity.** Fixed substep order:
    10.1 evaluate limits in view limit array order using Section 11; a
        snapshot that already exceeds a limit denies the first failing limit
        with `call_rate_exceeded` or `spend_limit_exceeded` and never reaches
        the store;
    10.2 only after 10.1 passes, if the view has no limits, perform no store
        operation, create no reservation, and pass; otherwise perform the
        all-or-nothing atomic check and reserve (in `enforce`) or the same
        capacity check without creating a reservation (in `audit_only`). An
        atomic check that finds a limit exhausted denies the first failing
        limit in view order with `call_rate_exceeded` or `spend_limit_exceeded`
        and creates no reservation, including no partial reservation. A store
        failure or an unknown result denies `velocity_reservation_failed` by
        one rule; the receipt reservation state then depends only on
        confirmation as specified in Section 11 and Section 12. The `null` /
        `released` / `committed` confirmation rule applies only to `enforce`.
        In `enforce`, do not dispatch, and attempt to release any reservation
        that may have been created. In `audit_only`, do not create, commit, or
        release a reservation; a store failure or unknown capacity-check result
        still denies `velocity_reservation_failed`, and the receipt reservation
        stays `null`.

11. **Decide and consume.** If any earlier step failed, return deny with the
    first reason. Otherwise the decision is allow with reason `allowed`. In
    `enforce` for a side-effect tool, atomically mark the proof identifier
    `unseen` to `seen` before dispatch, with outcomes in this order: known
    success continues toward dispatch; a known already-consumed result
    (including a proof consumed concurrently between step 8 and this mark)
    denies `proof_replayed`; a known store failure, or an outcome the gate
    cannot classify, denies `replay_consume_failed`. A successful mark is not
    reverted, and the gate MUST NOT attempt to revert a mark that may already
    have been written on an unknown outcome. If step 10 created no reservation,
    record reservation `null`; apply the release-confirmation rule only when a
    reservation was created. A view with no limits creates no reservation, and a
    later mark denial on that call still denies with the mark reason while the
    receipt reservation stays `null`. Do not record `committed` for a reservation
    that was never created. For a created reservation, on a step 11 denial or on
    an unknown mark outcome: do not dispatch; attempt to release the reservation
    created at step 10; record `released` only when release is confirmed; record
    `committed` when release cannot be confirmed. `audit_only` does not mark the
    proof and does not mutate reservations. On confirmed dispatch, commit the
    reservation only when one was created; if step 10 created no reservation,
    the receipt reservation stays `null`. On definite pre-dispatch failure after
    allow, for a created reservation attempt to release it and record `released`
    only when release is confirmed, otherwise `committed`. A definite
    pre-dispatch failure leaves a successful proof mark `seen` only when step 11
    marked the proof (an `enforce` side-effect tool); a decision that performed
    no mark leaves no proof mark.

Store result classes. The atomic check-and-reserve result is one of: capacity
available; one or more named limits exhausted (naming the exhausted limits so
the gate denies the first failing limit in view order); store failure; unknown.
In `audit_only`, the capacity check returns the same result classes and creates
no reservation. An atomic check-and-reserve result is an input only when step 10
performs the store operation; a view with no limits performs no store operation.
The proof-mark result is one of: marked; already consumed;
store failure; unknown. A proof-mark result is an input only for an `enforce`
decision on a side-effect tool; other decisions do not perform the mark.

## 11. Velocity: Reserve, Commit, and Release

This document decides one effective view. Limits in force are exactly the
view `limits`; there are no contract limits and no multi-view intersection.

Usage uses the snapshot pre-aggregated model. For a limit with snapshot window
`id`, usage as of the snapshot is `committed + reserved`. Freshness of the
snapshot is what makes that aggregate current. The gate does not re-filter
individual reservations. For a `calls` limit, `requested_amount` is the integer
`1`. For a `spend` limit, `requested_amount` is the numeric value extracted by
the limit's `extractor` and MUST be `>= 0`, as enforced at step 9; the unit is
checked at step 9. A call passes when:

`committed + reserved + requested_amount <= limit`.

Every limit present in the view is checked; a shorter child window does not
replace an ancestor limit. If any limit fails, the corresponding code from the
first failing limit in view array order wins.

In `enforce`, when the view has one or more limits, passing all limits MUST
atomically create a reservation for every applicable limit. A reservation
records limit identity, requested amount,
creation time, and `reservation_ttl`. The atomic check-and-reserve is
all-or-nothing: if it finds a limit exceeded, it denies the first failing limit
in view order with `call_rate_exceeded` or `spend_limit_exceeded` and creates no
reservation, including no partial reservation.

A store failure or an unknown check-and-reserve result uses one rule: both deny
`velocity_reservation_failed`. In `enforce`, do not dispatch, and attempt to
release any reservation that may have been created. In `audit_only`, keep the
deny reason and forward the call; create and release no reservation. In
`enforce`, the receipt reservation state then depends only on confirmation:
`null` when the gate confirms that no reservation was created; `released` when
the gate confirms that a reservation was created and that release succeeded;
`committed` when creation or release cannot be confirmed. Record `released` only
after that release is confirmed. The reason stays `velocity_reservation_failed`
in all three cases; only the reservation state changes. A timeout uses this same
rule; classify it by what the gate can confirm, not by whether the store called
the outcome a failure or an unknown result.

In `audit_only`, when the view has one or more limits, perform the same atomic
capacity check and record the same reason without creating a reservation. An
unknown capacity-check result or a capacity-check store failure still denies
`velocity_reservation_failed`, the gate creates no reservation, and the receipt
reservation stays `null`. The `null` / `released` / `committed` confirmation
rule applies only to `enforce`. A view with no limits calls the store in neither
disposition.

If no reservation was created, record reservation `null`, including after a
step 11 denial.

After a reservation is created:

- On confirmed dispatch, commit it, adding it to committed usage at the
  execution timestamp.
- Before dispatch, or on a definite failure before any side effect, attempt to
  release it; record `released` only when release is confirmed, and `committed`
  when release cannot be confirmed.
- A step 11 denial after the reservation was created (including `proof_replayed`
  and `replay_consume_failed`), or an unknown proof-mark outcome, does not
  dispatch and attempts to release the reservation; record `released` only when
  release is confirmed, otherwise `committed`.
- Release confirmation applies to every release path above: confirmed successful
  release records `released`; an unconfirmed release records `committed`. Do not
  dispatch on a deny. An unconfirmed release is not a silent release;
  `committed` ensures capacity is not treated as free. In `audit_only`, no
  reservation is created or released and the receipt records `null`.
- If dispatch outcome is unknown, or `reservation_ttl` elapses without an
  explicit release, the reservation MUST resolve to final state `committed`
  and remain in the window. It MUST NOT be silently released. `unresolved` is
  not a final receipt state.
- An expired reservation MUST NOT be dispatched. If dispatch has not occurred
  before `reservation_ttl`, the gate re-runs the entire procedure. A re-run is a
  new decision: it fixes a fresh evaluation time and loads fresh live state
  with current `as_of` and `observed_at`, rather than reusing the prior snapshot
  or timestamp. The expired reservation is retained as `committed` before the
  re-run, so the fresh snapshot reflects it in `committed` usage. No re-run
  exception is granted for replay: the ordinary step 8 and step 11 checks
  apply. A conforming state provider returns the consumed proof status, `seen`,
  after a successful mark. The gate still applies step 8 to the snapshot it
  received: because the first decision already marked the proof `seen` at step
  11 and that mark is not reverted, the fresh snapshot shows `seen` and a
  side-effect tool denies with `proof_replayed` at step 8, creating no new
  reservation. If the snapshot says `unseen` but the step 11 atomic mark finds
  the proof already consumed, step 11 denies with `proof_replayed`. A genuinely
  new dispatch requires a new proof identifier in a new view. The receipt from the first decision continues to record its
  reservation as `committed`; the re-run produces a second receipt, which
  records `null` reservations when the re-run denies before step 10.

In `audit_only`, the gate computes the same usage check but MUST NOT create,
commit, or release a reservation. Missing velocity state is `live_state_missing`
at step 5; malformed or incomplete velocity state is `live_state_invalid` at
step 5.

## 12. Disposition and Receipt

`enforce` blocks a `deny`. `audit_only` records the same `decision` and
`reason_code` enforcement would produce and forwards the call. A failed check
in `audit_only` remains `decision: deny` and MUST NOT be recorded as success or
use an allow code. `action_taken` is `blocked` for an `enforce` deny and
`forwarded` otherwise.

`action_taken` records gate disposition only. `forwarded` asserts that the gate
did not block the call; it is not evidence that dispatch occurred or succeeded,
including when a definite pre-dispatch failure follows an `allow`. The receipt
does not record a dispatch outcome and MUST NOT be read as external execution
verification.

An invalid evaluation time or disposition produces no gate decision and no
conforming receipt, as stated in Section 3; no reason code is defined.

After an `allow`, a definite pre-dispatch failure keeps `decision: allow` and
`reason_code: allowed`. If step 10 created no reservation, the receipt
reservation stays `null`. If a reservation was created, the gate attempts to
release it and records `released` when release is confirmed and `committed`
when release cannot be confirmed. A successful proof mark is left `seen` only
when step 11 marked the proof (an `enforce` side-effect tool); a decision that
performed no mark leaves no proof mark. KAT-55 is an example of confirmed
release.

Every decision produces a receipt with these REQUIRED members:

- `version`: integer `0`.
- `receipt_id`: implementation-chosen unique identifier; not deterministic.
- `evaluation_time`: the UTC instant used.
- `disposition`: `enforce` or `audit_only`.
- `decision`: `allow` or `deny`.
- `reason_code`: exact string from Section 13.
- `action_taken`: `blocked` or `forwarded`.
- `call_binding`: always an object with `tool`, `caller`, `audience`, and
  `call_digest`. If step 1 fails, all four members are `null`.
- `view_sha256`: gate-computed view digest when step 2 passes, otherwise
  `null`.
- `contract_id`: contract identifier when the contract text parsed and
  contained it, including when step 4 later rejects the contract; `null` when
  no contract was selected/parsed or step 4 was not reached.
- `state`: exact parsed snapshot value when the provider snapshot text parsed,
  including when step 5 later denies validation or freshness; `null` when the
  provider supplied no snapshot text, the provider snapshot was unparsable, or
  step 5 was not reached. The receipt MUST NOT copy a caller-supplied snapshot
  into `state`. A state reference is not conforming.
- `checks`: array of exactly 11 objects `{"step": 1..11, "result":
  "pass"|"fail"|"not_run", "reason_code": string|null}`. Steps before the first
  failure are `pass` with null reason (including a skipped step 8); the first
  failing step is `fail` with the reason; all later steps are `not_run` with
  null reason. If all pass, every step is `pass` with null reason.
- `reservation`: `null` when none was created (including all denials before
  step 10, all `audit_only` calls, a step 11 denial after a no-limit
  decision that created no reservation, and an allow that created no
  reservation, including after confirmed dispatch, unknown dispatch outcome,
  TTL expiry, or definite pre-dispatch failure), otherwise an
  object with an implementation-chosen reservation identifier (not
  deterministic) and final state `committed` or `released`. For an `enforce` store failure or unknown
  check-and-reserve result, the three confirmation cases apply: `null` when the
  gate confirms that no reservation was created, `released` when the gate
  confirms creation and successful release, and `committed` when creation or
  release cannot be confirmed. `audit_only` always records `null`. For any
  created reservation, confirmed release records `released` and unconfirmed
  release records `committed`, including a step 11 denial, an unknown
  proof-mark outcome, and a definite pre-dispatch failure after allow.
  Unresolved dispatch outcomes and TTL expiry of a created reservation resolve
  to `committed`.

Receipts MUST NOT contain raw argument values, prompts, tokens, or secrets.

Conformance is the decision procedure and receipt contents. A conforming
receipt assertion MUST check every deterministic member and the null rules for
early-denial cases. Deterministic members are `decision`, `reason_code`,
`call_binding`, `view_sha256`, `contract_id`, `state`, `checks`, `disposition`,
`action_taken`, `evaluation_time`, and `reservation` final state; `receipt_id`
and the reservation identifier are not deterministic. Receipt signature
production and verification are deferred. A consumer treats an unknown
`reason_code` as a denial.

## 13. Reason Codes

Reason codes are lowercase ASCII strings private to this document; no IANA
registry is requested. Codes compare exactly. Any code outside this table is a
denial. Row order reflects intra-step priority where applicable.

| Code | Step | Condition |
|---|---|---|
| `allowed` | 11 | All steps passed. |
| `call_malformed` | 1 | Call bytes are invalid JSON, non-UTF-8, BOM-prefixed, have duplicate members, uncanonicalizable strings, inadmissible numbers, or wrong/missing/extra typed members. |
| `authorization_view_invalid` | 2 | View unavailable, caller-supplied (the required provider view is absent and only a caller view was offered), BOM-prefixed, unparsable, violates closed schema, has duplicate members (including names that match only after unescaping), uncanonicalizable strings, duplicate key/limit ids or tools, invalid constraint shape, negative call or spend limit, missing `call_digest`, invalid timestamps/numbers, or empty `key_refs`. A caller view beside a valid provider view is not a denial. |
| `authorization_issuer_untrusted` | 3 | View `issuer` is not in configuration `trusted_issuers`. |
| `authorization_caller_mismatch` | 3 | View `caller` differs from call `caller`. |
| `authorization_audience_mismatch` | 3 | View `audience` differs from call `audience`. |
| `authorization_not_yet_valid` | 3 | Evaluation time precedes view `valid_from`. |
| `authorization_expired` | 3 | Evaluation time is at or after view `valid_until`. |
| `tool_not_allowed` | 3 | Call `tool` is not in view `tools`. |
| `call_binding_mismatch` | 3 | View `call_digest` differs from computed call digest. |
| `unregistered_tool_contract` | 4 | No contract registered for exact tool identity, or selected contract text is absent or empty. |
| `contract_invalid` | 4 | Present contract text is unparsable, or contract violates closed schema, mismatches tool/configured constraint set, has invalid or prohibited path segments, duplicate extractor paths, or omits a view constraint path from `allowed_paths`. |
| `live_state_missing` | 5 | State provider returned no snapshot (a caller-supplied snapshot is ignored), or a required snapshot component, key entry, limit window, or required replay entry is absent. |
| `live_state_stale` | 5 | A snapshot component exceeds configured `max_age`. |
| `live_state_invalid` | 5 | Present snapshot text is unparsable, or snapshot violates closed schema, wrong `version`, incomplete state, unknown breaker scope, `grace_until` on non-grace key, negative or wrong-type velocity balance (including fractional call balance), inconsistent timestamps/windows/proof id, or extra window. |
| `key_epoch_mismatch` | 6 | Snapshot key epoch differs from view key reference epoch. |
| `key_revoked` | 6 | Required key status is `revoked`. |
| `key_not_valid` | 6 | Key outside `[not_before, not_after)`, or grace without usable `grace_until`/outside window. |
| `authorization_revoked` | 6 | Fresh revocation result reports authorization revoked. |
| `circuit_breaker_active` | 7 | Applicable breaker active with `effective_at <= evaluation_time`. |
| `proof_replayed` | 8, 11 | Replay status is `seen`, or the step 11 atomic mark finds the proof already consumed. |
| `unexpected_argument` | 9 | Present leaf argument path absent from contract `allowed_paths`. |
| `unknown_extractor` | 9 | Extractor type outside named set, or limit/constraint path lacks an extractor. |
| `missing_required_argument` | 9 | Required path absent, null, or whitespace-only. |
| `argument_type_mismatch` | 9 | Extracted value wrong type, array traversal, `range` over non-`number` extractor, non-`number` spend amount extractor, or non-`string` spend unit extractor. |
| `unknown_constraint_type` | 9 | Constraint type not defined by named constraint set. |
| `spend_unit_mismatch` | 9 | Extracted unit differs from spend limit `unit`. |
| `argument_constraint_failed` | 9 | Constraint predicate evaluates false (including type-incomparable `exact` value) or extracted spend amount is negative. |
| `velocity_reservation_failed` | 10 | A store failure (including a store failure that cannot complete the check-and-reserve) or an unknown check-and-reserve result. Reservation state follows the confirmation rule: `null` when confirmed none created, `released` when confirmed created and released, `committed` when creation or release cannot be confirmed; `audit_only` records `null`. |
| `call_rate_exceeded` | 10 | Call-count limit would be exceeded, including when an atomic check finds this limit exhausted. |
| `spend_limit_exceeded` | 10 | Spend limit would be exceeded, including when an atomic check finds this limit exhausted. |
| `replay_consume_failed` | 11 | Atomic `unseen` to `seen` proof consumption failed because the store could not complete it or the mark outcome is unknown. An already-consumed result is not a store failure and is `proof_replayed`. |

## 14. Known-Answer Tests

All KATs use evaluation time `2026-12-17T00:00:00Z`, disposition `enforce`
unless stated, and the common configuration, contract, view, call, and snapshot
below with only the stated change. Each JSON fixture is shown wrapped for readability; its
exact canonical UTF-8 text is the RFC 8785 canonical serialization of the
displayed JSON value, with no trailing newline. Each digest is computed from
that canonical text, and a mismatch is a vector defect. Each KAT requires a receipt assertion:
verify every deterministic member, the null rules for early denials, and the
`checks` array derived from the first failing step (pass before, fail at, and
not_run after).

### 14.1 Common fixture

Common gate configuration canonical text:

```text
{
 "constraint_set": {"id":"cxp-gate-1","version":"1"},
 "max_age": {
  "breakers": 10,
  "key": 10,
  "replay": 10,
  "revocation": 10,
  "velocity": 10
 },
 "reservation_ttl": 30,
 "side_effect_tools": ["refund"],
 "trusted_issuers": ["https://auth.example"]
}
```

Common call canonical bytes:

```text
{
 "arguments": {"amount":50,"currency":"USD","reason":"customer"},
 "audience": "https://api.example",
 "caller": "agent:1",
 "tool": "refund"
}
```

Common call digest:
`f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201`

Common view canonical bytes:

```text
{
 "audience": "https://api.example",
 "call_digest":
  "f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201",
 "caller": "agent:1",
 "constraints": [
  {
   "constraint_type": "exact",
   "path": "arguments.currency",
   "value": "USD"
  },
  {
   "constraint_type": "exact",
   "path": "arguments.reason",
   "value": "customer"
  },
  {
   "constraint_type": "range",
   "max": 100,
   "min": 0,
   "path": "arguments.amount"
  }
 ],
 "issuer": "https://auth.example",
 "key_refs": [{"epoch":3,"kid":"k1"}],
 "limits": [
  {"id":"call-60","kind":"calls","limit":10,"window_seconds":60},
  {
   "extractor": "arguments.amount",
   "id": "spend-300",
   "kind": "spend",
   "limit": 500,
   "unit": "USD",
   "unit_extractor": "arguments.currency",
   "window_seconds": 300
  }
 ],
 "proof": {"id":"proof-1"},
 "tools": ["refund"],
 "valid_from": "2026-12-16T00:00:00Z",
 "valid_until": "2026-12-18T00:00:00Z",
 "version": 0
}
```

Common view digest (`view_sha256`):
`819317124fb2550539ccaeeca5aee47dea554784e9c0b6be01e182e184293348`

Common contract canonical bytes:

```text
{
 "allowed_paths": [
  "arguments.amount",
  "arguments.currency",
  "arguments.reason"
 ],
 "constraint_set": {"id":"cxp-gate-1","version":"1"},
 "contract_id": "refund-v1",
 "extractors": [
  {"path":"arguments.amount","type":"number"},
  {"path":"arguments.currency","type":"string"},
  {"path":"arguments.reason","type":"string"}
 ],
 "tool": "refund",
 "version": 0
}
```

Common snapshot canonical bytes:

```text
{
 "breakers": {
  "as_of": "2026-12-17T00:00:00Z",
  "complete": true,
  "entries": []
 },
 "key": {
  "as_of": "2026-12-17T00:00:00Z",
  "entries": [
   {
    "epoch": 3,
    "kid": "k1",
    "not_after": "2027-01-01T00:00:00Z",
    "not_before": "2026-01-01T00:00:00Z",
    "status": "active"
   }
  ]
 },
 "observed_at": "2026-12-17T00:00:00Z",
 "replay": {
  "as_of": "2026-12-17T00:00:00Z",
  "complete": true,
  "proof_id": "proof-1",
  "status": "unseen"
 },
 "revocation": {
  "as_of": "2026-12-17T00:00:00Z",
  "authorization_status": "valid",
  "complete": true
 },
 "snapshot_id": "s1",
 "velocity": {
  "as_of": "2026-12-17T00:00:00Z",
  "store_id": "v1",
  "windows": [
   {"committed":2,"id":"call-60","kind":"calls","reserved":0},
   {"committed":150,"id":"spend-300","kind":"spend","reserved":0}
  ]
 },
 "version": 0
}
```

### 14.2 Recomputed digests for mutating vectors

Applying the stated change to the common object and RFC 8785 canonicalizing
yields:

| Vector | Mutated call digest | Mutated view digest |
|---|---|---|
| KAT-06 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `a16a98c6f94251ac564826a6db83a6644a54897e54398268adc1dbef74792073` |
| KAT-09 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `18444f5a78243d982687275e1454fa0fcf318ea8486d1d92bbe5bebc2dba65b0` |
| KAT-10 | `288a4b964d532838168a9fe1b54f7fba99596a2386885cf9cab06aaf3b5b7885` | `3360b4d041f5be0969ecf588d9cb327a8b4194ec8248b56fcab579ecfd819132` |
| KAT-15 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `08d9c685ff6dd57f1905c20e47b1039ac1f8c6e751ce302304b581bff5bcdf12` |
| KAT-16 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `4726875781ec05362b078ff6dfb7df4fbf41e749ea4ea45944c3a7e44bcef4ef` |
| KAT-17 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `4357580e921a4c2c655f0c2b3aec1c4db3714a7301fe22e5dafebb79ec45d551` |
| KAT-18 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `61d693940c7aff661557bb56d48f404c8b6a0821b0180c17ed4f5ca9662ddffa` |
| KAT-19 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `997d56a02aaea343dd1a4f61eb54549749ad50d70370f863f485e445e698c11f` |
| KAT-20 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `d21291316bca01334483268b5921728995ee433f21019f2a286ddb6c4cfd0627` |
| KAT-27 | `ff34c181215ea1ca80fba5223e57ebf5fc722ffddb4eeeaa204a520be5d11de9` | `e21d57bafa9ae8c7757bc98ec9b4040945a190dc018a5f89c94518e05ebe6a14` |
| KAT-28 | `1712be32062a36ec4816b198c315e83933019b605ef7ae5d9ee0bad19b31d089` | `3b3530e8a60493fccee3a4336b5eacb0f684881458dc88b09dc10da94dfde0e0` |
| KAT-32 | `3b7ccf46448cd184408222cc7b63a44f2773db78087bbb80c36ac4758bd12afb` | `38f4c741db807239cac8588deee1e63c3fb4ca01523a6275f95ff4860b3bbe36` |
| KAT-33 | `3c211e878d3b985243dd898449d7dfd32af6fcd236987f5227e31c24cab4c13d` | `3d5d3fab06c80e31797d0ad414c91a7fcf549982264e1acb31f8e3d3a2cb5085` |
| KAT-79 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `3b6664e35d1cce5111c9b57022f97848d30a47000dbb65f1ce2556b81ef16a5a` |
| KAT-80 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `3b6664e35d1cce5111c9b57022f97848d30a47000dbb65f1ce2556b81ef16a5a` |

### 14.3 Decision vectors

Where a vector mutates the call or view, the mutated canonical value is the
common object with the stated change, and call/view digests are recomputed and
published in Section 14.2 or below. Where the call changes, view `call_digest`
is updated unless the test is specifically a binding mismatch. Snapshot
changes do not alter view digests.

| Test | Change from common fixture | Expected decision | Expected reason |
|---|---|---|---|
| KAT-01 Allow | None; in `enforce` dispatch is confirmed, so reservation is `committed` as in KAT-54. | `allow` | `allowed` |
| KAT-02 Stale state | Set all snapshot component `as_of` and `observed_at` to `2026-12-16T23:59:00Z`. | `deny` | `live_state_stale` |
| KAT-03 Revoked key | Set key entry `status` to `revoked`. | `deny` | `key_revoked` |
| KAT-04 Active breaker | Set `breakers.entries` to `[{"scope":"tool","target":"refund","active":true,"effective_at":"2026-12-16T23:59:00Z"}]`. | `deny` | `circuit_breaker_active` |
| KAT-05 Spend cap | Set `spend-300.committed` to `480`. | `deny` | `spend_limit_exceeded`; reservation `null` |
| KAT-06 Unknown constraint | Change `reason` constraint `constraint_type` to `regex`. | `deny` | `unknown_constraint_type` |
| KAT-07 Missing state | Remove `revocation` from snapshot. | `deny` | `live_state_missing` |
| KAT-08 Audit-only deny | Use KAT-02 snapshot with disposition `audit_only`. | `deny` | `live_state_stale`; `action_taken: forwarded` |
| KAT-09 Shorter child window | Set parent `call-60.committed` to `10`; append view limit `{"id":"call-10","kind":"calls","limit":2,"window_seconds":10}`; append snapshot window `{"id":"call-10","kind":"calls","committed":0,"reserved":0}`. | `deny` | `call_rate_exceeded`; reservation `null` |
| KAT-10 Missing argument | Remove `reason` from call arguments; keep view constraint and contract `allowed_paths`. | `deny` | `missing_required_argument` |
| KAT-11 Grace valid | Set key `status` to `grace` and `grace_until` to `2026-12-17T00:01:00Z`; in `enforce` dispatch is confirmed, so reservation is `committed` as in KAT-54. | `allow` | `allowed` |
| KAT-12 Grace expired | Set key `status` to `grace` and `grace_until` to `2026-12-17T00:00:00Z`. | `deny` | `key_not_valid` |
| KAT-13 Grace without end | Set key `status` to `grace` and omit `grace_until`. | `deny` | `key_not_valid` |
| KAT-14 Key epoch mismatch | Set snapshot key `epoch` to `4`. | `deny` | `key_epoch_mismatch` |
| KAT-15 Expired authorization | Set view `valid_until` to `2026-12-17T00:00:00Z`. | `deny` | `authorization_expired` |
| KAT-16 Not yet valid | Set view `valid_from` to `2026-12-17T00:00:01Z`. | `deny` | `authorization_not_yet_valid` |
| KAT-17 Caller mismatch | Set view `caller` to `agent:2`. | `deny` | `authorization_caller_mismatch` |
| KAT-18 Audience mismatch | Set view `audience` to `https://other.example`. | `deny` | `authorization_audience_mismatch` |
| KAT-19 Tool not allowed | Set view `tools` to `["other"]`. | `deny` | `tool_not_allowed` |
| KAT-20 Call-digest mismatch | Set view `call_digest` to 64 zero characters. | `deny` | `call_binding_mismatch` |
| KAT-21 Incomplete revocation | Set `revocation.complete` to `false`. | `deny` | `live_state_invalid` |
| KAT-22 Incomplete breakers | Set `breakers.complete` to `false`. | `deny` | `live_state_invalid` |
| KAT-23 Fresh revoked artifact | Set `revocation.authorization_status` to `revoked`. | `deny` | `authorization_revoked` |
| KAT-24 Caller-supplied view | Omit configured-provider view; submit caller view. | `deny` | `authorization_view_invalid` |
| KAT-25 Missing view member | Omit `version` from view. | `deny` | `authorization_view_invalid` |
| KAT-26 Audit-only allow | Set disposition to `audit_only`. | `allow` | `allowed`; `action_taken: forwarded`; reservation `null` |
| KAT-27 Unexpected argument | Add call argument `destination` = `"acct-2"`. | `deny` | `unexpected_argument` |
| KAT-28 Spend unit mismatch | Set call `currency` to `EUR`; set view currency constraint `value` to `EUR`; keep limit `unit: "USD"`. | `deny` | `spend_unit_mismatch` |
| KAT-29 Replay seen | Set `replay.status` to `seen`. | `deny` | `proof_replayed` |
| KAT-30 Missing replay state | Remove `replay` while tool is in `side_effect_tools`. | `deny` | `live_state_missing` |
| KAT-31 Stale revocation, good status | Set `revocation.as_of` to `2026-12-16T23:59:00Z`, status `valid`. | `deny` | `live_state_stale` |
| KAT-32 Constraint failed | Set call `amount` to `150`. | `deny` | `argument_constraint_failed` |
| KAT-33 Argument type | Set call `amount` to `"50"`. | `deny` | `argument_type_mismatch` |
| KAT-34 Unknown extractor | Set contract `amount` extractor `type` to `object`. | `deny` | `unknown_extractor` |
| KAT-35 Missing velocity window | Remove `spend-300` snapshot window. | `deny` | `live_state_missing` |
| KAT-36 Missing contract | Register no contract for `refund`. | `deny` | `unregistered_tool_contract` |
| KAT-37 Contract set mismatch | Set contract `constraint_set.version` to `2`. | `deny` | `contract_invalid` |
| KAT-38 Precedence key over breaker | Set key `status` to `revoked` and KAT-04 breaker. | `deny` | `key_revoked` |
| KAT-39 Precedence state over key | Set KAT-02 stale snapshot and KAT-03 revoked key. | `deny` | `live_state_stale` |
| KAT-40 Precedence call over state | Send malformed call bytes and KAT-02 stale snapshot. | `deny` | `call_malformed` |
| KAT-41 Unknown breaker scope | Set breaker entry `scope` to `"tenant"`. | `deny` | `live_state_invalid` |
| KAT-42 Empty key references | Set view `key_refs` to `[]`. | `deny` | `authorization_view_invalid` |
| KAT-43 Unknown contract member | Add member `limits` to contract. | `deny` | `contract_invalid` |
| KAT-44 Unknown snapshot member | Add member `extra` to snapshot. | `deny` | `live_state_invalid` |
| KAT-45 Unknown view member | Add member `extra` to view. | `deny` | `authorization_view_invalid` |
| KAT-46 Missing velocity component | Remove `velocity` from snapshot. | `deny` | `live_state_missing` |
| KAT-47 Array argument | Set call `arguments.amount` to `[50]`. | `deny` | `argument_type_mismatch` |
| KAT-48 Whitespace-only argument | Set call `reason` to `"  "` (two spaces). | `deny` | `missing_required_argument` |
| KAT-49 Untrusted issuer | Set view `issuer` to `https://untrusted.example`. | `deny` | `authorization_issuer_untrusted` |
| KAT-50 Precedence step 3 | Set view `caller` to `agent:2` and `valid_until` to `2026-12-17T00:00:00Z`. | `deny` | `authorization_caller_mismatch` |
| KAT-51 Precedence step 6 | Set snapshot key `epoch` to `4` and `status` to `revoked`. | `deny` | `key_epoch_mismatch` |
| KAT-52 Precedence step 9 | Remove call `reason` and set call `amount` to `150`. | `deny` | `missing_required_argument` |
| KAT-53 Precedence step 10 | Set snapshot `call-60.committed` to `10` and `spend-300.committed` to `480`. | `deny` | `call_rate_exceeded`; reservation `null` |

Additional recomputed digests for mutating precedence vectors:

| Vector | Mutated call digest | Mutated view digest |
|---|---|---|
| KAT-50 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `b0205c3733bd6f4edbe28d54456a23cc402bec5bcc50630e2f848ff1d281f048` |
| KAT-52 | `6550ba9651fea6fe51eb7ea757c28c87520f725f4b69a747a497e722acdc249d` | `653a8a9980fb5dbc9acfdeb8fbf54685d5416ff74e3177cf4f12111d10b2bc88` |
| KAT-47 | `507b67716f5b86bbcafd3abef94324a9e8f5a4c7ff1fae9d3deb31953382ab1f` | `a126ac45f42faa07554dafbab9d5d87982b0372af813b2a0f046e6897ad04990` |
| KAT-48 | `14e2a71cc1e7cfdf65855ac8dbc6a67d69526e2a92f2cf92ecd9546c9c0053c4` | `702d69d23df8311dd47f9811ef5e0e5928c0486c92cb74172138d97e3459a2d1` |
| KAT-49 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `f3bc9cc2d0d1dda16e24928bbc69bc887070788c202111663cecf9ac5e4477ed` |

### 14.4 Reservation, replay, and effect vectors

These use `reservation_ttl` of 30 seconds and state expected decision, reason,
and final reservation state.

| Test | Condition | Expected decision | Expected reason | Reservation state |
|---|---|---|---|---|
| KAT-54 Commit | KAT-01 passes in `enforce`; dispatch confirmed. | `allow` | `allowed` | `committed` |
| KAT-55 Post-decision release | KAT-01 passes in `enforce`; definite pre-dispatch failure before side effect; release confirmed. | `allow` | `allowed` | `released` |
| KAT-56 Unresolved resolves committed | KAT-01 passes in `enforce`; dispatch outcome unknown or 30 seconds elapse without release. | `allow` | `allowed` | `committed`; not released |
| KAT-57 Expired reservation re-run | KAT-01 passes in `enforce`; dispatch does not occur before 30 seconds elapse, so the first reservation is retained as `committed`. The re-run fixes a new evaluation time `2026-12-17T00:00:30Z` and loads a fresh snapshot with `as_of` and `observed_at` set to `2026-12-17T00:00:30Z`, `replay.status: "seen"`, and `call-60.committed: 3`, `spend-300.committed: 200`. | Re-run `deny` | Re-run `proof_replayed` | First `committed`; re-run `null` (steps 1-7 pass, step 8 fails, steps 9-11 `not_run`) |
| KAT-58 Atomic reservation failure | Store cannot complete the check-and-reserve; the gate confirms that no reservation was created. | `deny` | `velocity_reservation_failed` | `null`; confirmed none created |
| KAT-59 Second use of proof | KAT-01 allowed in `enforce` and proof marked `seen`; a second call presents the same proof with fresh replay state `seen`. | `deny` | `proof_replayed` | `null` |
| KAT-77 Unknown check-and-reserve result | KAT-01 reaches step 10 in `enforce`; the check-and-reserve result is unknown, or a store failure whose creation or release cannot be confirmed. | `deny` | `velocity_reservation_failed` | `committed`; no dispatch (steps 1-9 pass, step 10 fails, step 11 `not_run`) |
| KAT-79 No-limit allow | Set view `limits` to `[]` and snapshot `velocity.windows` to `[]`; in `enforce` dispatch is confirmed; step 10 performs no store operation. | `allow` | `allowed` | `null` |
| KAT-80 No-limit pre-dispatch failure | Same mutated view and snapshot as KAT-79 in `enforce`, with a definite pre-dispatch failure before any side effect; step 10 performs no store operation. | `allow` | `allowed` | `null`; action `forwarded`; step 11 proof mark stays `seen` |

KAT-79 and KAT-80 differ only in dispatch outcome. Both assert `decision: allow`,
`reason_code: allowed`, `action_taken: forwarded`, and `reservation: null`; the
receipt cannot distinguish confirmed dispatch from a definite pre-dispatch
failure. In KAT-80 the proof mark stays `seen` because the mark precedes
dispatch and no reservation exists to release.

Vectors failing step 2 (`authorization_view_invalid`) have no accepted view and
their receipt `view_sha256` is `null`; no view digest applies. Vectors failing
step 1 have all four `call_binding` members `null`. When step 5 was reached and
the provider snapshot text parsed, `state` includes that parsed provider
snapshot even if step 5 later denies; `state` is `null` when the provider
supplied no snapshot text, the provider snapshot was unparsable, or step 5 was
not reached; a caller snapshot is never copied into `state`. When step 4 was
reached and the contract text parsed with a `contract_id`, `contract_id` is
included even if step 4 denies. Only a missing or unparsable provider
snapshot/contract, or an earlier unreached step, yields `null`.

KAT-57 produces two receipts: the first decision records its expired reservation
as `committed`, while the re-run fixes a fresh evaluation time and fetches fresh
live state whose proof status is now `seen`; step 8 denies `proof_replayed` and
the second receipt records `reservation: null`. If the refreshed snapshot were
older than `max_age`, the re-run would deny earlier with `live_state_stale`; the
vector uses current timestamps so the expected reason is the replay denial. A
non-conforming configuration, an invalid evaluation time, or an invalid
disposition produces no gate decision and no conforming receipt, and therefore
has no test vector.

### 14.5 Additional denial vectors

| Test | Change or condition | Expected decision | Expected reason | Receipt/reservation assertion |
|---|---|---|---|---|
| KAT-60 Grace_until on non-grace key | Add `grace_until`: `2026-12-18T00:00:00Z` to the active key entry. | `deny` | `live_state_invalid` | `state` includes parsed snapshot. |
| KAT-61 Missing call_digest | Omit view `call_digest`. | `deny` | `authorization_view_invalid` | `view_sha256` `null`. |
| KAT-62 Negative velocity balance | Set snapshot spend window `committed` to `-1`. | `deny` | `live_state_invalid` | `state` includes parsed snapshot. |
| KAT-63 Inverted range | Set view amount `range` `min` to `100` and `max` to `0`. | `deny` | `authorization_view_invalid` | `view_sha256` `null`. |
| KAT-64 Prohibited contract path | Append `arguments.__proto__` to contract `allowed_paths` and a `string` extractor for it. | `deny` | `contract_invalid` | `contract_id` included from parsed contract. |
| KAT-65 Replay consume failure | KAT-01 passes in `enforce`; proof store cannot complete the atomic `unseen` to `seen` mark; release confirmed. | `deny` | `replay_consume_failed` | Reservation `released`. |
| KAT-66 Fractional call balance | Set snapshot call window `call-60.committed` to `2.5`. | `deny` | `live_state_invalid` | `state` includes parsed snapshot. |
| KAT-67 Spend amount extractor type | Set contract `amount` extractor `type` to `string`, and set call `amount` to `"50"` (call/view digests as KAT-33). | `deny` | `argument_type_mismatch` | `contract_id` included from parsed contract. |
| KAT-68 Atomic mark finds proof already consumed | KAT-01 passes in `enforce` with snapshot replay status `unseen`, but the atomic `unseen` to `seen` mark finds the proof already consumed; release confirmed. | `deny` | `proof_replayed` | Reservation `released` (steps 1-10 pass, step 11 fails). |
| KAT-69 Negative call limit | Set view call limit `call-60.limit` to `-1`. | `deny` | `authorization_view_invalid` | `view_sha256` `null` (step 2 fails). |
| KAT-70 Atomic reserve finds limit exhausted | KAT-01 passes in `enforce`; snapshot has capacity, but the atomic check-and-reserve finds `call-60` exhausted. | `deny` | `call_rate_exceeded` | Reservation `null` (steps 1-9 pass, step 10 fails, step 11 `not_run`). |
| KAT-71 Absent provider snapshot, caller snapshot | Omit the provider snapshot and submit a caller snapshot. | `deny` | `live_state_missing` | `state` `null` (step 5 fails; caller snapshot not copied). |
| KAT-72 Spend amount extractor isolation | Set contract `amount` extractor `type` to `string`, set call `amount` to `"50"`, and remove the view amount `range` constraint (view `call_digest` updated to the mutated call digest). | `deny` | `argument_type_mismatch` | `contract_id` included; step 9.4 fails. |
| KAT-73 Zero call limit | Set view `call-60.limit` to `0` and snapshot `call-60` `committed` and `reserved` to `0` (spend window remains within its limit). | `deny` | `call_rate_exceeded` | Reservation `null`; step 10 fails. |
| KAT-74 Negative spend limit | Set view spend limit `spend-300.limit` to `-1`. | `deny` | `authorization_view_invalid` | `view_sha256` `null` (step 2 fails). |
| KAT-75 Unknown proof-mark outcome | KAT-01 passes in `enforce`; the atomic `unseen` to `seen` mark outcome is unknown (for example a timeout); release confirmed. | `deny` | `replay_consume_failed` | Reservation `released`; no dispatch; step 11 fails. |
| KAT-76 Caller snapshot beside present provider snapshot | Submit a caller snapshot that differs from the provider snapshot (for example different balances and replay status). | `allow` | `allowed` | Decision uses the provider snapshot; `state` is the parsed provider snapshot; in `enforce` dispatch is confirmed, so reservation is `committed` as in KAT-54. |
| KAT-78 Caller view beside valid provider view | Submit a valid provider view and a caller view that differs from it (for example a different caller or audience). | `allow` | `allowed` | `view_sha256` is the provider view digest; caller view is not used; in `enforce` dispatch is confirmed, so reservation is `committed` as in KAT-54. |

Each of KAT-55, KAT-65, KAT-68, and KAT-75 confirms that release succeeded, so
the reservation state is `released`. If release were not confirmed, the receipt
would record `committed`.

For step 2 denial vectors (KAT-61, KAT-63, KAT-69, KAT-74), the receipt
`view_sha256` is `null`; no view digest is published for the rejected view. The
published digests below are for accepted mutated views and are the receipt
`view_sha256`:

| Vector | Mutated call digest | Mutated view digest |
|---|---|---|
| KAT-72 | `3c211e878d3b985243dd898449d7dfd32af6fcd236987f5227e31c24cab4c13d` | `63f37f7cf8848ef5d92cdf6de5aa2386222e3bd9427030b8fdb58a589cd31a51` |
| KAT-73 | unchanged `f25791efd01a3f6c6272beda0685ea182afd384fdeb208480f2f205f2525f201` | `b5f6cc454a98f8e2be344b05984eedbf18f8768c3ba898f1c7788f7ae077a955` |

## 15. Security Considerations

**Trusted providers.** The guarantee depends on the view and state coming from
configured providers inside the trust boundary after artifact, proof, skew, and
delegation-chain checks (Sections 3 and 6). Caller-supplied views and state are
ignored; an absent provider view denies `authorization_view_invalid`, and an
absent provider snapshot denies `live_state_missing`.

**Freshness and revocation.** Distinct reason codes distinguish stale state
from fresh revocation, so a stale cache cannot present revoked authority as
valid or a fresh revocation as a stale failure. Freshness rules are normative
in Sections 8 and 10 (step 5).

**Replay and re-execution.** The gate does not parse proofs. Replay state is
live state for side-effect tools, and the proof mark is not reverted after
consumption; replay rules are in Sections 8, 10, and 11. Prior allows and
receipts are evidence, never bearer credentials.

**Closed argument surface.** Ignoring unnamed arguments lets a tool act on a
destination, currency, or second amount no constraint mentioned. Surface and
extraction rules are in Sections 4.3 and 7.

**TOCTOU.** The call digest binds arguments; freshness bounds state; the
reservation binds capacity; and an expired reservation forces re-evaluation.
The executor binding is in Section 5; reservation lifetime is in Section 11.

**Audit-only and receipts.** A failed check in `audit_only` stays
`decision: deny`; receipt contents and null rules are in Section 12. Receipt
signature verification is deferred, so an unprotected receipt cannot prove
authenticity.

**Unknown and partial inputs.** Unknown schema members, extractor types,
constraint types, breaker scopes, reason codes, or numbers deny. A gate that
skips an unknown restriction has removed a restriction it did not understand.

**Out of scope protection.** A compromised gate, malicious provider, caller
ignoring `deny`, tool bypassing the gate, or forged receipt is not protected.

## 16. Privacy Considerations

Receipts carry digests, identifiers, timestamps, contract identifiers, and
live-state metadata, not raw arguments, prompts, tokens, or secrets.
Low-entropy arguments can be recovered by guessing a digest. Snapshot, replay,
and breaker metadata can reveal key structure and incidents. Limit access to
parties with a need to audit.

## 17. IANA Considerations

This document requests no IANA actions. Reason codes are a private stable
table. No media type, header field, well-known URI, or registry is required.

## 18. Related Work

This document consumes rather than replaces OAuth 2.0 [RFC6749], Rich
Authorization Requests [RFC9396], SD-JWT [RFC9901], DPoP [RFC9449], HTTP
Message Signatures [RFC9421], Digest Fields [RFC9530], JWT [RFC7519], JCS
[RFC8785], and MCP Authorization [MCP-Authorization]. Those mechanisms issue, carry, or prove
authority; this document decides one call against live state.

Attenuating Authorization Tokens [AAT] define an enforcement point that verifies
a chain and an invocation and permits or denies execution, and leave token
revocation to deployments in their Section 9.8. Mission-bound authorization
[I-D.mcguinness-oauth-mission] re-checks mission state at presentation. Agent
delegation receipts [I-D.nelson-agent-delegation-receipts] carry
revocation-chain checks. Local tool-call proof
[I-D.lee-wimse-local-tool-call-proof] binds a proof to one invocation.
The WIMSE AI Identity Management System [I-D.ietf-wimse-aims] defines agent
identity, mission, and audit patterns; this document leaves credential issuance
and identity lifecycle upstream.

The delta claimed here is narrower: a trusted canonical view boundary; named
freshness bounds for key, revocation, breaker, replay, and velocity state;
circuit breakers; proof replay as live state; and reserve/commit/release
velocity expressed as one ordered fail-closed decision with stable reason
codes and conformance vectors. AAT top-level argument names map to
`arguments.<name>`; AAT closed-world evaluation is not imported as a second
rule.

Relative to `draft-chambers-cxp-profile-01` [I-D.chambers-cxp-profile], this document retains fail-closed
extraction, server-side tool contracts, caller headers as hints only, and exact
naming of hashed bytes, without the algorithm matrix, hybrid-signature policy,
Merkle ledger, witness quorum, header registry, break-glass procedure,
archival mode, or IANA registries.

## 19. Future Work

Deferred: receipt signature interoperability; whole-document canonical gate
boundary input; multi-view intersection and contract limits; a larger
constraint language; mandatory signature algorithms; transparency logs and
witness protocols; transport bindings and header fields; monetary epsilon and
calendar constraints; release tickets; public reason-code registries.

## 20. Acknowledgments

The author would like to thank Nika Novak for comments on receipt disposition
semantics and for suggesting a paired conformance vector for the no-reservation
case.

## 21. References

### Normative References

- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement
  Levels", BCP 14, RFC 2119, DOI 10.17487/RFC2119, March 1997.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key
  Words", BCP 14, RFC 8174, DOI 10.17487/RFC8174, May 2017.
- [RFC3339] Klyne, G. and C. Newman, "Date and Time on the Internet:
  Timestamps", RFC 3339, DOI 10.17487/RFC3339, July 2002.
- [RFC6234] Eastlake 3rd, D. and T. Hansen, "US Secure Hash Algorithms (SHA
  and SHA-based HMAC and HKDF)", RFC 6234, DOI 10.17487/RFC6234, May 2011.
- [RFC7493] Bray, T., Ed., "The I-JSON Message Format", RFC 7493,
  DOI 10.17487/RFC7493, March 2015.
- [RFC8259] Bray, T., Ed., "The JavaScript Object Notation (JSON) Data
  Interchange Format", STD 90, RFC 8259, DOI 10.17487/RFC8259,
  December 2017.
- [RFC8785] Rundgren, A., Jordan, B., and S. Erdtman, "JSON Canonicalization
  Scheme (JCS)", RFC 8785, DOI 10.17487/RFC8785, June 2020.

### Informative References

- [RFC6749] Hardt, D., Ed., "The OAuth 2.0 Authorization Framework", RFC 6749,
  DOI 10.17487/RFC6749, October 2012.
- [RFC7519] Jones, M., Bradley, J., and N. Sakimura, "JSON Web Token (JWT)",
  RFC 7519, DOI 10.17487/RFC7519, May 2015.
- [RFC9396] Lodderstedt, T., Richer, J., and B. Campbell, "OAuth 2.0 Rich
  Authorization Requests", RFC 9396, DOI 10.17487/RFC9396, May 2023.
- [RFC9421] Richer, J., Ed., and J. Y. Lee, "HTTP Message Signatures",
  RFC 9421, DOI 10.17487/RFC9421, February 2024.
- [RFC9449] Fett, D., Campbell, B., and J. Bradley, "OAuth 2.0 Demonstrating
  Proof of Possession (DPoP)", RFC 9449, DOI 10.17487/RFC9449,
  September 2023.
- [RFC9530] Polli, R. and L. Pardue, "Digest Fields", RFC 9530,
  DOI 10.17487/RFC9530, February 2024.
- [RFC9901] Fett, D., Yasuda, K., and B. Campbell, "Selective Disclosure for
  JSON Web Tokens", RFC 9901, DOI 10.17487/RFC9901, November 2025.
- [AAT] Niyikiza, N. A., "Attenuating Authorization Tokens for Agentic
  Delegation Chains", draft-niyikiza-oauth-attenuating-agent-tokens-02,
  October 2026.
- [I-D.mcguinness-oauth-mission] McGuinness, Karl, "Mission-Bound Authorization
  for OAuth 2.0", draft-mcguinness-oauth-mission-02, November 2026.
- [I-D.lee-wimse-local-tool-call-proof] Lee, J., Yoo, C.-H., Kim, M., and
  W. Seo, "Per-Call Proof for Local Tool Invocation by AI Agents",
  draft-lee-wimse-local-tool-call-proof-02, 15 December 2026.
- [I-D.nelson-agent-delegation-receipts] Nelson, Ryan, "Agent Delegation
  Receipts", draft-nelson-agent-delegation-receipts-15, October 2026.
- [I-D.ietf-wimse-aims] Kasselman, P., Lombardo, J., Rosomakho, Y.,
  Campbell, B., Steele, N., and A. Parecki, "AI Identity Management
  System", draft-ietf-wimse-aims-01, November 2026.
- [MCP-Authorization] "Authorization", Model Context Protocol Specification,
  November 2025,
  https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization.
- [I-D.chambers-cxp-profile] Chambers, S., Ed., "CXP-001: Cryptographic
  eXecution Profile - Execution Mandates, Trust State & Receipts",
  draft-chambers-cxp-profile-01, December 2026.

## Author's Address

Sean Chambers
Phantom Ventures LLC
Email: security@cxp.dev
