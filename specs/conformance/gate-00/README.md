# gate-00 conformance fixtures

Shared known-answer fixtures for `draft-chambers-agent-tool-gate-01`. Both the
TypeScript (`@cxp-js/gate`) and Python (`cxp_gate.tool_gate`) implementations
consume these files unchanged.

## Files

- `base.json` — common `config`, `call`, `view`, `contract`, `snapshot`, and
  `now` JSON text for the Section 14 common fixture.
- `snapshot-decisions.json`, `view-binding.json`, `call-contract.json`,
  `reservation-effect.json`, `strict-parsing.json` — vectors grouped by class.

Each vector file has `"base": "base.json"` and a `"vectors"` array. Vector IDs
`KAT-01` … `KAT-80` map to the draft's Section 14 test vectors; additional IDs
cover extra release/parsing edge cases.

## Vector schema

A vector may run as one step or as an ordered `"steps"` array sharing one
store instance.

- `"mutations"` — declarative operations applied to cloned base documents.
  Operations target `call`, `view`, `contract`, or `snapshot`:
  - `{"op":"set","target":...,"path":[...],"value":...}`
  - `{"op":"delete","target":...,"path":[...]}`
  - `{"op":"push","target":...,"path":[...],"value":...}`
  - `{"op":"pop","target":...,"path":[...]}`
  - `{"op":"filter","target":...,"path":[...],"key":...,"equals":...}`
  - `{"op":"sync_call_digest"}` — recomputes `view.call_digest` from the
    canonical digest of the mutated call.
- `"input"` — explicit input overrides: `call`, `view`, `contract`, `snapshot`,
  `config`, `disposition`, `evaluation_time`, `caller_view`, `caller_snapshot`.
  A `null` value passes null. A `{"ref":"<doc>"}` value serializes the current
  mutated document as JSON text.
- `"store"` — `{"kind":"in_memory"}` (default) or
  `{"kind":"fake","reserve":...,"release_confirmed":bool,"mark":...}`.
- `"dispatch"` — `{"status":"confirmed"|"pre_dispatch_failure"|"unknown"|"expired"}`
  for the injected dispatch stub.
- `"expected"` — assertions:
  - `decision`, `reason_code`, `action_taken`, `dispatch`
  - `view_sha256`, `contract_id`, `call_binding`
  - `reservation_state` (`null`, `"committed"`, or `"released"`)
  - `failed_step` (1-based; asserts the 11-check result pattern and reason)
  - `all_checks_pass`, `state_matches_snapshot`, `state_null`
  - `store` counters `reserve_calls`, `mark_calls`, `released`
  - `expect_error: true` (the call must fail without producing a decision)
