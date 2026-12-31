# Terraform control-plane enforcement with `@cxp-js/adapters/terraform`

Five deliverables in this directory:

- **Minimal example:** `main.ts` / `main.py` — wraps a Terraform CLI runner,
  gates a `plan`, applies a plan file whose `terraform show -json` output the
  wrapper hashes, and denies a `destroy` outside the allowed workspace.
- **Adapter:** `@cxp-js/adapters/terraform` (`wrapTerraformCli`,
  `wrapTerraformSubprocess`, `wrapTerraformSink`, `parseTerraformCli`,
  `hashTerraformPlan`, `buildTerraformPayload`, `evaluateTerraformOperation`) and
  `cxp_gate.adapters.terraform` (`wrap_terraform_cli`, `parse_terraform_cli`,
  `hash_terraform_plan`, `build_terraform_payload`,
  `evaluate_terraform_operation`), duck-typed against any CLI subprocess runner
  — no Terraform or cloud SDK import is required.
- **Integration tests:** `packages/adapters/test/terraform.test.ts` and
  `packages/python/tests/test_terraform_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  a CXP-gated `/terraform/run` endpoint.
- **Security test:** `security/attack.ts` / `security/attack.py` — blocks
  tampered plan apply (TOCTOU), detached-mandate replay, and destroy outside
  the allowed workspace.

## Run

```sh
node examples/terraform/main.ts
node examples/terraform/security/attack.ts
python3 examples/terraform/main.py
python3 examples/terraform/security/attack.py
```

## Wrap Terraform CLI traffic

CXP maps a Terraform invocation to deterministic scope primitives:

- `allowed_tools` → verb gate (`terraform.plan`, `terraform.apply`, `terraform.destroy`)
- `allowed_envs` → environment gate (`default`, `prod`, …)
- `arg_constraints` → workspace / `plan_sha256` / args predicates
- `apply` requires the plan file; the wrapper runs `terraform show -json
  <planFile>` itself so RFC 8785 canonicalization + SHA-256 produces
  `plan_sha256` bound into the payload

```ts
import { wrapTerraformCli } from "@cxp-js/adapters/terraform";

const terraform = wrapTerraformCli(runTerraform, {
  ...gateOptions,
});
await terraform(["plan", "-out=tfplan"]);
await terraform({ args: ["apply", "tfplan"] });
// Denied invocations throw CxpAdapterDeniedError before the runner executes.
```

Detached mandates resolved through `resolveMandate` are single-use; replay
returns `mandate_replay_detected`. Applying a plan whose JSON differs from the
approved `plan_sha256` fails closed with `payload_hash_mismatch`. Unknown verbs
and missing/malformed plan JSON fail closed.

## Deploy

```sh
cd examples/terraform/deploy
CXP_DOMAIN=terraform.example.com docker compose up --build -d
```

POST `{"args":["plan","-out=tfplan","-workspace=staging"]}` or
`{"args":["apply","tfplan"]}` to
`https://terraform.example.com/terraform/run`.
