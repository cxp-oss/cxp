# AWS SDK control-plane enforcement with `@cxp-js/adapters/aws`

Five deliverables in this directory:

- **Minimal example:** `main.ts` / `main.py` — wraps an AWS SDK-style caller,
  gates a read, allows a `PutObject` bound to an explicit resource, and denies a
  `DeleteObject` outside the allowed resource.
- **Adapter:** `@cxp-js/adapters/aws` (`wrapAwsRequest`, `wrapAwsSink`,
  `parseAwsCall`, `hashAwsMutation`, `buildAwsPayload`,
  `evaluateAwsOperation`) and `cxp_gate.adapters.aws` (`wrap_aws_request`,
  `wrap_aws_sink`, `parse_aws_call`, `hash_aws_mutation`, `build_aws_payload`,
  `evaluate_aws_operation`), duck-typed against any AWS SDK caller — no AWS SDK
  import is required.
- **Integration tests:** `packages/adapters/test/aws.test.ts` and
  `packages/python/tests/test_aws_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  a CXP-gated `/aws/run` endpoint.
- **Security test:** `security/attack.ts` / `security/attack.py` — blocks
  tampered params (TOCTOU), detached-mandate replay, missing explicit resource,
  and mutation outside the allowed resource.

## Run

```sh
node examples/aws/main.ts
node examples/aws/security/attack.ts
python3 examples/aws/main.py
python3 examples/aws/security/attack.py
```

## Wrap AWS SDK traffic

CXP maps an AWS invocation to deterministic scope primitives:

- `allowed_tools` → operation gate (`aws.s3.PutObject`, `aws.iam.DeleteRole`, …)
- `allowed_envs` → environment gate (`default`, `prod`, …)
- `arg_constraints` → `service` / `operation` / `region` / `resource` /
  `mutation_sha256` predicates
- every mutating operation requires an explicit `resource` (ARN, bucket, role…);
  CXP never guesses resources from provider-specific params
- `params` are RFC 8785-canonicalized and SHA-256 hashed into
  `mutation_sha256` and bound into the payload

```ts
import { wrapAwsRequest } from "@cxp-js/adapters/aws";

const aws = wrapAwsRequest(runAws, { ...gateOptions });
await aws({ service: "s3", operation: "GetObject", params: { Bucket: "b", Key: "k" } });
await aws({
  service: "s3",
  operation: "PutObject",
  params: { Bucket: "b", Key: "k", Body: "..." },
  resource: "arn:aws:s3:::staging-bucket",
});
// Denied invocations throw CxpAdapterDeniedError before the runner executes.
```

Detached mandates resolved through `resolveMandate` are single-use; replay
returns `mandate_replay_detected`. Mutating a different request than the
approved `mutation_sha256` fails closed with `payload_hash_mismatch`. Unknown
operations, missing resources, and malformed params fail closed.

## Deploy

```sh
cd examples/aws/deploy
CXP_DOMAIN=aws.example.com docker compose up --build -d
```

POST `{"service":"s3","operation":"GetObject","params":{"Bucket":"b","Key":"k"}}`
or a mutating call with `"resource"` to `https://aws.example.com/aws/run`.
