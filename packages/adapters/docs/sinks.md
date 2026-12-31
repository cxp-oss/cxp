# Cloud, database, and payment sinks

Gate infrastructure, database, and payment mutations before they leave the
process. Every adapter below fails closed with a signed CXP receipt and
requires no provider SDK import.

## Kubernetes

Gate Kubernetes API traffic before it leaves the process. Scope maps onto CXP
primitives: `allowed_tools` gates the verb (`k8s.get`, `k8s.list`,
`k8s.delete`, …), `allowed_envs` gates the namespace (`prod`, `payments`, or
`cluster`), and `arg_constraints` pins `resource`/`group`/`name`:

```ts
import { wrapKubernetesRequest } from "@cxp-js/adapters/k8s";

const k8sRequest = wrapKubernetesRequest(request, {
  ...gateOptions,
  defaultScope: {
    allowed_tools: ["k8s.get", "k8s.delete"],
    allowed_envs: ["prod"],
    arg_constraints: {
      "k8s.delete": [{ path: "resource", op: "eq", value: "deployments" }],
    },
    max_amount_usd: 0,
    max_window_spend_usd: 0,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
  },
});
// Denied calls throw CxpAdapterDeniedError and never reach the API server.
```

`wrapKubernetesFetch(fetchFn, options)` wraps a fetch-like function, and
`wrapKubernetesApi(api, options)` proxies a generated
`@kubernetes/client-node`-style API object (`readNamespacedDeployment`,
`deleteNamespacedDeployment`, …). Set `resolveMandate` to verify a detached
mandate (e.g. resolved from `X-CXP-Mandate-SHA256`); replay returns
`mandate_replay_detected`. Unknown operations fail closed.

## PostgreSQL / SQL

Gate SQL statements before they reach a `pg`-like driver or bare
`query(sql, params)` function — no driver import is required. `allowed_tools`
gates `postgres.query`, `allowed_envs` gates the environment, and `allowSql`
(`read` | `write` | `ddl`) attaches normalized SQL verb predicates:

```ts
import { wrapPostgresClient, wrapPostgresQuery } from "@cxp-js/adapters/postgres";

const query = wrapPostgresQuery(client.query.bind(client), {
  ...gateOptions,
  allowSql: "read",
});
const guardedClient = wrapPostgresClient(client, { ...gateOptions, allowSql: "write" });
```

`wrapPostgresClient` guards statements run inside a `transaction(fn)` callback
too. Optional `maxRows` truncates result rows. Detached mandates resolved via
`resolveMandate` are single-use; replay returns `mandate_replay_detected`.

```ts cxp-snippet
import { wrapPostgresQuery } from "@cxp-js/adapters/postgres";

const query = wrapPostgresQuery(
  async (sql) => ({ rows: [{ sql }] }),
  {
    env: "staging",
    allowSql: "read",
    defaultScope: {
      allowed_tools: ["postgres.query"],
      allowed_envs: ["staging"],
      max_amount_usd: 0,
      max_window_spend_usd: 0,
      max_calls_per_window: 5,
      window_seconds: 300,
      require_human_quorum: false,
    },
  }
);
const result = await query("SELECT 1");
if (result.rows.length !== 1) throw new Error("expected one row");
```

## Stripe payments

Gate Stripe REST traffic before it leaves the process. CXP derives
`stripe.<resource>.<action>` from the path, method, and body, and attaches a
monetary contract (`amount` → `amount_cents`, `currency`, default
`allowedCurrencies: ["USD"]`) to financial writes:

```ts
import { wrapStripeFetch } from "@cxp-js/adapters/stripe";

const stripeFetch = wrapStripeFetch(fetchImpl, {
  ...gateOptions,
  defaultScope: {
    allowed_tools: ["stripe.charges.create", "stripe.charges.get"],
    allowed_envs: ["default"],
    max_amount_usd: 100,
    max_window_spend_usd: 500,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
  },
});
// Denied calls throw CxpAdapterDeniedError and never reach Stripe.
```

`wrapStripeSink` is an alias. Unknown paths fail closed with
`unknown_stripe_operation`; replay of a detached mandate returns
`mandate_replay_detected`. Runnable examples live under
[`examples/postgres`](../../../examples/postgres) and
[`examples/stripe`](../../../examples/stripe).

## Terraform control plane

Gate Terraform CLI subprocess invocations before they can mutate
infrastructure — no Terraform or cloud SDK import is required. `allowed_tools`
gates `terraform.plan`, `terraform.apply`, and `terraform.destroy`;
`allowed_envs` gates the environment; `arg_constraints` can constrain
`workspace`, `plan_sha256`, and other payload args. For `apply`, the wrapper
requires the plan file and runs `terraform show -json <planFile>` itself; that
output is RFC 8785-canonicalized and SHA-256 hashed into `plan_sha256`,
binding the actual plan file to the apply invocation (TOCTOU):

```ts
import { wrapTerraformCli } from "@cxp-js/adapters/terraform";

const terraform = wrapTerraformCli(runTerraform, {
  ...gateOptions,
  defaultScope: {
    allowed_tools: ["terraform.plan", "terraform.apply", "terraform.destroy"],
    allowed_envs: ["staging"],
    max_amount_usd: 0,
    max_window_spend_usd: 0,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
    arg_constraints: {
      "terraform.destroy": [{ path: "workspace", op: "eq", value: "staging" }],
    },
  },
});
await terraform(["plan", "-out=tfplan"]);
await terraform({ args: ["apply", "tfplan"] });
```

`wrapTerraformSubprocess` and `wrapTerraformSink` are aliases. `apply` requires
a plan file and fails closed with `missing_terraform_plan_json` or
`invalid_terraform_plan_json`; unknown verbs fail with
`unknown_terraform_operation`; a drifted plan fails with `payload_hash_mismatch`;
replay of a detached mandate returns `mandate_replay_detected`. See
[`examples/terraform`](../../../examples/terraform).

### AWS SDK control plane

Gate AWS SDK-style control-plane calls before they can mutate cloud
infrastructure — no AWS SDK import is required. `allowed_tools` gates
`aws.<service>.<operation>`; `allowed_envs` gates the environment;
`arg_constraints` can constrain `service`, `operation`, `region`, `resource`,
and `mutation_sha256`. Mutating operations (anything not an explicit read verb)
require an explicit `resource`; CXP never guesses resources from
provider-specific params. Request `params` are RFC 8785-canonicalized and
SHA-256 hashed into `mutation_sha256`, binding an approved request to the
executed invocation (TOCTOU):

```ts
import { wrapAwsRequest } from "@cxp-js/adapters/aws";

const aws = wrapAwsRequest(runAws, {
  ...gateOptions,
  defaultScope: {
    allowed_tools: ["aws.s3.GetObject", "aws.s3.PutObject"],
    allowed_envs: ["staging"],
    max_amount_usd: 0,
    max_window_spend_usd: 0,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
    arg_constraints: {
      "aws.s3.PutObject": [
        { path: "resource", op: "eq", value: "arn:aws:s3:::staging-bucket" },
      ],
    },
  },
});
await aws({ service: "s3", operation: "GetObject", params: { Bucket: "b", Key: "k" } });
await aws({
  service: "s3",
  operation: "PutObject",
  params: { Bucket: "staging-bucket", Key: "data.json", Body: "hello" },
  resource: "arn:aws:s3:::staging-bucket",
});
```

`wrapAwsSink` is an alias. Unknown operations fail closed with
`unknown_aws_operation`; malformed params fail with `invalid_aws_params`;
mutating calls without an explicit resource fail with `missing_aws_resource`; a
drifted request fails with `payload_hash_mismatch`; replay of a detached mandate
returns `mandate_replay_detected`. See [`examples/aws`](../../../examples/aws).
