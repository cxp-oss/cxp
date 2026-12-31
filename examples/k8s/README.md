# Kubernetes execution-sink enforcement with `@cxp-js/adapters/k8s`

Five deliverables in this directory:

- **Minimal example:** `main.ts` / `main.py` — wraps the Kubernetes HTTP request
  function and gates a scoped `get`, a disallowed `delete`, and an out-of-scope
  namespace.
- **Adapter:** `@cxp-js/adapters/k8s` (`wrapKubernetesRequest`,
  `wrapKubernetesFetch`, `wrapKubernetesApi`, `parseKubernetesRequest`) and
  `cxp_gate.adapters.k8s` (`wrap_kubernetes_request`,
  `wrap_kubernetes_fetch`, `wrap_kubernetes_api`, `parse_kubernetes_request`),
  duck-typed against any Kubernetes request/API client — no Kubernetes package
  import is required.
- **Integration tests:** `packages/adapters/test/k8s.test.ts` and
  `packages/python/tests/test_k8s_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  a CXP-gated `/k8s/request` endpoint.
- **Security test:** `security/attack.ts` / `security/attack.py` — blocks
  prompt-injected `deleteCollection`, secret deletion, and detached-mandate
  replay.

## Run

```sh
node examples/k8s/main.ts
node examples/k8s/security/attack.ts
python examples/k8s/main.py
python examples/k8s/security/attack.py
```

## Wrap Kubernetes traffic

CXP maps a Kubernetes operation to deterministic scope primitives:

- `allowed_tools` → verb gate (`k8s.get`, `k8s.list`, `k8s.delete`, …)
- `allowed_envs` → namespace gate (`prod`, `payments`, or `cluster`)
- `arg_constraints` → resource/group/name predicates over the call args

```ts
import { wrapKubernetesRequest } from "@cxp-js/adapters/k8s";

const k8sRequest = wrapKubernetesRequest(request, gateOptions);
// Denied calls throw CxpAdapterDeniedError before the request leaves the process.
```

`wrapKubernetesApi` proxies a generated `@kubernetes/client-node`-style API
object (`readNamespacedDeployment`, `deleteNamespacedDeployment`, …), while
`wrapKubernetesFetch` wraps a fetch-like function. Unknown operations fail
closed with a deny receipt.

## Deploy

```sh
cd examples/k8s/deploy
CXP_DOMAIN=k8s.example.com docker compose up --build -d
```

POST `{"method":"GET","path":"/apis/apps/v1/namespaces/prod/deployments/web"}`
to `https://k8s.example.com/k8s/request`.
