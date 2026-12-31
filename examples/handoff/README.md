# Sub-agent handoff enforcement with `@cxp-js/adapters/handoff`

Five deliverables in this directory:

- **Minimal example:** `main.ts` — a parent attenuates its grant for a child,
  verifies the chain, and runs an allowed child call plus a cap-denied call.
- **Adapter:** `@cxp-js/adapters/handoff` (`attenuateSubAgentHandoff`,
  `verifySubAgentHandoff`) and the Python equivalents in `cxp_gate`.
- **Integration tests:** `packages/adapters/test/adapters.test.ts` and
  `packages/python/tests/test_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy with
  `/handoff` and `/invoke` endpoints.
- **Security test:** `security/attack.ts` — blocks tool/env/amount widening, TTL
  extension, forged widened chains, child cap escalation, mandate replay,
  rapid-fire spend loops, and tampered receipts.

## Run

```sh
node examples/handoff/main.ts
node examples/handoff/security/attack.ts
```

## Use in code

```ts
import { attenuateSubAgentHandoff, verifySubAgentHandoff } from "@cxp-js/adapters/handoff";

const handoff = attenuateSubAgentHandoff({
  parentPrivateKey: parent.privateKey,
  parentChain: [rootGrant],
  childKid: child.publicKey.kid,
  childScope: { ...parentScope, allowed_tools: ["issue_refund"], max_amount_usd: 100 },
});

verifySubAgentHandoff([rootGrant], handoff.chain, directory).valid; // true
```

Widening any tool, environment, amount, velocity, or expiry throws before a
signature is produced, and every downstream gate evaluation re-verifies the
entire signed chain.

## Deploy

```sh
cd examples/handoff/deploy
CXP_DOMAIN=handoff.example.com docker compose up --build -d
```

`POST /handoff` returns the attenuated chain; `POST /invoke` with
`{"tool":"issue_refund","args":{"order_id":"ord_1","amount_usd":40,"env":"staging"}}`
evaluates a child mandate and returns the signed receipt.
