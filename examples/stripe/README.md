# Stripe payments execution-sink enforcement with `@cxp-js/adapters/stripe`

Five deliverables in this directory:

- **Minimal example:** `main.ts` / `main.py` — wraps a fetch-like Stripe client,
  allows a $5 charge, and denies a $200 charge over the per-call cap.
- **Adapter:** `@cxp-js/adapters/stripe` (`wrapStripeFetch`, `wrapStripeSink`,
  `parseStripeRequest`, `parseStripeBody`, `stripeToolName`,
  `buildStripeMonetaryPolicy`, `buildStripePayload`,
  `evaluateStripeOperation`) and `cxp_gate.adapters.stripe`
  (`wrap_stripe_fetch`, `wrap_stripe_sink`, `parse_stripe_request`,
  `parse_stripe_body`, `stripe_tool_name`, `build_stripe_monetary_policy`,
  `build_stripe_payload`, `evaluate_stripe_operation`), duck-typed against any
  fetch implementation — no Stripe package import is required.
- **Integration tests:** `packages/adapters/test/stripe.test.ts` and
  `packages/python/tests/test_stripe_adapters.py`.
- **Production deployment:** `deploy/` — Node 22 container behind Caddy serving
  a CXP-gated `/stripe/request` endpoint.
- **Security test:** `security/attack.ts` / `security/attack.py` — blocks
  rapid-fire spend loops, disallowed currencies, missing amounts, and
  detached-mandate replay.

## Run

```sh
node examples/stripe/main.ts
node examples/stripe/security/attack.ts
python examples/stripe/main.py
python examples/stripe/security/attack.py
```

## Wrap Stripe traffic

CXP maps a Stripe REST call to deterministic scope primitives:

- `allowed_tools` → operation gate (`stripe.<resource>.<action>`, e.g.
  `stripe.charges.create`)
- `allowed_envs` → environment gate (`default`, `prod`, …)
- `max_amount_usd` → per-call cap on `amount` (cents)
- `max_window_spend_usd` → cumulative velocity spend cap

```ts
import { wrapStripeFetch } from "@cxp-js/adapters/stripe";

const stripeFetch = wrapStripeFetch(fetchImpl, gateOptions);
// Denied calls throw CxpAdapterDeniedError before the request leaves the process.
```

Financial writes on `charges`, `payment_intents`, `refunds`, `payouts`,
`transfers`, `invoices`, and `subscriptions` get an auto-attached monetary
contract (`amount_cents`, `currency`, `allowedCurrencies` default `["USD"]`).
Unknown paths fail closed with `unknown_stripe_operation`, and replayed detached
mandates return `mandate_replay_detected`.

## Deploy

```sh
cd examples/stripe/deploy
CXP_DOMAIN=stripe.example.com docker compose up --build -d
```

POST `{"method":"POST","path":"/v1/charges","body":{"amount":500,"currency":"usd"}}`
to `https://stripe.example.com/stripe/request`.
