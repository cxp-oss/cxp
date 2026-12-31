## Summary

<!-- What does this change and why? Link related issues. -->

## Checklist

- [ ] `./scripts/check-zero-deps.sh` passes (zero third-party runtime dependencies)
- [ ] TypeScript tests pass (`node --test packages/*/test/*.test.ts`)
- [ ] Python tests pass (`PYTHONPATH=packages/python python3 -m unittest discover -s packages/python/tests -t packages/python/tests -v`)
- [ ] Cross-language parity / KAT vectors added or updated where the protocol changed
- [ ] Wire specification changes remain vendor- and model-provider-neutral
- [ ] Adapter changes include implementation, unit tests, runnable example, adversarial attack test, docs, and `scripts/publish-check.sh` probes
- [ ] `./scripts/check-docs-snippets.sh` passes if README/docs snippets changed
- [ ] No private keys, credentials, internal hostnames, or machine-specific paths are included

## Security Impact

<!-- Describe fail-closed behavior, canonicalization, signature, delegation, replay, TTL, or receipt-integrity implications. Write "None" if not security-critical. -->
