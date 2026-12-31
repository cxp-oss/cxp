# Releasing CXP

This repository publishes `@cxp-js/*` to npm and `cxp-py` to PyPI from CI on a
signed `v*` tag. Never publish from a workstation: local uploads carry no
provenance or trusted-publishing attestation.

## Versioning

Releases stay within the current major version. Use patch increments for fixes
and minor increments for additive changes:

```bash
node scripts/bump-version.mjs          # default patch (e.g. 0.5.0 -> 0.5.1)
node scripts/bump-version.mjs minor    # or an explicit X.Y.Z
```

The bump updates all eight `packages/*/package.json` versions and their
`@cxp-js/*` pins, `packages/python/pyproject.toml`, and the Python `__version__`
together. A major bump requires `--major`.

Update [`CHANGELOG.md`](./CHANGELOG.md) with the release notes before tagging.

## Local Artifact Build & Verification

Packaging never contacts a registry:

```bash
./scripts/check-zero-deps.sh   # assert zero third-party runtime dependencies
./scripts/pack.sh              # build dist/npm/ and dist/pypi/
./scripts/publish-check.sh     # release gate in a clean consumer environment
```

`scripts/publish-check.sh` installs every tarball and the wheel into a throwaway
project, asserts no non-`@cxp-js` runtime dependency is present, and exercises
canonicalization, hybrid signing, gate allow/deny behavior, receipt
verification, replay rejection, and both CLIs. A publish with a failing check is
not permitted.

Artifact destinations are limited to `dist/npm/` and `dist/pypi/`; `dist/` is
gitignored and must never be committed.

## CI Publishing

`.github/workflows/publish.yml` runs on a signed `v*` tag push:

1. The release gate refuses a tag whose version does not match all eight
   `packages/*/package.json` files, their `@cxp-js/*` dependency pins, and
   `packages/python/pyproject.toml`.
2. It runs `scripts/publish-check.sh`.
3. npm packages publish with `--provenance` (Sigstore OIDC); `cxp-py` publishes
   via PyPI Trusted Publishing with PEP 740 attestations.
4. `@cxp-oss/*` mirrors publish to GitHub Packages with `GITHUB_TOKEN`, and the
   workflow links published artifacts in GitHub artifact metadata when
   `ARTIFACT_METADATA_TOKEN` is configured.
5. GitHub Releases are created from the tag, using the matching
   [`CHANGELOG.md`](./CHANGELOG.md) section when present.

Release procedure:

```bash
git add -A && git commit -m "Release vX.Y.Z"
git tag -s vX.Y.Z -m "CXP vX.Y.Z"
git push origin main vX.Y.Z
```

Immutable tags: never move or force-push an already-published tag. Supersede a
bad release with a new version and tag.

## Optional `@cxp-oss/*` GitHub Packages Mirrors

GitHub Packages requires the npm scope to match the repository owner, so the
canonical `@cxp-js/*` packages remain on npm and mirrors are published as
`@cxp-oss/*`. To install a mirror locally, authenticate to GitHub Packages with
a token that has `read:packages` and point the `@cxp-oss` scope at
`https://npm.pkg.github.com` via an npm user config (for example
`npm login --registry=https://npm.pkg.github.com` or a netrc/config entry).

A manual `workflow_dispatch` run can backfill linked-artifact metadata
(`backfill_version`) or publish mirrors for an already-released version
(`ghpkg_version`) without republishing to npm or PyPI.
