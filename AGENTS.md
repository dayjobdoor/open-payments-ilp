# open-payments-ilp

Publishable npm toolkit (Apache-2.0) for Open Payments and Interledger. Commit and push only when asked.

## Reading order

Read this file, then only the matching `docs/*`:

- What ships, the direction (Open Payments wire, Rhyza as the reference server; Rafiki-only parts stay) and every deviation: [docs/requirements.md](docs/requirements.md)
- Boundary, ports, Effect and plain layers: [docs/architecture.md](docs/architecture.md)
- jj, gh, SSH and releases: [docs/maintenance.md](docs/maintenance.md)
- Review rules: [REVIEW.md](REVIEW.md)

Intent lives in `docs/`, runtime in code. When they conflict, code wins; fix the doc in the same change. Adding or removing a requirement is the maintainer's call, except syncing a factual drift.

## Bans

- No Node APIs in `src/`. Never edit `src/open-payments/generated/` by hand (`bun run generate:types`).
- Agents never run `npm publish`, `npm trust` or any `npm` command that needs the maintainer's 2FA. Releases are keyless from CI: [docs/maintenance.md](docs/maintenance.md#releasing).

## Update rules

- Each ` ```ts ` block of `README.md` is mirrored by `test/readme-examples.test.ts`; change both together.
- A feature change updates `CHANGELOG.md` and `docs/requirements.md` in the same change. The places a release changes are listed in step 1 of [docs/maintenance.md](docs/maintenance.md#releasing).

## Verify

`mise run check` (`vp fmt --check`, `vp lint --deny-warnings`, `scripts/check-casts.mjs`, tsc for `src` and `test`, tests, `vp pack` with attw and publint, `scripts/smoke-dist.mjs` (when you add or remove a public name, run it with `--write-names`), `scripts/smoke-workerd.mjs` (the packed build in workerd through Miniflare, without `nodejs_compat`)). Set `GNAP_TEST_POSTGRES_URL` (a server the tests may create schemas in) to include the PostgreSQL store test; CI does. Individually: `npx vp fmt` to format, `npx tsc -p tsconfig.json --noEmit`, `npx tsc -p tsconfig.test.json`, `npx vp test run`. `mise run generated` (not part of `check`; needs network) fails when `src/open-payments/generated/` is stale relative to `openapi/`.

Test entry points: the GNAP server harness is `test/gnap-server/support.ts` (`createServerHarness`, `startGrant`, `browserStart`, `idp`, `seedGrant`, `unboundStore`, and `createRafikiHarness`, a Rafiki-like server and client for `/hono` and `/open-payments` tests); shared helpers (cookies, seeded randomness, the STREAM oracle, span recording in `tracing.ts`, `Result` assertions in `result.ts`) are in `test/support/`.

Subagents own disjoint files. Give each a time budget, and have it write its final report to `/tmp/<name>.md` and return the path: long tool output is truncated.
