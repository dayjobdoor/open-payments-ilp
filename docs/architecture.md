# Architecture

## Boundary

- `src/` uses Web Standards only: no Node APIs, no platform bindings. Peers: `effect` (required), `better-auth` and `hono` (optional, their subpaths only).
- The package reads no file outside its own tree. OpenAPI specs are vendored in `openapi/`; `bun run generate:types` regenerates `src/open-payments/generated/` from them.
- Consumers import public subpaths only (`open-payments-ilp/<subpath>`, see `exports` in `package.json`).

## Ports

Ports stay here, implementations live in the consumer: `GnapStore` is implemented by a consumer's database adapter and by `src/better-auth/store.ts`. A port changes additively (optional fields or a capability flag such as `extendedRecords`); the contract suite is `storeContract` in `src/gnap/server/testing`.

## Layers

- Effect modules carry the behaviour; the Design section of `README.md` lists their conventions (`Effect` for I/O, `Result` for codecs, tagged errors, `clock?: () => Date`).
- `src/plain/*` (`open-payments-ilp/plain/*`) is a Promise/exception facade over the Effect modules: behaviour goes into the Effect module first and is wrapped with `task`/`sync` from `src/internal/plain.ts`. It duplicates no logic and throws the same tagged errors.
