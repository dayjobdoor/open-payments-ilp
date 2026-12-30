# Changelog

This project follows [semantic versioning](https://semver.org/). While the major version is `0`, minor
releases may contain breaking changes.

## Unreleased

- **Double payment (`/open-payments`, `/plain/open-payments`)**: when the request that creates the outgoing payment was sent
  but its outcome is unknown (connection lost, timeout, `408`, 5xx or unreadable `201`),
  `finishPayment` and `payWithGrant` fail with the new reason `payment-outcome-unknown` instead of `transport`, `http` or
  `validation`. `finishPayment` used to cancel the grant and the README said to start over, which paid a second time. The
  error, a `PaymentOutcomeUnknownError` (still an `OpenPaymentsError`), names the `quoteId`, its `cause` is the former error, and `finishPayment` keeps the grant and hands it over as
  `error.grant` (credentials, left out of logs). Read what the grant has spent before paying again; the README says how, and that it takes one payment at a time per grant. If you match on
  those reasons around these two functions, add the new one.
- **Double payment (`/open-payments`, `/plain/open-payments`)**: `finishPayment` and `payWithGrant` no longer repeat the
  request that creates the payment on a client with `retry.retryNonIdempotent`. When the answer to the first attempt was
  lost, the second one could pay again, and the call succeeded without a word about the first payment.
- **Security (`/open-payments`, `/plain/open-payments`)**: `startPayment` returned whatever interaction redirect the authorisation
  server sent, `javascript:` and `data:` included, and the payer chooses that server. Anything but `https:` (`http:` for localhost, or
  when the authorisation server is itself `http:`) now fails with `validation` and the grant is cancelled.
- README: a successful `finishPayment` is the word of the payer's server, not proof of payment. Check `receivedAmount` of the
  incoming payment at the receiver's server (value, currency and scale) before handing over goods. **If you run a shop with this flow, check that you do.** Also,
  set a `urlPolicy` when users type in their wallet address.
- `startPayment`: a `finishUri` that is not absolute, has a fragment or is `http:` on a host other than localhost (unless the
  authorisation server is itself `http:`), and `limits`
  with both amounts, fail with `invalid-request` before an incoming payment is created. Rhyza accepts such a `finishUri`: if
  yours is `http:` on a public host, move it to `https:` (RFC 9635 §2.5.2.1).
- `/ilp` `postPrepare`, `/hono` and `/gnap/server` (client key and wallet address lookups, the finish push): their timeout
  now holds for an injected `fetch` that ignores its `signal` too, as it already did in `/open-payments`. Such a `fetch` that never answered left the call pending for ever. A response that arrives after the
  timeout is cancelled.
- `/plain/*`: a bundler now drops the functions an app does not import. Importing only `serializeIlpPrepare` from
  `/plain/ilp` takes 19 kB minified with `effect` instead of 58 kB, only `decodeStreamReceipt` from `/plain/stream` 19 kB
  instead of 51 kB (`bun build --minify`).
- `finishPayment`: when the answer to the grant continuation is lost, the grant is cancelled (best effort). The
  authorisation server may have issued an outgoing-payment token that nobody would hold.
- `finishPayment` sits out the server's `continue.wait` (five seconds when it names none, RFC 9635 §3.1) before it continues the
  grant. Rhyza refused a user who approved within five seconds with `400 too_fast`. `PendingPayment` has a new optional
  member, `continueAt`; values stored by an earlier release still work. With more than ten seconds left it sends nothing and fails with
  the new reason `too-early`: call it again later. The wait is measured with `clock`, which `startPayment` now takes too; if you
  pass one to `finishPayment`, pass it to both.
- `startPayment` asks for the quote grant before it creates the incoming payment: a server that refuses the grant no longer
  leaves an unused incoming payment behind.
- `finishPayment`: a stored quote with less than ten seconds left is made anew. It expired on the way, or on a server whose clock
  was ahead, and the refused payment cancelled the grant: the user had to consent again.
- README: call `finishPayment` once per `pending`. A second call (a reloaded finish page) fails like a refusal although the
  first one paid, and starting over pays twice. Also, what caps the debit when a payment is quoted anew.
- `/gnap/server`, `/better-auth`: the finish `hash` of a tenant whose id has characters a URL path keeps (`:`, `@`, `+`, ...)
  is computed over the URL the client used. It was computed over the escaped form, so clients refused every finish. Such grants
  that are pending during the upgrade finish with the new hash.
- `/gnap/server`, `/better-auth`: `onError` is no longer told about a `501` (a client asking for something the store does not
  support), only about a `500`, as documented.
- `/hono`: a cookie name that no cookie can have, or a `__Host-` name in another case with a path or domain, is refused at
  start-up; it failed every login with `500`. A pending grant that does not fit in a cookie is cancelled before the `500`.
- `/hono` on Cloudflare Workers: a session could stay unusable (`500`, or no answer) in an isolate after the request that was
  rotating its token ended early, as when the browser leaves. The rotation is now kept alive with `waitUntil`, and one
  that was abandoned anyway is given up.
- `/open-payments`: the client's spans have the response status, as the README said, and no longer the credentials of a URL that is
  refused for having them. `grant.request` sends limits whose other amount is present but `undefined`, as the reference client does.
- **Security, `/better-auth`:** `gnap({ rateLimit })` throws a `RangeError` for a `window` that is not a finite number above 0
  or a `max` that is not an integer of at least 1. A `NaN` (`Number()` of an unset variable) switched the limit off.
- **Security, `/hono`:** a logout whose handler returns its own `Response` (`Response.redirect()`, `new Response()`) left the
  session cookie in the browser, and the app went on treating it as logged in until the next rotation (15 minutes by
  default). The cookies the middleware sets or deletes are now put on such a response, including those of a finished
  login: a leftover one could get a token of the old grant without a new consent.
- `/gnap/server`: the finish `hash` is computed over `baseUrl` as configured. With a trailing slash (`https://auth.example/`) it
  covered the URL without it, so every client that sent its request to the published URL refused the finish. The hashes
  of such a server change with the upgrade; without a trailing slash nothing does.
- `/gnap/server`, `/better-auth`: a grant whose consent URL is missing (a deleted tenant, a changed configuration) is
  reported to `onError` also when the browser is sent back to the client. An interaction ends at its `expiresAt`, as
  tokens do, not a millisecond later.
- `/ilp`: `postPrepare` refuses a `url` that is not an absolute http(s) URL, or that has credentials, with `invalid-option`.
  It failed with `network` and a message that, on Node, quoted the whole URL, account secret included. The `cause` of a
  `network` or `timeout` failure is now a copy of the runtime's error without the URL: on Bun and Deno every failed connection carried it.
- `/stream`: `verifyStreamReceipt` authenticates the receipt as it was when the call was made. A caller that reused the buffer while
  `secret` was looked up could be handed a total nobody had signed.
- On Bun, a view of a resizable `ArrayBuffer` is accepted where bytes are hashed or encrypted; it was a defect.
- Options that could not work are refused at once: `/hono` `cookiePath` without a leading `/` (`500` at start-up; an empty
  `GNAP_COOKIE_PATH` on the first request), `/ildcp` `ttlMs` below 1 (`invalid-timestamp`), `/http-signatures` `exportPublicJwk` of a key
  that is not Ed25519 (`malformed`; it was labelled `EdDSA`), and `/stream` `planStreamChunks` with a `maxChunks` that is not
  finite (`RangeError`; `Infinity` lifted the cap, `NaN` planned nothing).
- `/hono`: a `500` for a configuration read from the environment is `Cache-Control: no-store`, like the other errors.
- **Security, `/hono`:** a response that sets or deletes a session cookie is `Cache-Control: private, no-store`, unless the handler's
  own value already has `no-store`. A page or asset marked `public` carried the rotated session, and a shared cache that stores such a response could
  hand it to other visitors.
- `/hono`: two navigations that poll the same pending grant at the same moment share the poll. A server that replaces the continue
  token (Rhyza) refused the second, which started another grant and asked the user for consent again.
- `/hono`: a `cookieDomain` with a semicolon or control character is refused at start-up, one from `GNAP_COOKIE_DOMAIN` on the
  first request. The undocumented `gnapAuthCookie` context
  variable is gone.
- `/hono`: a failed login deletes its cookies also when `app.onError` returns `error.getResponse()`. The next visits were
  sent back to the finished login until it expired (up to 10 minutes).
- `/hono`: what the middleware answers itself (redirects, `202`, errors) has `Cache-Control: no-store`. A shared cache that
  stores redirects by file extension, as Cloudflare does by default, could send every visitor of a protected `.pdf` to one
  user's pending login.
- **Security, `/gnap/server`:** a `tenants` hook that answers `undefined` for a tenant it does not know (`map.get(id)`) is a `404`, like
  `null`, and its type allows that. The grant was made for the tenant that does not exist, and one that needs no consent got a token.
- `/better-auth`: the answers of the consent API, which name the client's wallet address and the access, have `Cache-Control: no-store`.
- `/http-signatures`: a decimal where a signature parameter must be an integer or a string (`created=1.5`) is `malformed`, like any
  other wrong type (RFC 9421 §2.3). It was `unsupported`.
- `/gnap/server`: RFC 9635 decides four cases that Open Payments clients do not reach. When the owner refuses a modification
  (`PATCH /continue/:id`), the tokens issued before it stay valid (§5.3; they died once the browser came back). With the upgrade,
  tokens of such a grant are active again until they expire. A modification
  without `interact` keeps the one of the original request (§5.3; it was `400`). A client with `finish.method: "push"` is told of a
  denial too (§4.2; it waited for nothing). A modification within the announced `wait` is `400 too_fast` (§5).
- `/gnap/server`: the interaction cookies are `Secure` also for a `baseUrl` written `HTTPS://`; `onError` names a missing consent URL
  for clients that poll or are pushed too.
- `/gnap/server/testing`: `storeContract` checks that `findTokenWithGrant` returns the grant as it is now. A store that keeps a
  copy of the grant with the token went on accepting the tokens of a revoked grant, and passed.
- `/gnap`: `TokenInfo` and `TokenIntrospectionResponse` have the optional `tenant_id` the server has been sending.
- Rhyza, Rafiki's successor, is now the reference server. Nothing was removed: the README lists which parts are Rafiki's only.
- README and `SECURITY.md` state that the package has not been independently audited.
- README: handle each webhook event once, by its `id`; a valid signature does not mean the event is new.
- CI and `mise.toml` use Node 26 (LTS) instead of Node 24. The runtime requirement (Ed25519 in WebCrypto) is unchanged; CI
  now also loads and calls the packed build on the oldest Node versions that meet it, 20.19.3 and 22.13.0.

## 0.1.0-beta.5 (2026-12-24)

- `/gnap/server`: a `quote` access item may carry an `identifier`, as in Rafiki: it is stored, returned with the access
  token and compared by introspection. It was refused (`400 invalid_request`), and a wire introspection request
  dropped it, so a quote item naming another wallet address matched.
- `/gnap/server`: a malformed `Signature` header (next to a usable `Signature-Input`) is answered `401 invalid_client`
  `invalid signature`, as Rafiki does, instead of `invalid signature headers`. An unexpected failure while starting an
  interaction that was found valid (a store failure writing the browser binding, a dying `tenants` hook or
  `consentUrl` function) still goes to `onError`, but sends a client with a finish redirect to its finish URI with
  `result=request_denied&message=internal server error` (Rafiki) instead of answering the browser `500`.
- `/gnap/server`: whether an access item needs an `identifier` follows `policy.requiresInteraction`, asked about the
  item alone, as Rafiki's interaction flags decide it: a policy that asks consent for `incoming-payment` or `quote`
  access now requires their identifier, one that waives it for `list-all` no longer does. The default policy's outcome
  is unchanged. An `outgoing-payment` item needs its identifier whatever the policy answers; an empty one was
  accepted by a policy that answers `false`. The check now runs after the signature check.
- `/gnap/server`: a `subject` whose `sub_ids[0].id` is not a URL is refused at grant creation and modification
  (`400 invalid_request`, `subject id must be a valid https url`, Rafiki's check and wording; any URL passes, as there).
- `/gnap/server`: a client key set (`{wallet}/jwks.json`) with a member that is not an Ed25519 JWK (another key type,
  curve or `alg`, or malformed) is no longer unreadable as a whole: such members are skipped and the client's key is
  selected by `kid` among the others (spec 1.6). The 64 KiB response cap stays.
- `/gnap/server`: the consent page is told the client's non-blank `client.display.name` (spec v1.5), else the
  `publicName` of its wallet address document (fetched like the keys; a failure falls back and never refuses the
  grant), instead of always the wallet address host. The values are settled at the grant request and kept in the new
  optional `GrantRecord.clientDisplay`, persisted by stores that set the new `GnapStore.clientDisplay` flag
  (`memoryGnapStore()` does, `betterAuthGnapStore()` does not); other stores keep the host. `getInteraction`'s details
  and the identity provider's `GET /grant/:id/:nonce` carry `clientName` and `clientUri`. `clientUri` stays the wallet
  address; `display.uri` is passed apart as the optional `clientDisplayUri` (consent URL, details, back channel), so a
  consent page must show `clientUri` next to a name the client may have chosen. `client.display` now needs a `name` of
  at most 200 characters and an `https` `uri` without userinfo; `logo_uri` may be `https` or `data:image/*`.

## 0.1.0-beta.4 (2026-12-23)

- `/hono`: a `grantEndpoint` with credentials (`https://user:pass@...`), fixed or per request, is refused (`500`), as
  the README already said. A `clock` that returns an Invalid Date is a `500`; expired sessions passed for live ones.
- `/better-auth`: `advanced.database.generateId: "serial"` is refused with a `RangeError` when Better Auth starts. The
  plugin's ids are UUID strings: grants were stored under an integer id and never found again.
- `/gnap/server`: a `/finish` visit that loses a race against the revocation of the grant redirects with
  `unknown_interaction`, not with an `interact_ref` the client cannot use, and no longer writes to the grant. The
  interaction cookies expire with the interaction they belong to, also after `interaction.expiresInSeconds` changed.
- `/gnap`: `compareRequestAndGrantAccessItems`, `validateOutgoingPaymentAmounts` and `validateOutgoingPaymentReceiver`
  accept read-only arrays, such as the `grantAccess` of an introspection result. For an empty request the first returns
  a copy of the grant's items.
- `/stream`: `planStreamChunks` rounds a fractional `maxChunks` down; it returned one chunk too many.

## 0.1.0-beta.3 (2026-12-21)

- `/gnap/server`: an active `POST /introspect` answer carries the grant's tenant as `tenant_id`, as Rafiki does since
  8b8a0ac7, so a Rafiki resource server (which now refuses a token whose `tenant_id` is not its tenant) accepts it.
  The single-tenant server has no tenant and omits it.

## 0.1.0-beta.2 (2026-12-14)

- Tracing: Open Payments client calls (`open-payments <METHOD>`, one span across retries), `/gnap/server` routes
  (`gnap <METHOD> <route template>`, `gnap request` when nothing matches, with `http.response.status_code`) and
  `postPrepare` (`ilp-over-http POST`, host only) open Effect spans; export them with a tracer such as
  `@effect/opentelemetry`. No token or body is recorded.
- `/hono`: an authorisation server answer whose `access_token.expires_in`, `continue.wait` or `interact.expires_in`
  is not a non-negative integer is `502` (a fraction was floored, `1e400` broke the cookies). A session too large for
  its cookie (`500`) now first revokes the token and the grant just issued (best effort), which nobody would hold.
- `/open-payments`: the client's response validation requires `expires_in` and `wait` to be non-negative integers.
  `startPayment` fails with `grant-not-approved` for a grant issued without interaction even when revoking it fails.
- `/gnap/server`: `waitSeconds`, `accessTokenExpiresInSeconds` and `interaction.expiresInSeconds` must be integers
  (from 0, 1 and 1) of at most 34560000 seconds (400 days); a fraction or a larger value is a `RangeError`. A fraction
  was answered as a non-integer `wait`/`expires_in` and an unusable cookie `Max-Age`, a huge value as an Invalid Date.
- `/gnap/server`: a single `access_token` with `label: ""` is refused (`400 invalid_request`), as the array form
  already did.
- `/better-auth`: `gnap()` refuses invalid options (a `NaN` `waitSeconds`...) with a `RangeError` when it is called,
  like `createGnapServer`, instead of on the first request. `auth.api.gnapIntrospect` is typed with the `tenantId`
  and `grantAccess` it already returned.
- `/gnap/server`: the interaction endpoints (`/interact/*`, the `/grant/*` routes of the identity provider and
  `getInteraction`) read the interaction columns of a stored grant together. A row that has some of them but not all
  (a finish URI without the client's nonce, no `interact_ref`, no expiry), which only a faulty custom `GnapStore` can
  produce, is now an unknown interaction (`404`, `400` at `GET /interact/:id/:nonce`) instead of being finished with
  empty nonces.

## 0.1.0-beta.1 (2026-12-14)

- `0.1.0-beta.0` was never published: this is the first beta on npm, and it holds everything below.
- First beta, on the `beta` dist-tag. The public subpaths are considered feature-complete for Open Payments spec v1.5.1 and Rafiki v2.4; breaking changes before 0.1.0 are still possible and are listed here.
- Docs: `docs/compatibility.md` is now `docs/requirements.md` (scope, direction, compatibility rows), `docs/workflow.md` is `docs/maintenance.md`, `CODING_STANDARDS.md` is `REVIEW.md`, and `docs/architecture.md` holds the boundary, ports and layers.
- The vendored Open Payments OpenAPI documents (`auth-server`, `resource-server`, `wallet-address-server`) are spec v1.5.1 (were v1.3.0).
- `/gnap/server`: a grant request's `client` object may carry `display` (spec v1.5). It is validated against the spec (`name`, absolute `uri` and `logo_uri`, no other member; otherwise `400` `Invalid client field`) and not stored or shown on the consent page: the client supplies it unverified. `parseClientField` accepts it the same way.
- `/gnap/server`: an outgoing-payment access item may carry `cardAuthorization` (spec v1.4), validated against the spec and kept with the item (grant, access token, introspection) without `pinBlock` and `pwk`: the encrypted PIN next to its key is never stored or returned. The server does no card authorization itself.
- `/open-payments`: payment flow helpers `startPayment`, `finishPayment` and `payWithGrant` (also in `/plain/open-payments`, with a client of that entry). They run the whole Open Payments flow (incoming payment, quote, interactive outgoing-payment grant, finish, outgoing payment) with a JSON `PendingPayment` (format version `v: 1`, checked at the finish) to store across the redirect, re-quote at the finish when the quote has expired, and keep paying under the granted token for a mandate (`limits` with `interval`). New `OpenPaymentsError` reasons `invalid-pending` (a stored `PendingPayment` of another version or shape), `interaction-hash-mismatch` and `grant-not-approved`. A finish whose re-quote or payment fails after the grant was continued revokes the grant before failing: the `interactRef` is spent, so the user starts over.
- **Fix, `/hono`:** `refreshInterval` (and `GNAP_AUTH_REFRESH_INTERVAL`) must be finite and at most 34 560 000 seconds; `Infinity` passed and wrote a session cookie that never opened again, logging the user out on the next request. `requestTimeoutMs` must be an integer of at most 2 147 483 647; a fraction or larger value made Node's timer throw or fire after 1 ms.
- **Fix, `/gnap/server`:** a failing `body.cancel()` after a successful interaction push no longer reports the push as `request failed`.
- **Fix, `/open-payments`:** a fractional `requestTimeoutMs` fails with `invalid-request` before anything is sent, as documented; on Node it made `AbortSignal.timeout` throw inside the request, reported as a retried `transport` error.
- `/http-signatures`: `importPrivateKey` and `PrivateKeyInput`, as in `/plain/http-signatures`, returning an `Effect`. The plain function wraps it; its behaviour is unchanged.
- `/open-payments`: `Client` takes `display` (new `ClientDisplay` type) and `AccessOutgoing` takes `cardAuthorization`. `PublicIncomingPayment` and `DIDDocument` keep their previous shapes, as in `@interledger/open-payments` 7.4.1.

## 0.1.0-alpha.4 (2026-12-14)

- `/hono`: the `hono` peer range is `^4.7.11 || ^5.0.0`, so a Hono v5 app installs without a peer conflict. The tests run against Hono v5.
- **Fix, `/hono`:** on Cloudflare Workers, a request dispatched without bindings (`app.request(url)`, `app.fetch(request)` from another handler or a test) no longer fails with a `TypeError` while reading the `GNAP_*` variables; the configuration passed to `initGnapAuthMiddleware` is used.
- **Fix, `/hono`:** a response the handler builds with `c.*` carries the session cookie once; it was set a second time after the handler. A `Response` the handler builds itself still gets it.
- CI runs the packed build on workerd (`scripts/smoke-workerd.mjs`, Miniflare without `nodejs_compat`): a `/hono` login against `/gnap/server`, `/plain/ilp` and `/better-auth`.
- `/hono`: `gnapAuthConfig` is no longer a key of Hono's `ContextVariableMap`. It held the internal resolved configuration typed as `GnapAuthConfig`, and a config an app `c.set` there skipped the defaults and checks; configure with `initGnapAuthMiddleware` instead.
- **Fix, `/better-auth`:** deleting a user now deletes the grants that user approved, and with them their tokens (`gnapGrant.userId` is `ON DELETE CASCADE`, it was `SET NULL`: the grants and tokens stayed valid with no owner). A database created earlier keeps its old constraint until you alter that foreign key. The plugin also revokes the user's grants and live tokens from a `databaseHooks.user.delete.before` hook, for adapters that do not cascade (the memory adapter, MongoDB); it runs next to a `user.delete.before` hook of your own. `revokeUserGrants` is exported from `/better-auth`.
- `/better-auth`: `betterAuthGnapStore` deletes expired `gnapNonce` rows itself, at most once a minute per database, when the adapter has `deleteMany` (optional in `GnapDb`).
- **Fix, `/gnap`:** `validateOutgoingPaymentAmounts` rejects a payment that has no `receive` amount when an access item limits `receiveAmount` (it passed, so a caller that left `receive` out switched the limit off).
- `/gnap/server`: with `interactionBinding`, the bound browser's later visits to `/finish` push again until the client continues, so a failed `finish.method: "push"` delivery is repaired by the next visit. Without it the push is still made once.
- `/hono`: a loopback `Host` that comes with `X-Forwarded-*` or `Forwarded` is no longer taken as the public origin without `externalUrl`: the proxy's upstream address is not where the user's browser is.
- CI runs on every push to `main` and every pull request (it was manual only).
- Removed the unused `decodeBase64UrlStrict` helper. The README-example test compares tokens, so a changed identifier no longer passes.
- **Fix, `/gnap/server`:** `createGnapServer` throws a `RangeError` for a `baseUrl` that is not an absolute `http(s)` URL without credentials, query or fragment, a `maxBodyBytes` or `waitSeconds` that is not a finite number of at least 0, an `accessTokenExpiresInSeconds` or `interaction.expiresInSeconds` that is not a finite number above 0, and a `finishHashEncoding` other than `"base64"` / `"base64url"`. `NaN` or an infinite value used to switch the body cap, the `wait` throttle and the token and interaction expiry off. A `clock` that returns an Invalid Date answers `500` (it made nothing expire).
- **Fix, `/gnap/server`:** a poll or continuation that races with a modification of the same grant no longer hands out the access tokens of the replaced request: the claim re-checks the request it issued them for (`401 request_denied`, the tokens are revoked).
- **Fix, `/gnap/server`:** only `false` from `policy.requiresInteraction` skips the owner's consent; an answer that is not a boolean (a function that forgot its `return`, a Promise) used to grant at once and now needs consent.
- **Fix, `/gnap/server`:** `policy.requiresInteraction` is shown the `interact` the server acts on. A request without a `redirect` start showed a `redirect` start and an unchecked `finish`; it shows none now.
- **Fix, `/gnap/server`:** a bare `#` after `interact.finish.uri` or a wallet address, and a bare `?` after a wallet address, is refused like any fragment or query (`URL.hash` and `URL.search` are empty for them).
- **Security, `/gnap/server`, `/better-auth`:** a signed-in user's decision (`decideInteraction` with a `userId`) re-checks the interaction binding when it is stored, not only before the `interaction.authorize` hook runs. A first visit to `/interact/:id/:nonce` that bound the interaction in between no longer lets the decision of another browser through.
- **Fix, `/plain/gnap/server`:** exports `bindingFromRequest` (the pure helper was only in `/gnap/server`, so a Promise-only consent endpoint could not build the `binding` of `decideInteraction`), and a store lookup (`findGrant`, `findTokenWithGrant`) that resolves `undefined` is "not found" like `null` (an ORM's `get()` made an unknown interaction a `500` and `introspectToken` throw a `TypeError`).
- `/gnap/server/testing`: `storeContract` also checks a duplicate grant or token `id`, that an expired token is still returned, that `updateGrant` replaces and clears the request and interaction columns a grant modification writes (`access`, `subject`, `label`, `interactId`, `interactNonce`, `interactRef`, `interactExpiresAt`, `finishUri`, `clientNonce`, `finishHashMethod`) and changes nothing on a stale version, that a token's `label: null` stays `null` (extended records), and the races of `revokeTokens` by `grantId` and of `claimNonce` on an expired key. A custom store that passed the earlier kit may fail these.
- **Fix, `/ildcp`:** `serveIldcp` answers `F00` ("IL-DCP server clock is not a valid date.") when `now` is an Invalid Date. Every comparison with it is false, so an expired request used to be fulfilled.
- **Fix, `/ilp`:** `postPrepare` refuses a `token` that cannot be an `Authorization` header value (a control character or a character above Latin-1) with reason `invalid-option` before anything is sent. `fetch` used to fail with a `network` error whose message, on Node, quoted the whole token.
- **Fix, `/stream`:** `verifyStreamReceipt` fails with `invalid-key` when the `secret` lookup answers with anything but bytes (`undefined` for an unknown nonce, say). It was a defect (a `TypeError` outside the typed failures).
- `/plain/stream`: exports the types `DecryptStreamPacketOptions` and `ExpectedStreamPacket`, as `/stream` does. A test now compares the export names of `/plain/ilp`, `/plain/ildcp`, `/plain/stream` and `/plain/http-signatures` with their Effect counterparts, apart from the documented differences.
- **Fix, `/gnap`:** `currentAccessIntervalStart` returns `null` (not an invalid `Date`) for an invalid `now`; an interval with a date that does not exist (`R/2026-02-30/P1D`) is malformed instead of rolling into the next month; a fractional year or month (`P1.5M`, `P0.5M1D`) makes windows of the length `parseAccessIntervalMs` reports (whole months on the calendar, the fraction as 30 days; `P0.5Y` is 182.5 days, not six months) instead of being dropped from the window and counted in its length.
- **Fix, `/gnap/server`:** a `limits.receiver` that is not an incoming payment URL (`format: uri` and the `^(https|http)://(.+)/incoming-payments/(.+)$` pattern of `auth-server.yaml`) is `400 invalid_request`, as Rafiki's OpenAPI validation answers; it was accepted and then matched nothing at the resource server. `limits.interval` stays unchecked at grant time: the spec has no pattern for it and Rafiki checks none.
- **Fix, `/gnap`:** `validateOutgoingPaymentReceiver` treats `limits.receiver: ""` as an unusable limit (no receiver allowed), not as no limit.
- **Fix, `/gnap`, `/gnap/server`:** `parseClientField` rejects `{ walletAddress, jwk }` and objects with unknown members (`client-invalid-shape`), as `auth-server.yaml`'s `additionalProperties: false` says; it used to drop the extra member.
- **Fix, `/open-payments`:** `urlPolicy` admits a URL only by returning `true` (a throw, a Promise or any other value is `invalid-request`; an `async` policy used to let every URL through). `requestTimeoutMs` above 2147483647 and `retry.baseDelayMs` / `retry.maxDelayMs` that are NaN, infinite or negative are `invalid-request` (a NaN `maxDelayMs` used to honour any `Retry-After`). An access token that is not an HTTP header value is `invalid-request` instead of a defect. The request deadline holds for a `fetch` that ignores its signal. An error body nested too deeply to re-serialise is an `http` error carrying the raw text instead of a `RangeError`. `ilpAddress` and `sharedSecret` of an `ilp` payment method are checked against the OpenAPI patterns.
- **Behaviour change, `/open-payments`:** an error response (4xx or 5xx) whose body is longer than `maxResponseBytes` is an `http` error with its `status` (it was `transport` without one), so a `429` or `503` with a large body is retried by its status and `Retry-After`. An empty `accessToken` is `invalid-request` (the request used to go out without `Authorization` and, with a key, unsigned).
- **Fix, `/webhooks`:** a `version` that is not a non-negative safe integer is `invalid-config` in `signWebhook` and `verifyWebhookSignature` (it produced `vNaN=` headers and a `version-mismatch`).
- **Fix, `/better-auth`:** the expired-nonce sweep is scheduled per adapter instead of once per process, and a throwing `deleteMany` no longer fails a claim that succeeded. `revokeUserGrants` pages through all of a user's grants (Better Auth's `findMany` returns 100 at most) and bumps their `version`; the adapter it receives needs `incrementOne`.
- **Fix, `/hono`:** the request timeout also covers reading the body, so a stalled body from a `fetch` that ignores its signal ends as `503` instead of hanging.
- **Fix, `/plain/better-auth`:** `gnap` accepts the plugin's `rateLimit` option (it failed type-checking) and the entry exports the types `GnapRateLimit` and `GnapRateLimitRule`.
- Tooling: `bun run generate:types` works again (it ran into TypeScript 7's missing compiler API); `bun scripts/generate-types.ts --check` fails when `src/open-payments/generated/` is stale. `scripts/check-casts.mjs` is a token scanner (it crashed on paths with a space and missed casts at a line end or inside `${}`). `scripts/smoke-dist.mjs` loads `/hono`, `/better-auth` and `/plain/better-auth` with their peers. `prepublishOnly` runs the same steps as `mise run check`; `mise run dryrun` passes `--tag dryrun`; `mise run generated` fails when `generated/` is stale (not part of `check`: it needs network). CI no longer cancels the run of an earlier push to `main`, and the release job matches the CHANGELOG heading of the version literally (`.` was a wildcard).

## 0.1.0-alpha.3 (2026-11-08)

- `/plain/ilp`, `/plain/ildcp`, `/plain/http-signatures`, `/plain/open-payments`: Promise and exception entry points over the Effect modules, shaped after `ilp-packet`, `ilp-protocol-ildcp` and `@interledger/open-payments` (`await createAuthenticatedClient({ walletAddressUrl, keyId, privateKey })`, `privateKey` as CryptoKey, JWK or PEM). `effect` stays a required peer dependency.
- `/plain/stream`, `/plain/webhooks`, `/plain/gnap`, `/plain/gnap/server` (with `/plain/gnap/server/testing`) and `/plain/better-auth`: the same Promise and exception layer for STREAM, webhooks, GNAP and the Better Auth plugin. A Promise `GnapStore` and `async` hooks replace the Effect-returning ones.
- `/hono`: a relative redirect URI is resolved against `externalUrl`, or against the request only on loopback. A public request host is not the GNAP finish origin. Continuation and management URLs must be http(s) without userinfo. Grant requests do not follow redirects.
- `/open-payments`, `/ilp`: client fetches do not follow redirects.
- **Security, `/gnap/server`:** a decision whose write lost an optimistic-lock race is no longer applied to a request the client replaced meanwhile (`PATCH /continue/:id`): the approval of the first request could be carried over to the wider one. The retry now checks the interaction id and nonce.
- **Security, `/gnap/server`, `/better-auth`:** interaction binding. A store with the new `interactionBinding: true` capability (`GrantRecord.interactBinding`; `memoryGnapStore()` and `betterAuthGnapStore()` have it) binds an interaction to the first browser that opens `interact.redirect` through a random `gnap-binding-<id>` cookie. `/finish` and a consent with a `userId` (`decideInteraction({ binding })`, `bindingFromRequest`, the Better Auth consent endpoints) are refused to any other browser, so a browser that only knows the nonce can no longer collect `interact_ref`. Custom stores without the flag keep the old check. **Better Auth users run the migration** for the new nullable `gnapGrant.interactBinding` column.
- `/gnap/server`: concurrent `PATCH`es no longer overwrite each other's `access`; the server's own `500`s reach `onError`; a request body that cannot be read is `400` instead of a crash; a token of a revoked or rejected grant cannot be rotated; the IdP secret is compared by digest; replay nonces are kept per client; `{ walletAddress: "" }` is refused; the key-fetch guard also refuses `*.lan`, `*.corp`, `*.intranet`, `*.private`, `*.home.arpa` and `*.svc`; the start of a push client's interaction no longer redirects the browser to its push endpoint; the in-memory nonce map drops expired entries. `storeContract` also checks `interactBinding`, and the version and untouched fields of `updateGrant`.
- **Fix, `/better-auth`:** `betterAuthGnapStore` could not create a grant on PostgreSQL (a JSON array was written as a PostgreSQL array: `invalid input syntax for type json`). The JSON columns are now written as JSON text. `test/better-auth/postgres.test.ts` runs the store contract and a replayed nonce inside a transaction on a real PostgreSQL when `GNAP_TEST_POSTGRES_URL` is set (CI does).
- `/better-auth`: `rateLimit` option; the consent `GET` runs `interaction.authorize`; `user_denied` is `403`.
- `/hono`: `__Secure-` and `__Host-` cookie names work; an oversized login-state cookie keeps the return URL without its query; only `GET` navigations (`Sec-Fetch-Mode: navigate`, or no such header with `Accept: text/html`; never a prefetch) start a login; concurrent rotations merge; the grant endpoint and the `continue` and `manage` URIs must be `https:` (loopback excepted); a blank `GNAP_AUTH_REFRESH_INTERVAL` or `GNAP_AUTH_EXPIRES` counts as unset; the 502 no longer repeats the server's text.
- **Behaviour change, `/open-payments`:** a request URL must be `https:` (`http:` with `useHttp`) without credentials or fragment, else `invalid-request` before anything is sent; `urlPolicy` can narrow it. `token.rotate` and `grant.continue` are no longer retried by a client-wide `retryNonIdempotent`; a `Retry-After` longer than `maxDelayMs` ends the retries; `assetScale` and amounts are bounds-checked, a pending grant needs `interact.finish`, and a response that breaks a payment invariant is `validation`.
- `/stream`: `buildStreamPrepare` may leave out `sourceAddress` (the empty `ConnectionNewAddress` of `@interledger/pay`); `decryptStreamPacket(..., { expect: { sequence, ilpPacketType } })` refuses a reply that is not the request's (`unexpected-packet`); `finalDecline` fails with `invalid-option` when its data cannot fit; `createStreamReply` refuses an amount outside uint64; the `verifyStreamReceipt` secret lookup may be async; the connection key cache no longer evicts real entries for tokens still being checked.
- `/ilp`: `postPrepare` validates `timeoutMs` and `maxReplyBytes` (`invalid-option`) and leaves no timer behind; `OerReader` refuses negative and fractional lengths; a Reject `message` over 8191 bytes is refused on serialize; the UTF-8 decoders keep a leading BOM.
- `/webhooks`: `canonicalizeJson` follows `json-canonicalize` for `toJSON` members and `Date` (a crafted `metadata` could make Rafiki's signature fail verification), has no nesting limit, and an empty secret is `WebhookError` `missing`. `invalid-config` reason for unusable options.
- `/http-signatures`: `verifyRequest` caps the body it reads (`maxBodyBytes`, 64 KiB) and only reads it when a digest is covered; `VerifiedSignature.replayWindowSeconds`; `@target-uri` drops the fragment; the structured-field serializer rejects NaN and rounds half to even; private JWK import checks that `d` matches `x`, and small-order public keys are refused.
- `/plain/*`: `Result` no longer leaks from `/plain/http-signatures` and `/plain/open-payments`; `fetchIldcp` exists in `/ildcp` too and reports the connector's Reject; `importPrivateKey` refuses unusable keys; a resolver that throws anything but `HttpSignatureError` is a defect (500 with `onError` in the server); store adapters are internal and bind `this`.
- CI and `mise.toml` pin Node `24.22.0` and Bun `1.4.4`. `publish.yml` never maps a `latest.N` prerelease to `latest`.

## 0.1.0-alpha.2 (2026-10-16)

- `open-payments-ilp/ilp`: `postPrepare`, an ILP-over-HTTP (RFC 35) client with a reply cap, a timeout and `IlpHttpError`.

## 0.1.0-alpha.1 (2026-10-16)

First release published keylessly from GitHub Actions (npm trusted publishing, with provenance). No code changes since 0.1.0-alpha.0.

## 0.1.0-alpha.0 (2026-10-16)

Pre-release: install with `npm i open-payments-ilp@alpha` to get the newest alpha.

First release. Web Standards only. `effect` (`^4`) is a peer dependency; `better-auth` (`^1.6.19`) and `hono` (`^4.7.11`)
are optional peers of their subpaths. Anything that reads the time takes `clock?: () => Date`; every error `reason` is
kebab-case.

- `/ilp`: ILP Prepare, Fulfill and Reject codecs, OER primitives, ILP address validation, fulfillment and condition helpers. Byte-identical to `ilp-packet`, stricter on malformed input.
- `/ildcp`: IL-DCP request and response codecs, `serveIldcp`.
- `/stream`: STREAM packet and frame codecs, packet encryption, SPSP-style credentials, a receiver (`createStreamReply`), sender helpers (`planStreamChunks`, `buildStreamPrepare` with rate probes, `decryptStreamPacket`), RFC 39 receipts, `decodeStreamPaymentTag`.
- `/http-signatures`: RFC 9421 Ed25519 request signing and verification (`nonce`, `tag`, `Content-Digest` sha-256 / sha-512, a `clock` option), RFC 9530 digests, a strict RFC 8941 parser (RFC 8941 is obsoleted by RFC 9651, September 2024), PEM and JWK key import, `exportPublicJwk`. `HttpSignatureError` carries the underlying `cause` of a failed key lookup.
  - Signature parameters `nonce` and `tag` of the wrong type are rejected like a wrong-typed `created`; `SIGNATURE_REPLAY_WINDOW_SECONDS` (331 s: 300 s of age, 30 s of future skew and 1 s of rounding) is exported.
- `/open-payments`: generated wire types, amount helpers, Effect-based authenticated and unauthenticated clients (`validateResponses`, `requestTimeoutMs`, `maxResponseBytes`, `clock`).
  - Opt-in `retry` (`RetryOptions`): exponential backoff with full or no jitter, `Retry-After` (seconds or HTTP-date) capped by `maxDelayMs`, retries of network errors, timeouts and 408/429/502/503/504 for `GET`/`HEAD`/`PUT`/`DELETE`; `POST`/`PATCH` only with `retryNonIdempotent` (client-wide or per request). Every attempt is signed again with a fresh `created` and `nonce`; `sleep` and `random` are injectable, and interruption cancels the wait and the in-flight request. `OpenPaymentsError.attempts` reports the attempts made. Off by default.
- `/gnap`: GNAP types as profiled by Open Payments, access-item matching and limit checks (including ISO 8601 repeating `limits.interval`), error bodies, token helpers, interaction finish hash.
- `/gnap/server`: framework-agnostic GNAP authorisation server, wire-compatible with Rafiki's auth server (grant, continue, token, interaction, identity provider and introspection routes), the `GnapStore` port with `memoryGnapStore()`, optional multi-tenancy, and the RFC 9635 / 9767 requirements Open Payments clients never notice. A signed-in user's consent decision is refused unless `interaction.authorize` allows it. `onError(cause)` observes every failure answered with a `500`; the server logs nothing itself. Key fetches and body reads stop when the request is interrupted.
  - Fail-closed hooks: `interaction.authorize` must answer `true` and `introspection.authorize` `true` or `{ tenantId: string }`, anything else is refused. The default client key fetch refuses wallet addresses with a query or fragment.
  - `PATCH /continue/:id` grant modification (RFC 9635 §5.3: replaces access, subject and interact and re-evaluates; new consent starts a new interaction, earlier tokens are never widened), `access_token` arrays (§2.1.2, §3.2.2: up to 10 labelled tokens, each with its own access) and `interact.finish.method: "push"` (§2.5.2.2: one SSRF-checked POST on approval, no redirects, 5 s timeout, failures go to `onError`). They need a store that sets the new optional `GnapStore.extendedRecords` flag (`memoryGnapStore()` does; `GrantRecord.finishMethod` / `tokenRequests`, `TokenRecord.access` / `label`); other stores answer them `501 invalid_request`. `introspectToken().grantAccess` is the token's own access. The `bearer` flag stays refused.
- `/gnap/server/testing`: `storeContract({ describe, it }, name, makeStore)`, the framework-neutral conformance kit for custom `GnapStore`s.
- `/webhooks`: Rafiki-compatible webhook signing and verification (a `clock` option), RFC 8785 canonicalisation, event types.
- `/better-auth`, `/better-auth/client`: a Better Auth plugin over `/gnap/server` (tables `gnapGrant`, `gnapAccessToken`, `gnapNonce`; session-based consent next to the `x-idp-secret` identity provider API; rate limits; `onError`) and the client plugin for the consent page.
  - The identity provider routes are also mounted with `tenants`.
  - Consent read and accept/reject use Better Auth's sensitive session. A cached session cannot decide a grant.
- `/hono`: GNAP client middleware modelled on `@hono/oidc-auth`, for Rafiki / Open Payments and generic RFC 9635 servers (`initGnapAuthMiddleware`, `gnapAuthMiddleware`, `processGnapCallback`, `getGnapAuth`, `revokeGnapSession`, `gnapAuthRefreshErrorHook`). The configuration is validated when the middleware is created, the signing key is imported once, and a second navigation made while a login is pending joins it instead of requesting another grant.
  - Session, state and pending cookies are AES-256-GCM encrypted (HKDF key from `secret`, versioned format); `encryptCookies: false` keeps signed JWTs. Unreadable cookies mean "no session", never an error.
  - Grants answered with `continue` but no `interact.finish` are polled by later navigations (RFC 9635 §5.2); `interact.expires_in` shortens the pending state (0 or less is `502`).
  - `revokeGnapSession` revokes the token, then cancels the grant, in that order. A swap of `keyId` and the signing key applies from the next request and keeps sessions; rebinding a token's key (§6.1.1) is not implemented.

Every deliberate deviation from Rafiki and from the RFCs is listed in [docs/requirements.md](https://github.com/dayjobdoor/open-payments-ilp/blob/main/docs/requirements.md).
