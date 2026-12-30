# Security policy

`open-payments-ilp` handles signatures, authorisation and payments. It has not been independently audited.

## Supported versions

Only the latest `beta` release, currently `0.1.0-beta.6` (see `npm view open-payments-ilp dist-tags`). Fixes ship as a new prerelease. Install `open-payments-ilp@beta`: `latest` is moved by hand after a release, so it can lag behind `beta`.

## Reporting a vulnerability

Report privately through [GitHub private vulnerability reporting](https://github.com/dayjobdoor/open-payments-ilp/security/advisories/new). Do not open a public issue or PR. Include the subpath (`open-payments-ilp/<subpath>`), version and a reproduction. Expect an acknowledgement within a week.

In scope: HTTP message signature verification, GNAP grant, token and interaction handling (including the Better Auth plugin), the Hono GNAP client and its session cookies, the Open Payments client (URL handling, redirects, response limits), webhook signature checks, ILP/STREAM codec parsing of untrusted packets, and the `/plain/*` entry points, which wrap the same code.

`verifyWebhookSignature` accepts the same signed event again within its replay window: the receiver removes duplicates by the event `id` (README, `/webhooks`).

Known limitation: with the `x-idp-secret` identity provider back channel the GNAP server never sees the consenting browser, so an attacker who opens `interact.redirect` first and gets the owner to approve through the identity provider can still finish in their own browser. The identity provider has to bind its consent to the browser that arrived from `/interact` (the browser binding of `interactionBinding` covers the `/finish` step and consent made with a `userId`).
