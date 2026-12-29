// Smoke test of the built package on workerd, the Cloudflare Workers runtime (run `vp pack` first):
//   node scripts/smoke-workerd.mjs
//
// Bundles a Worker that imports dist like a consumer would (esbuild, workerd export conditions) and runs it in
// Miniflare without `nodejs_compat`. The Worker imports every public subpath (each module's top level runs on
// workerd), logs in through `/hono` against a GNAP server of `/gnap/server` in the same isolate (signed request, JWKS
// lookup, token, sealed session cookie), checks the callback and a request dispatched without bindings, and
// round-trips an ILP packet through `/plain/ilp`. Then it sends that Worker several requests that rotate a session over
// real HTTP: workerd drops the I/O of a request that has ended, which one request in one isolate never shows.
import { createServer } from "node:http";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { Miniflare } from "miniflare";

const packageDir = join(dirname(fileURLToPath(import.meta.url)), "..");

if (!existsSync(join(packageDir, "dist"))) throw new Error("dist/ is missing: run `vp pack` in the package first");

const subpaths = Object.keys(JSON.parse(readFileSync(join(packageDir, "package.json"), "utf8")).exports)
  .filter((subpath) => subpath !== "./package.json")
  .map((subpath) => `open-payments-ilp${subpath.slice(1)}`);

// Literal specifiers, so esbuild bundles each one.
const importAll = subpaths
  .map((specifier) => `${JSON.stringify(specifier)}: async () => import(${JSON.stringify(specifier)})`)
  .join(",\n  ");

const ROTATION_MS = 300;
const TIMEOUT_MS = 1_000;
let issued = 0;
let rotations = 0;

/** A GNAP server that grants without interaction and takes `ROTATION_MS` to rotate a token. */
const authServer = createServer((request, response) => {
  const base = `http://localhost:${authServer.address().port}`;
  const rotating = request.url.startsWith("/token/");

  if (rotating) rotations++;
  request.resume();
  setTimeout(
    () => {
      issued++;
      response.setHeader("content-type", "application/json");
      response.end(
        JSON.stringify({
          access_token: {
            value: `token-${issued}`,
            manage: `${base}/token/${issued}`,
            expires_in: 600,
            access: [{ type: "incoming-payment", actions: ["read"] }],
          },
        }),
      );
    },
    rotating ? ROTATION_MS : 0,
  );
});

await new Promise((resolve) => authServer.listen(0, "localhost", resolve));

const worker = `
import * as Effect from "effect/Effect";
import { Hono } from "hono";
import { createGnapServer, memoryGnapStore } from "open-payments-ilp/gnap/server";
import { generateEd25519KeyPair } from "open-payments-ilp/http-signatures";
import { getGnapAuth, gnapAuthMiddleware, initGnapAuthMiddleware } from "open-payments-ilp/hono";
import { deserializePrepare, serializePrepare } from "open-payments-ilp/plain/ilp";

const WALLET = "https://wallet.test/alice";

const run = async (bindings) => {
  const { privateKey, publicJwk } = await Effect.runPromise(generateEd25519KeyPair());
  const privateJwk = await crypto.subtle.exportKey("jwk", privateKey);
  const jwks = { keys: [{ kty: "OKP", crv: "Ed25519", x: publicJwk.x, kid: "k1", alg: "EdDSA" }] };
  const server = createGnapServer({
    baseUrl: "https://as.test/gnap",
    fetch: async (input) =>
      new Request(input).url === WALLET + "/jwks.json" ? Response.json(jwks) : new Response("", { status: 404 }),
    interaction: { consentUrl: "https://app.test/consent" },
    idpSecret: "idp-secret",
    store: memoryGnapStore(),
  });
  const app = new Hono();

  app.use("*", initGnapAuthMiddleware({
    secret: "a-session-secret-of-at-least-32-characters",
    grantEndpoint: "https://as.test/gnap/",
    access: [{ type: "incoming-payment", actions: ["read"] }],
    client: WALLET,
    keyId: "k1",
    privateJwk,
    externalUrl: "https://app.test",
    fetch: (input, init) => Effect.runPromise(server.route(new Request(input, init))),
  }));
  app.use("*", gnapAuthMiddleware());
  app.get("/", async (c) => c.text((await getGnapAuth(c))?.accessToken ?? ""));
  app.onError((error, c) => ("getResponse" in error ? error.getResponse() : c.text(String(error), 500)));

  const login = await app.request("https://app.test/", { headers: { accept: "text/html" } }, bindings);
  const cookies = login.headers.getSetCookie();
  const cookie = cookies.map((line) => line.split(";")[0]).join("; ");
  const callback = await app.request("https://app.test/callback?interact_ref=x&hash=y", { headers: { cookie } }, bindings);
  const unbound = await app.request("https://app.test/", { headers: { accept: "application/json" } });
  const prepare = {
    amount: 10n,
    expiresAt: new Date(Date.now() + 30_000),
    executionCondition: new Uint8Array(32),
    destination: "g.alice",
    data: new Uint8Array(0),
  };
  const imports = { ${importAll} };
  /** Subpaths that failed to load on workerd, or loaded without exports, with the reason. */
  const broken = {};

  for (const [specifier, load] of Object.entries(imports)) {
    try {
      if (Object.keys(await load()).length === 0) broken[specifier] = "no exports";
    } catch (error) {
      broken[specifier] = String(error);
    }
  }

  return {
    login: { status: login.status, token: (await login.text()).length > 0 },
    sessionCookies: cookies.filter((line) => line.startsWith("gnap-auth=")).length,
    callback: callback.status,
    unbound: unbound.status,
    ilp: deserializePrepare(serializePrepare(prepare)).destination,
    broken,
  };
};

let sessions;

/** An app whose session is due for rotation on every request. */
const sessionApp = async () => {
  const { privateKey } = await Effect.runPromise(generateEd25519KeyPair());
  const app = new Hono();

  app.use("*", initGnapAuthMiddleware({
    secret: "a-session-secret-of-at-least-32-characters",
    refreshInterval: 0,
    requestTimeoutMs: ${TIMEOUT_MS},
    grantEndpoint: "http://localhost:${authServer.address().port}/",
    access: [{ type: "incoming-payment", actions: ["read"] }],
    client: WALLET,
    keyId: "k1",
    privateJwk: await crypto.subtle.exportKey("jwk", privateKey),
    externalUrl: "https://app.test",
  }));
  // Answers once the rotation it started was sent, before it is over: the request ends, as when the browser leaves.
  app.get("/leave", async (c) => {
    void getGnapAuth(c).catch(() => undefined);
    await new Promise((resolve) => setTimeout(resolve, ${ROTATION_MS / 3}));

    return c.text("left");
  });
  app.use("*", gnapAuthMiddleware());
  app.get("/session", async (c) => c.text((await getGnapAuth(c))?.accessToken ?? ""));

  return app;
};

export default {
  fetch: async (request, env, ctx) => {
    const url = new URL(request.url);

    if (url.pathname === "/") return Response.json(await run(env));
    sessions ??= await sessionApp();

    // An app may be called without its execution context: then nothing keeps the rotation alive.
    return url.searchParams.has("no-context") ? sessions.fetch(request, env) : sessions.fetch(request, env, ctx);
  },
};
`;

const expected = {
  login: { status: 200, token: true },
  sessionCookies: 1,
  callback: 400,
  unbound: 401,
  ilp: "g.alice",
  broken: {},
};

const root = mkdtempSync(join(tmpdir(), "open-payments-ilp-workerd-"));
let miniflare;

try {
  const modules = join(root, "node_modules");

  mkdirSync(join(modules, "open-payments-ilp"), { recursive: true });
  cpSync(join(packageDir, "dist"), join(modules, "open-payments-ilp", "dist"), { recursive: true });
  cpSync(join(packageDir, "package.json"), join(modules, "open-payments-ilp", "package.json"));

  for (const dependency of ["effect", "hono", "better-auth"]) {
    symlinkSync(realpathSync(join(packageDir, "node_modules", dependency)), join(modules, dependency), "dir");
  }

  writeFileSync(join(root, "worker.js"), worker);

  // What wrangler does: one ES module, resolved with the export conditions of workerd.
  await build({
    entryPoints: [join(root, "worker.js")],
    outfile: join(root, "bundle.js"),
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2024",
    mainFields: ["module", "main"],
    conditions: ["workerd", "worker", "browser"],
    // As wrangler: `node:*` is left to the runtime. This package imports none (no Node APIs in src/); better-auth
    // does (`node:crypto` under the workerd condition); `/better-auth` is among the subpaths loaded below.
    external: ["node:*"],
    logLevel: "error",
  });

  miniflare = new Miniflare({
    workers: [
      {
        config: {
          name: "smoke",
          compatibilityDate: "2026-12-01",
          manifest: {
            mainModule: "bundle.js",
            modules: { "bundle.js": { type: "esm", contents: readFileSync(join(root, "bundle.js"), "utf8") } },
          },
        },
      },
    ],
  });

  const response = await miniflare.dispatchFetch("http://localhost/");
  const actual = await response.json();

  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`workerd: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }

  const send = async (path, cookie) => {
    const answer = await miniflare.dispatchFetch(`http://localhost${path}`, {
      headers: { accept: "text/html", ...(cookie !== undefined && { cookie }) },
      signal: AbortSignal.timeout(10_000),
    });

    return { status: answer.status, text: await answer.text(), cookies: answer.headers.getSetCookie() };
  };

  // A request that joins the rotation of one that has ended still gets its session: from that rotation when
  // `waitUntil` kept it alive, else from its own once the first is given up.
  for (const [query, wanted] of [
    ["", 1],
    ["?no-context", 2],
  ]) {
    const cookie = (await send("/session")).cookies.map((line) => line.split(";")[0]).join("; ");

    rotations = 0;
    await send(`/leave${query}`, cookie);
    const joined = await send(`/session${query}`, cookie);

    if (joined.status !== 200 || !joined.text.startsWith("token-") || rotations !== wanted) {
      throw new Error(
        `workerd: joining a rotation${query}: expected 200 after ${wanted}, got ${joined.status} after ${rotations}: ${joined.text}`,
      );
    }
  }

  console.log(
    `smoke-workerd: ${subpaths.length} subpaths load; login, callback, unbound request, rotation and ILP work on workerd`,
  );
} finally {
  await miniflare?.dispose();
  authServer.close();
  rmSync(root, { recursive: true, force: true });
}
