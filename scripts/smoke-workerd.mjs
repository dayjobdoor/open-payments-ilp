// Smoke test of the built package on workerd, the Cloudflare Workers runtime (run `vp pack` first):
//   node scripts/smoke-workerd.mjs
//
// Bundles a Worker that imports dist like a consumer would (esbuild, workerd export conditions) and runs it in
// Miniflare without `nodejs_compat`. The Worker imports every public subpath (each module's top level runs on
// workerd), logs in through `/hono` against a GNAP server of `/gnap/server` in the same isolate (signed request, JWKS
// lookup, token, sealed session cookie), checks the callback and a request dispatched without bindings, and
// round-trips an ILP packet through `/plain/ilp`.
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

export default { fetch: async (_request, env) => Response.json(await run(env)) };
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

  console.log(
    `smoke-workerd: ${subpaths.length} subpaths load; login, callback, unbound request and ILP work on workerd`,
  );
} finally {
  await miniflare?.dispose();
  rmSync(root, { recursive: true, force: true });
}
