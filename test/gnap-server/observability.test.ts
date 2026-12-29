/** What operators can observe about failures, and that waiting on a peer ends when the request is interrupted. */
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import { describe, expect, it } from "vite-plus/test";
import { HttpSignatureError, signRequest } from "../../src/http-signatures/index";
import { fetchClientKeys, memoryGnapStore, type GnapServerConfig } from "../../src/gnap/server/index";
import { traced } from "../support/tracing";
import {
  BASE_URL,
  SEED,
  WALLET,
  clientJwk,
  createClientKey,
  createServerHarness,
  errorOf,
  grantBody,
  idp,
  incoming,
  json,
  seedGrant,
  startGrant,
  walletFetch,
  legacyStore,
  type ServerHarness,
} from "./support";

type OnError = NonNullable<GnapServerConfig["onError"]>;

/** A hook that records the causes it is called with. */
const recorder = () => {
  const causes: Array<Cause.Cause<never>> = [];

  const onError: OnError = (cause) =>
    Effect.sync(() => {
      causes.push(cause);
    });

  return { causes, onError };
};

/** A store whose every write fails like a database outage would: as a defect. */
const brokenStore = () => ({
  ...memoryGnapStore(),
  createGrant: () => Effect.die(new Error("database is down: INSERT … VALUES ('secret-param')")),
});

const signedGrantRequest = async (h: ServerHarness) =>
  Effect.runPromise(
    signRequest(new Request(h.baseUrl, json("POST", grantBody([incoming]))), h.clientKey.signingKey, {
      created: h.clock.now(),
    }),
  );

describe("onError", () => {
  it("is told the cause of a defect that is answered as a 500, and the client learns nothing of it", async () => {
    const { causes, onError } = recorder();
    const h = await createServerHarness({ unvalidated: true, store: brokenStore(), onError });

    const response = await Effect.runPromise(h.server.route(await signedGrantRequest(h)));

    expect(response.status).toBe(500);
    expect(await response.text()).not.toContain("database");
    expect(causes).toHaveLength(1);

    const [cause] = causes;

    expect(cause && Cause.squash(cause)).toMatchObject({ message: expect.stringContaining("down") });
  });

  it("is not told about a 501: a client asking for what the store cannot do is no failure of the host", async () => {
    const { causes, onError } = recorder();
    const h = await createServerHarness({ unvalidated: true, store: legacyStore(), onError });
    const several = { access_token: [{ access: [incoming], label: "a" }] };
    const response = await h.signedCall(h.baseUrl, json("POST", { ...grantBody([incoming]), ...several }));

    expect(response.status).toBe(501);
    expect(causes).toEqual([]);
  });

  it("is told about a 500 the server answers itself: the optimistic lock is lost three times", async () => {
    const { causes, onError } = recorder();
    const store = { ...memoryGnapStore(), updateGrant: () => Effect.succeed(false) };
    const h = await createServerHarness({ unvalidated: true, store, onError });
    const pending = await startGrant(h);

    const response = await idp(h, pending, "accept");

    expect(await errorOf(response)).toMatchObject({ status: 500, code: "request_denied" });
    expect(causes).toHaveLength(1);
    expect(Cause.squash(causes[0] as Cause.Cause<never>)).toMatchObject({ _tag: "GnapRouteError", status: 500 });
  });

  it.each([
    ["is sent back to the client", {}, 302, "result=request_denied"],
    ["gets a 500, as the client polls", { finishUri: null, clientNonce: null }, 500, undefined],
  ])("is told about a grant without a consent URL when the browser %s", async (_name, finish, status, location) => {
    const { causes, onError } = recorder();
    const h = await createServerHarness({ unvalidated: true, without: ["interaction"], onError });

    await seedGrant(h, finish);
    const response = await h.call(
      new Request(`${h.baseUrl}/interact/${SEED.interactId}/${SEED.nonce}`, { redirect: "manual" }),
    );

    expect(response.status).toBe(status);
    expect(response.headers.get("location") ?? "").toContain(location ?? "");
    expect(causes.map(Cause.squash)).toMatchObject([
      { _tag: "GnapRouteError", status: 500, description: expect.stringContaining("consent URL") },
    ]);
  });

  it("treats a request body that cannot be read as a 400 of the client, not a crash", async () => {
    const { causes, onError } = recorder();
    const h = await createServerHarness({ unvalidated: true, onError });
    const body = new ReadableStream<Uint8Array>({
      start: (controller) => controller.error(new Error("socket hang up")),
    });

    const response = await Effect.runPromise(
      h.server.route(
        new Request(h.baseUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body,
          duplex: "half",
        } as RequestInit),
      ),
    );

    expect(await errorOf(response)).toMatchObject({ status: 400, code: "invalid_request" });
    expect(causes).toEqual([]);
  });

  it("is not told about failures the server answers on purpose", async () => {
    const { causes, onError } = recorder();

    const h = await createServerHarness({
      unvalidated: true,
      onError,
      resolveClientKeys: () => Effect.fail(new HttpSignatureError({ reason: "unknown-key", message: "no keys" })),
    });

    expect((await h.call(new Request(`${BASE_URL}/no-such-route`))).status).toBe(404);
    expect(await errorOf(await h.signedCall(h.baseUrl, json("POST", grantBody([incoming]))))).toMatchObject({
      status: 400,
    });
    expect(causes).toEqual([]);
  });

  const misbehaving: ReadonlyArray<readonly [string, OnError]> = [
    ["dies", () => Effect.die(new Error("hook died"))],
    [
      "throws",
      () => {
        throw new Error("hook threw");
      },
    ],
  ];

  it.each(misbehaving)("never changes the response when the hook %s", async (_how, onError) => {
    const h = await createServerHarness({ unvalidated: true, store: brokenStore(), onError });
    const response = await Effect.runPromise(h.server.route(await signedGrantRequest(h)));

    expect(await errorOf(response)).toMatchObject({ status: 500, code: "request_denied" });
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  it("is optional: a defect is still a 500 without it", async () => {
    const h = await createServerHarness({ unvalidated: true, store: brokenStore() });
    const response = await Effect.runPromise(h.server.route(await signedGrantRequest(h)));

    expect(response.status).toBe(500);
  });
});

describe("the default key fetch's failures", () => {
  const failureOf = (fetchImpl: typeof globalThis.fetch) =>
    Effect.runPromise(Effect.flip(fetchClientKeys(fetchImpl)(WALLET)));

  it("are unknown-key errors whose cause says what went wrong", async () => {
    const key = await createClientKey();
    const timeout = new DOMException("The operation timed out", "TimeoutError");

    const failures = await Promise.all([
      failureOf(() => Promise.reject(timeout)),
      failureOf(async () => new Response("down", { status: 503 })),
      failureOf(async () => new Response(null, { status: 302, headers: { location: "https://elsewhere.test/" } })),
      failureOf(async () => Response.json({ keys: [clientJwk(key)], padding: "x".repeat(70_000) })),
      failureOf(async () => Response.json({ not: "a key set" })),
    ]);

    for (const failure of failures) {
      expect(failure).toBeInstanceOf(HttpSignatureError);
      expect(failure.reason).toBe("unknown-key");
    }

    expect(failures[0]?.cause).toBe(timeout);
    const causes = failures.map((failure) => failure.cause);

    expect(causes.every((cause) => cause instanceof Error)).toBe(true);
    expect(new Set(causes.map((cause) => (cause instanceof Error ? cause.message : ""))).size).toBe(5);
  });

  it("have no cause when the wallet address is refused before any request", async () => {
    const failure = await Effect.runPromise(Effect.flip(fetchClientKeys(walletFetch([]))("http://wallet.test/alice")));

    expect(failure.cause).toBeUndefined();
  });
});

describe("interrupting a request", () => {
  /** Resolves once `trigger` has been called. */
  const latch = () => {
    let trigger: () => void = () => undefined;
    const reached = new Promise<void>((resolve) => (trigger = resolve));

    return { reached, trigger };
  };

  it("aborts a stalled key fetch", async () => {
    const fetching = latch();
    let signal: AbortSignal | null | undefined;

    const fetchImpl: typeof globalThis.fetch = (_input, init) => {
      signal = init?.signal;
      fetching.trigger();

      return new Promise<Response>((_resolve, reject) =>
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true }),
      );
    };

    const h = await createServerHarness({ unvalidated: true, fetch: fetchImpl });
    const fiber = Effect.runFork(h.server.route(await signedGrantRequest(h)));

    await fetching.reached;
    expect(signal?.aborted).toBe(false);

    await Effect.runPromise(Fiber.interrupt(fiber));

    expect(signal?.aborted).toBe(true);
  });

  it("cancels the stream of a stalled request body", async () => {
    const reading = latch();
    let cancelled = false;

    const body = new ReadableStream<Uint8Array>({
      pull: () => {
        reading.trigger();

        return new Promise<void>(() => undefined);
      },
      cancel: () => {
        cancelled = true;
      },
    });

    const h = await createServerHarness({ unvalidated: true });

    // `duplex` is required for a streaming body but missing from the DOM `RequestInit` type.
    const init: RequestInit & { duplex: "half" } = {
      method: "POST",
      body,
      duplex: "half",
      headers: { "content-type": "application/json" },
    };

    const fiber = Effect.runFork(h.server.route(new Request(h.baseUrl, init)));

    await reading.reached;
    expect(cancelled).toBe(false);

    await Effect.runPromise(Fiber.interrupt(fiber));

    expect(cancelled).toBe(true);
  });
});

describe("tracing", () => {
  it("opens one server span per request, named by the route template and never by the path or an unknown method", async () => {
    const h = await createServerHarness({ unvalidated: true });
    const basePath = new URL(h.baseUrl).pathname.replace(/\/+$/, "");

    const matched = await traced(
      h.server.route(new Request(`${h.baseUrl}/continue/some-grant-id`, { method: "DELETE" })),
    );
    const unmatched = await traced(h.server.route(new Request(`${h.baseUrl}/continue/x`, { method: "BREW" })));

    expect(matched.spans).toEqual([
      {
        name: `gnap DELETE ${basePath}/continue/:id`,
        kind: "server",
        attributes: new Map<string, unknown>([
          ["http.request.method", "DELETE"],
          ["http.route", `${basePath}/continue/:id`],
          ["http.response.status_code", 401],
        ]),
      },
    ]);
    expect(unmatched.spans).toEqual([
      { name: "gnap request", kind: "server", attributes: new Map([["http.response.status_code", 404]]) },
    ]);
  });
});
