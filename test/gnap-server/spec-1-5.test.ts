// oxlint-disable anti-slop/no-unknown-parameters, anti-slop/no-unsafe-dictionary-type -- Tests send arbitrary, including malformed, request bodies by design.
/** Grant request members added by Open Payments spec v1.4 (`cardAuthorization`) and v1.5 (`client.display`). */
import * as Effect from "effect/Effect";
import { describe, expect, it } from "vite-plus/test";
import {
  browserStart,
  createServerHarness,
  errorOf,
  grantBody,
  IDP_SECRET,
  incoming,
  interact,
  json,
  jsonBody,
  legacyStore,
  outgoing,
  startGrant,
  WALLET,
  withToken,
  type HarnessOptions,
  type Pending,
  type ServerHarness,
} from "./support";

const display = {
  name: "Web Monetization",
  uri: "https://client.test/about",
  logo_uri: "https://client.test/logo.png",
};

const walletDocument = {
  id: WALLET,
  publicName: "Alice's Shop",
  assetCode: "USD",
  assetScale: 2,
  authServer: "https://as.test/gnap",
  resourceServer: "https://wallet.test",
};

/** A harness whose client wallet address document is `document` (a `Response` as is), counting its fetches. */
const walletHarness = async (document: unknown, options: HarnessOptions = {}) => {
  const fetched: string[] = [];

  const h = await createServerHarness({
    walletDocument: () => {
      fetched.push(WALLET);

      return document instanceof Response ? document : Response.json(document);
    },
    ...options,
  });

  return { h, fetched };
};

/** What the owner is told about the client: the consent redirect, `interact.redirect`'s query and the back channel. */
const shown = async (h: ServerHarness, pending: Pending) => {
  const tampered = new URL(pending.interactUrl);

  tampered.searchParams.set("clientName", "Evil");
  tampered.searchParams.set("clientUri", "https://evil.test");
  const { location } = await browserStart(h, { ...pending, interactUrl: tampered.toString() });
  const consent = new URL(location).searchParams;
  const advertised = new URL(pending.interactUrl).searchParams;

  const idp = await jsonBody<{ clientName?: string; clientUri?: string; clientDisplayUri?: string }>(
    await h.call(
      new Request(`${h.baseUrl}/grant/${pending.interactId}/${pending.nonce}`, {
        headers: { "x-idp-secret": IDP_SECRET },
      }),
    ),
  );

  return {
    consent: {
      clientName: consent.get("clientName"),
      clientUri: consent.get("clientUri"),
      clientDisplayUri: consent.get("clientDisplayUri"),
    },
    advertised: { clientName: advertised.get("clientName"), clientUri: advertised.get("clientUri") },
    idp: { clientName: idp.clientName, clientUri: idp.clientUri, clientDisplayUri: idp.clientDisplayUri },
  };
};

/** `clientUri` is always the wallet address; the client's own `display.uri` travels apart, as `clientDisplayUri`. */
const everywhere = (clientName: string, clientUri: string, clientDisplayUri?: string) => ({
  consent: { clientName, clientUri, clientDisplayUri: clientDisplayUri ?? null },
  advertised: { clientName, clientUri },
  idp: { clientName, clientUri, clientDisplayUri },
});

describe("what the owner is told about the client", () => {
  it("is client.display when the request carried it (spec v1.5: display wins over publicName)", async () => {
    const { h } = await walletHarness(walletDocument);
    const pending = await startGrant(
      h,
      grantBody([outgoing], { client: { walletAddress: WALLET, display }, interact }),
    );

    expect(await shown(h, pending)).toEqual(everywhere(display.name, WALLET, display.uri));
  });

  it("is the publicName of the wallet address document without display (Rafiki's client service)", async () => {
    const { h, fetched } = await walletHarness(walletDocument);
    const pending = await startGrant(h);

    expect(await shown(h, pending)).toEqual(everywhere(walletDocument.publicName, WALLET));
    expect(fetched).toEqual([WALLET]);
  });

  it("takes the display name without fetching, and the wallet address without display.uri", async () => {
    const { h, fetched } = await walletHarness(walletDocument);
    const pending = await startGrant(
      h,
      grantBody([outgoing], { client: { walletAddress: WALLET, display: { name: display.name } }, interact }),
    );

    expect(await shown(h, pending)).toEqual(everywhere(display.name, WALLET));
    expect(fetched).toEqual([]);
  });

  it.each<[string, unknown]>([
    ["has no publicName", { ...walletDocument, publicName: undefined }],
    ["is not a wallet address document", { publicName: "Alice" }],
    ["answers 404", new Response("gone", { status: 404 })],
    ["redirects", new Response(null, { status: 302, headers: { location: "https://wallet.test/elsewhere" } })],
    ["is over 64 KiB", Response.json({ ...walletDocument, padding: "x".repeat(70 * 1024) })],
    ["has an over-long publicName", { ...walletDocument, publicName: "A".repeat(201) }],
  ])("falls back to the wallet address host when the document %s, and still grants", async (_name, document) => {
    const { h } = await walletHarness(document);
    const pending = await startGrant(h);

    expect(await shown(h, pending)).toEqual(everywhere("wallet.test", WALLET));
  });

  it.each(["", "   "])("falls through an empty display.name (%j) to publicName, then the host", async (name) => {
    const named = await walletHarness(walletDocument);
    const body = grantBody([outgoing], { client: { walletAddress: WALLET, display: { name } }, interact });

    expect(await shown(named.h, await startGrant(named.h, body))).toEqual(
      everywhere(walletDocument.publicName, WALLET),
    );

    const anonymous = await walletHarness({ ...walletDocument, publicName: " " });

    expect(await shown(anonymous.h, await startGrant(anonymous.h, body))).toEqual(everywhere("wallet.test", WALLET));
  });

  it("is today's host name on a store that does not keep the display, whatever the request said", async () => {
    const { h } = await walletHarness(walletDocument, { store: legacyStore() });
    const pending = await startGrant(
      h,
      grantBody([outgoing], { client: { walletAddress: WALLET, display }, interact }),
    );

    expect(await shown(h, pending)).toEqual(everywhere("wallet.test", WALLET));
  });

  it("is never fetched for a grant without interaction", async () => {
    const { h, fetched } = await walletHarness(walletDocument);
    const response = await h.signedCall(h.baseUrl, json("POST", grantBody([incoming])));

    expect(response.status).toBe(200);
    expect(fetched).toEqual([]);
  });

  it("is settled when a modification makes a grant without interaction interactive", async () => {
    const { h, fetched } = await walletHarness(walletDocument);
    const created = await jsonBody<{ continue: { uri: string; access_token: { value: string } } }>(
      await h.signedCall(h.baseUrl, json("POST", grantBody([incoming]))),
    );

    const modified = await h.signedCall(
      created.continue.uri,
      withToken(json("PATCH", { access_token: { access: [outgoing] }, interact }), created.continue.access_token.value),
    );
    const { interact: started } = await jsonBody<{ interact: { redirect: string } }>(modified);
    const [interactId = "", nonce = ""] = new URL(started.redirect).pathname.split("/").slice(-2);
    const pending = { interactUrl: started.redirect, interactId, nonce, continueUri: "", continueToken: "" };

    expect(await shown(h, pending)).toEqual(everywhere(walletDocument.publicName, WALLET));
    expect(fetched).toEqual([WALLET]);
  });

  it("is kept on the stored grant", async () => {
    const { h } = await walletHarness(walletDocument);
    const pending = await startGrant(
      h,
      grantBody([outgoing], { client: { walletAddress: WALLET, display }, interact }),
    );
    const stored = await Effect.runPromise(h.store.findGrant("interactId", pending.interactId));

    expect(stored?.clientDisplay).toEqual({ name: display.name, displayUri: display.uri });
  });
});

describe("client.display", () => {
  it.each([
    ["an https logo_uri", display.logo_uri],
    ["a data:image logo_uri (spec-valid, only checked)", "data:image/png;base64,iVBORw0KGgo="],
  ])("accepts %s", async (_name, logo_uri) => {
    const h = await createServerHarness();

    const pending = await startGrant(
      h,
      grantBody([outgoing], { client: { walletAddress: WALLET, display: { ...display, logo_uri } }, interact }),
    );

    expect(pending.interactId).not.toBe("");
  });
  it.each([
    ["an unknown member", { ...display, color: "red" }],
    ["a relative uri", { uri: "/home" }],
    ["a name that is not a string", { name: 1 }],
    ["a non-object", "Web Monetization"],
    ["an http uri", { uri: "http://client.test" }],
    ["a uri with userinfo", { uri: "https://bank.example@evil.example/" }],
    ["a data: logo_uri that is not an image", { logo_uri: "data:text/html,<script>alert(1)</script>" }],
    ["a javascript: logo_uri", { logo_uri: "javascript:alert(1)" }],
    ["a name over 200 characters", { name: "A".repeat(201) }],
    ["a uri over 2048 characters", { uri: `https://client.test/${"a".repeat(2048)}` }],
  ])("is refused with %s", async (_name, bad) => {
    const h = await createServerHarness();

    const response = await h.signedCall(
      h.baseUrl,
      json("POST", grantBody([outgoing], { client: { walletAddress: WALLET, display: bad }, interact })),
    );

    expect(await errorOf(response)).toMatchObject({
      status: 400,
      code: "invalid_request",
      description: "Invalid client field",
    });
  });
});

describe("cardAuthorization on an outgoing-payment access item", () => {
  const card = {
    tlvData: "9F26089F27019F1002",
    pinBlock: "23e412341234",
    pwk: { key: "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4", kvc: "A3F1C2", iv: "00000000000000000000000000000000" },
    requestId: "018f8d2e-3c1a-7b6e-9f0a-2c4d6e8f0a1b",
  };

  it("is accepted and kept on the access token without the PIN block and its key", async () => {
    const h = await createServerHarness({ policy: { requiresInteraction: () => false } });
    const stored = { ...outgoing, cardAuthorization: { tlvData: card.tlvData, requestId: card.requestId } };

    const response = await h.signedCall(h.baseUrl, json("POST", grantBody([{ ...outgoing, cardAuthorization: card }])));
    const body = await jsonBody<{ access_token: { value: string; access: unknown[] } }>(response);

    expect(body.access_token.access).toEqual([stored]);
    expect(await Effect.runPromise(h.server.introspectToken(body.access_token.value, [outgoing]))).toMatchObject({
      active: true,
      access: [stored],
    });
  });

  it.each([
    ["a pinBlock without pwk", { tlvData: card.tlvData, pinBlock: card.pinBlock, requestId: card.requestId }],
    ["no requestId", { tlvData: card.tlvData }],
    ["an unknown member", { ...card, pan: "4111111111111111" }],
  ])("is refused with %s", async (_name, bad) => {
    const h = await createServerHarness();

    const response = await h.signedCall(
      h.baseUrl,
      json("POST", grantBody([{ ...outgoing, cardAuthorization: bad }], { interact })),
    );

    expect(await errorOf(response)).toMatchObject({
      status: 400,
      code: "invalid_request",
      description: "invalid access item",
    });
  });
});
