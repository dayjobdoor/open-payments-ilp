// oxlint-disable anti-slop/no-unknown-parameters, anti-slop/no-unsafe-dictionary-type -- Tests send arbitrary, including malformed, request bodies by design.
/** Grant request members added by Open Payments spec v1.4 (`cardAuthorization`) and v1.5 (`client.display`). */
import * as Effect from "effect/Effect";
import { describe, expect, it } from "vite-plus/test";
import {
  createServerHarness,
  errorOf,
  grantBody,
  interact,
  json,
  jsonBody,
  outgoing,
  startGrant,
  WALLET,
} from "./support";

const display = {
  name: "Web Monetization",
  uri: "https://client.test",
  logo_uri: "data:image/png;base64,iVBORw0KGgo=",
};

describe("client.display", () => {
  it("is accepted on a wallet address client, then dropped: the stored grant names the wallet address only", async () => {
    const h = await createServerHarness();

    const pending = await startGrant(
      h,
      grantBody([outgoing], { client: { walletAddress: WALLET, display }, interact }),
    );
    const stored = await Effect.runPromise(h.store.findGrant("interactId", pending.interactId));

    expect(stored?.client).toBe(WALLET);
    expect(JSON.stringify(stored)).not.toContain(display.name);
  });

  it.each([
    ["an unknown member", { ...display, color: "red" }],
    ["a relative uri", { uri: "/home" }],
    ["a name that is not a string", { name: 1 }],
    ["a non-object", "Web Monetization"],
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
