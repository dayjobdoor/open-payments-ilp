/** What the consent page may read about an interaction (`getInteraction`): only for the id and nonce of a live one. */
import * as Effect from "effect/Effect";
import { describe, expect, it } from "vite-plus/test";
import { SEED, createServerHarness, seedGrant, type ServerHarness } from "./support";

const details = (h: ServerHarness, nonce: string = SEED.nonce) =>
  Effect.runPromise(Effect.result(h.server.getInteraction({ interactId: SEED.interactId, nonce })));

describe("getInteraction", () => {
  it.each([
    ["ACCEPTED", "APPROVED"],
    ["DENIED", "DENIED"],
  ] as const)("shows a grant the owner left %s as %s", async (state, shown) => {
    const h = await createServerHarness({ unvalidated: true });

    await seedGrant(h, { state });

    expect(await details(h)).toMatchObject({ _tag: "Success", success: { state: shown } });
  });

  it("shows what the owner decides on", async () => {
    const h = await createServerHarness({ unvalidated: true });
    const { grant } = await seedGrant(h, { state: "PENDING" });
    const shown = await details(h);

    expect(shown).toMatchObject({
      _tag: "Success",
      success: { grantId: grant.id, state: "PENDING", finish: true, client: grant.client, access: grant.access },
    });
  });

  it("reports finish: false for a client that polls", async () => {
    const h = await createServerHarness({ unvalidated: true });

    await seedGrant(h, { state: "PENDING", finishUri: null, clientNonce: null });

    expect(await details(h)).toMatchObject({ _tag: "Success", success: { state: "PENDING", finish: false } });
  });

  it.each<[string, Parameters<typeof seedGrant>[1]]>([
    ["a finish URI without the client's nonce", { clientNonce: null }],
    ["no interact_ref", { interactRef: null }],
    ["no expiry", { interactExpiresAt: null }],
  ])("answers 404 unknown_interaction for a stored row with %s", async (_, broken) => {
    const h = await createServerHarness({ unvalidated: true });

    await seedGrant(h, { state: "PENDING", ...broken });

    expect(await details(h)).toMatchObject({ _tag: "Failure", failure: { status: 404, code: "unknown_interaction" } });
  });

  it.each([
    ["another nonce", "PENDING", "another-nonce"],
    ["a revoked grant", "REVOKED", SEED.nonce],
  ] as const)("answers 404 unknown_interaction for %s", async (_name, state, nonce) => {
    const h = await createServerHarness({ unvalidated: true });

    await seedGrant(h, { state });

    expect(await details(h, nonce)).toMatchObject({
      _tag: "Failure",
      failure: { status: 404, code: "unknown_interaction" },
    });
  });
});

describe("the identity provider's back channel", () => {
  it("is off for an empty idpSecret: an empty x-idp-secret decides nothing and reads nothing", async () => {
    const h = await createServerHarness({ unvalidated: true, idpSecret: "" });
    const { pending } = await seedGrant(h, { state: "PENDING" });
    const url = `${h.baseUrl}/grant/${pending.interactId}/${pending.nonce}`;
    const headers = { "x-idp-secret": "" };

    for (const request of [
      new Request(url, { headers }),
      new Request(`${url}/accept`, { method: "POST", headers }),
      new Request(`${url}/accept`, { method: "POST" }),
    ]) {
      expect((await h.call(request)).status).toBe(404);
    }

    expect(await Effect.runPromise(h.store.findGrant("id", SEED.id))).toMatchObject({ state: "PENDING" });
  });
});
