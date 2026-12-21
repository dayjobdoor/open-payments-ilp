/** Two visits of the owner's browser to `/finish` race: the one that loses must not undo what the other led to. */
import * as Effect from "effect/Effect";
import { describe, expect, it } from "vite-plus/test";
import { memoryGnapStore, type GnapStore } from "../../src/gnap/server/index";
import {
  browserFinish,
  browserStart,
  continueWith,
  createServerHarness,
  errorOf,
  idp,
  jsonBody,
  SEED,
  seedGrant,
  startGrant,
  type Pending,
  type ServerHarness,
} from "./support";

/** Runs `beforeFirstWrite` once, between the moment a write of `state` is computed and the moment it is stored. */
const racingStore = (inner: GnapStore, state: string, beforeFirstWrite: () => Promise<void>): GnapStore => {
  let fired = false;

  return {
    ...inner,
    updateGrant: (id, version, patch) => {
      if (fired || patch.state !== state) return inner.updateGrant(id, version, patch);

      fired = true;

      return Effect.flatMap(Effect.promise(beforeFirstWrite), () => inner.updateGrant(id, version, patch));
    },
  };
};

describe("a visit to /finish races with another request", () => {
  it.each(["accept", "reject"])("leaves a grant revoked meanwhile alone (%s)", async (choice) => {
    const store = memoryGnapStore();

    const revoke = async () => {
      const grant = await Effect.runPromise(store.findGrant("interactId", SEED.interactId));

      await Effect.runPromise(store.updateGrant(SEED.id, grant?.version ?? -1, { state: "REVOKED" }));
    };

    const harness = await createServerHarness({
      unvalidated: true,
      store: racingStore(store, choice === "accept" ? "APPROVED" : "REJECTED", revoke),
    });

    const { pending } = await seedGrant(harness);
    const { cookie } = await browserStart(harness, pending);

    await idp(harness, pending, choice);

    const back = new URL((await browserFinish(harness, pending, cookie)).headers.get("location") ?? "");

    expect(back.searchParams.get("result")).toBe("unknown_interaction");
    expect(back.searchParams.get("interact_ref")).toBeNull();
    // Created, bound, decided, revoked: the finish wrote nothing.
    expect(await Effect.runPromise(store.findGrant("id", SEED.id))).toMatchObject({ state: "REVOKED", version: 3 });
  });
  it("the loser does not move a grant the client has collected back to APPROVED, so its interact_ref stays single-use", async () => {
    let harness: ServerHarness | undefined;
    let pending: Pending | undefined;
    let cookie = "";
    let interactRef = "";
    let collected: Response | undefined;

    const store = racingStore(memoryGnapStore(), "APPROVED", async () => {
      if (harness === undefined || pending === undefined) throw new Error("race fired before the grant was started");

      // While this visit's move to APPROVED is on its way, another visit makes it and the client collects the tokens.
      const other = await browserFinish(harness, pending, cookie);

      interactRef = new URL(other.headers.get("location") ?? "").searchParams.get("interact_ref") ?? "";
      harness.clock.advance(60);
      collected = await continueWith(harness, pending, { interact_ref: interactRef });
    });

    harness = await createServerHarness({ unvalidated: true, store });
    pending = await startGrant(harness);
    cookie = (await browserStart(harness, pending)).cookie;

    expect((await idp(harness, pending, "accept")).status).toBe(202);

    const loser = await browserFinish(harness, pending, cookie);

    expect(collected?.status).toBe(200);
    expect(await jsonBody<{ access_token: unknown }>(collected ?? new Response("{}"))).toHaveProperty("access_token");
    expect(loser.status).toBe(302);
    expect((await Effect.runPromise(harness.store.findGrant("interactId", pending.interactId)))?.state).toBe(
      "FINALIZED",
    );

    harness.clock.advance(60);

    const again = await continueWith(harness, pending, { interact_ref: interactRef });

    expect(again.status).toBe(401);
    expect(await errorOf(again)).toMatchObject({ code: "request_denied" });
  });
});
