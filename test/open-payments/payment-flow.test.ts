import * as Effect from "effect/Effect";
import { describe, expect, it } from "vite-plus/test";
import {
  finishPayment,
  OpenPaymentsError,
  payWithGrant,
  startPayment,
  type PendingPayment,
} from "../../src/open-payments/index";
import * as plain from "../../src/plain/open-payments";
import { BASE_URL, WALLET } from "../gnap-server/support";
import { createPaymentNetwork, QUOTE_LIFETIME_SECONDS, RS, usd } from "./flow-support";

const ALICE = "https://wallet.test/alice";

const BOB = "https://wallet.test/bob";

const FINISH = "https://shop.test/finish";

const run = <A>(effect: Effect.Effect<A, OpenPaymentsError>): Promise<A> => Effect.runPromise(effect);

const fail = (effect: Effect.Effect<unknown, OpenPaymentsError>): Promise<OpenPaymentsError> =>
  Effect.runPromise(Effect.flip(effect));

const count = (requests: ReadonlyArray<string>, request: string): number =>
  requests.filter((entry) => entry === request).length;

/** The `DELETE`s the authorisation server received: grant cancellations are `DELETE <AS>/continue/<id>`. */
const deletes = (requests: ReadonlyArray<string>): ReadonlyArray<string> =>
  requests.filter((entry) => entry.startsWith("DELETE "));

const CANCEL = new RegExp(`^DELETE ${BASE_URL}/continue/[^/]+$`);

describe("payment flow", () => {
  it("start, consent and finish create the outgoing payment; the pending payment survives JSON", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);

    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { receiveAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    const stored: PendingPayment = JSON.parse(JSON.stringify(pending));
    const back = await network.consent(redirect);

    const { payment, accessToken } = await run(finishPayment(network.client, { pending: stored, ...back }));

    expect(payment).toMatchObject({
      walletAddress: ALICE,
      quoteId: pending.quoteId,
      receiver: pending.incomingPayment,
      debitAmount: usd("500"),
    });
    expect(pending.grantEndpoint).toBe(BASE_URL);
    // A `receiveAmount` is what the receiver's incoming payment asks for.
    expect(network.incoming.get(pending.incomingPayment)).toMatchObject({ incomingAmount: usd("500") });
    // Without `limits` the grant is limited to the quote's debit amount.
    expect(accessToken.access).toContainEqual(
      expect.objectContaining({ type: "outgoing-payment", identifier: ALICE, limits: { debitAmount: usd("500") } }),
    );
    expect(count(network.requests, `POST ${RS}/incoming-payments`)).toBe(1);
  });

  it("refuses a finish whose hash does not match, without continuing the grant", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);

    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    // A `debitAmount` leaves the incoming payment open.
    expect(network.incoming.get(pending.incomingPayment)).not.toHaveProperty("incomingAmount");
    const { interactRef } = await network.consent(redirect);

    const error = await fail(finishPayment(network.client, { pending, interactRef, hash: "forged" }));

    expect(error.reason).toBe("interaction-hash-mismatch");
    expect(count(network.requests, `POST ${pending.continueUri}`)).toBe(0);
  });

  it.each<[string, (pending: PendingPayment) => unknown]>([
    ["another version", (pending) => ({ ...pending, v: 2 })],
    ["no version, as stored before it had one", (pending) => ({ ...pending, v: undefined })],
    ["a mistyped continue token", (pending) => ({ ...pending, continueToken: 42 })],
    ["an amount without debitAmount or receiveAmount", (pending) => ({ ...pending, amount: {} })],
    ["no object at all", () => null],
  ])("refuses a stored pending payment with %s as invalid-pending, without continuing the grant", async (_, tamper) => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    const back = await network.consent(redirect);
    const stored = JSON.parse(JSON.stringify(tamper(pending)));

    const error = await fail(finishPayment(network.client, { pending: stored, ...back }));

    expect(error.reason).toBe("invalid-pending");
    expect(count(network.requests, `POST ${pending.continueUri}`)).toBe(0);
  });

  it("revokes an outgoing-payment grant the authorisation server issued without interaction, then fails", async () => {
    const network = await createPaymentNetwork([ALICE, BOB], { requiresInteraction: () => false });

    const error = await fail(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );

    expect(error.reason).toBe("grant-not-approved");
    expect(deletes(network.requests)).toEqual([expect.stringMatching(CANCEL)]);
  });

  it("fails with grant-not-approved when the quote grant comes back without an access token", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const client = network.clientWith(async (request) => {
      if (request.url !== BASE_URL || !(await request.clone().text()).includes('"quote"')) {
        return network.fetch(request);
      }
      // A continuation-only answer (no `access_token`), which a grant validates as.
      const { continue: next } = await (await network.fetch(request)).json();

      return Response.json({ continue: next });
    });

    const error = await fail(
      startPayment(client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );

    expect(error.reason).toBe("grant-not-approved");
    expect(count(network.requests, `POST ${RS}/quotes`)).toBe(0);
  });

  it("fails with grant-not-approved when continuing the grant returns no access token", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    const back = await network.consent(redirect);
    const client = network.clientWith(async (request) => {
      if (request.method !== "POST" || request.url !== pending.continueUri) return network.fetch(request);
      // A continuation without `access_token`: the grant is still pending.
      const { continue: next } = await (await network.fetch(request)).json();

      return Response.json({ continue: next });
    });

    const error = await fail(finishPayment(client, { pending, ...back }));

    expect(error.reason).toBe("grant-not-approved");
    expect(count(network.requests, `POST ${RS}/outgoing-payments`)).toBe(0);
  });

  it("refuses the finish of a consent the user rejected, without continuing the grant", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    // `result=grant_rejected` carries neither `interact_ref` nor `hash`.
    const back = await network.consent(redirect, "reject");

    const error = await fail(finishPayment(network.client, { pending, ...back }));

    expect(error.reason).toBe("interaction-hash-mismatch");
    expect(count(network.requests, `POST ${pending.continueUri}`)).toBe(0);
  });

  it("still fails with grant-not-approved when revoking the grant issued without interaction fails", async () => {
    const network = await createPaymentNetwork([ALICE, BOB], { requiresInteraction: () => false });
    const client = network.clientWith(async (request) => {
      return request.method === "DELETE"
        ? Response.json({ error: "invalid_request" }, { status: 400 })
        : network.fetch(request);
    });

    const error = await fail(
      startPayment(client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );

    expect(error.reason).toBe("grant-not-approved");
  });

  it("cancels the grant when the payment fails after the grant was continued", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    const back = await network.consent(redirect);

    const error = await fail(
      finishPayment(network.client, { pending: { ...pending, quoteId: `${RS}/quotes/missing` }, ...back }),
    );

    expect(error.reason).toBe("http");
    expect(count(network.requests, `POST ${pending.continueUri}`)).toBe(1);
    expect(deletes(network.requests)).toEqual([expect.stringMatching(CANCEL)]);
  });

  it("re-quotes at the finish when the stored quote has expired", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);

    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    const back = await network.consent(redirect);

    network.clock.advance(QUOTE_LIFETIME_SECONDS + 1);

    const { payment } = await run(finishPayment(network.client, { pending, ...back, clock: network.clock.now }));

    expect(payment.quoteId).not.toBe(pending.quoteId);
    expect(payment.debitAmount).toEqual(usd("500"));
    expect(count(network.requests, `POST ${RS}/quotes`)).toBe(2);
  });

  it("re-quotes at the finish when the clock answers an Invalid Date, rather than trusting the stored quote", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);

    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    const back = await network.consent(redirect);

    const { payment } = await run(
      finishPayment(network.client, { pending, ...back, clock: () => new Date(Number.NaN) }),
    );

    expect(payment.quoteId).not.toBe(pending.quoteId);
    expect(count(network.requests, `POST ${RS}/quotes`)).toBe(2);
  });

  it("pays twice under a mandate and the resource server refuses a payment beyond its limit", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const limits = { debitAmount: usd("250"), interval: "R/2026-01-01T00:00:00Z/P1M" };

    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("100") },
        finishUri: FINISH,
        limits,
      }),
    );
    const finished = await run(finishPayment(network.client, { pending, ...(await network.consent(redirect)) }));
    const again = { walletAddress: ALICE, accessToken: finished.accessToken.value, receiver: { walletAddress: BOB } };

    const second = await run(payWithGrant(network.client, { ...again, amount: { debitAmount: usd("100") } }));
    const third = await fail(payWithGrant(network.client, { ...again, amount: { debitAmount: usd("100") } }));

    expect(finished.accessToken.access).toContainEqual(expect.objectContaining({ limits }));
    expect(second.grantSpentDebitAmount).toEqual(usd("200"));
    expect(second.receiver).not.toBe(finished.payment.receiver);
    expect(third).toMatchObject({ reason: "http", status: 403, code: "insufficient_grant" });
  });

  it("uses a receiver's existing incoming payment as it is", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const incomingPayment = network.seedIncomingPayment(BOB);

    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { incomingPayment },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    const { payment } = await run(finishPayment(network.client, { pending, ...(await network.consent(redirect)) }));

    expect(payment.receiver).toBe(incomingPayment);
    expect(count(network.requests, `POST ${RS}/incoming-payments`)).toBe(0);
    expect(count(network.requests, `GET ${BOB}`)).toBe(0);
    // The quote grant and the outgoing-payment grant: no incoming-payment grant.
    expect(count(network.requests, `POST ${BASE_URL}`)).toBe(2);
  });

  it("runs from the plain entry with its own client, and refuses a client it did not make", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const client = await plain.createAuthenticatedClient({
      walletAddressUrl: WALLET,
      keyId: network.clientKey.signingKey.keyId,
      privateKey: network.clientKey.signingKey.privateKey,
      fetch: network.fetch,
      clock: network.clock.now,
    });
    const input = {
      walletAddress: ALICE,
      receiver: { walletAddress: BOB },
      amount: { debitAmount: usd("500") },
      finishUri: FINISH,
    };

    const { redirect, pending } = await plain.startPayment(client, input);
    const back = await network.consent(redirect);
    const forged = await plain.finishPayment(client, { pending, ...back, hash: "forged" }).catch((error) => error);
    const stale = await plain
      .finishPayment(client, { pending: JSON.parse(JSON.stringify({ ...pending, v: 2 })), ...back })
      .catch((error) => error);
    const { payment } = await plain.finishPayment(client, { pending, ...back });

    expect(forged).toBeInstanceOf(OpenPaymentsError);
    expect(forged).toMatchObject({ reason: "interaction-hash-mismatch" });
    expect(stale).toMatchObject({ reason: "invalid-pending" });
    expect(payment.debitAmount).toEqual(usd("500"));
    await expect(plain.startPayment({ ...client }, input)).rejects.toThrow(
      new TypeError("Pass a client made by createAuthenticatedClient of this entry"),
    );
  });
});
