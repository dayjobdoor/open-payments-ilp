import { inspect } from "node:util";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import { describe, expect, it, vi } from "vite-plus/test";
import {
  createAuthenticatedClient,
  finishPayment,
  OpenPaymentsError,
  PaymentOutcomeUnknownError,
  payWithGrant,
  startPayment,
  type PendingPayment,
  type StartPaymentInput,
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

/** Moves the clock to `seconds` before a quote made at `quotedAt` expires; the consent has moved it already. */
const leaveOnQuote = (
  { clock }: Awaited<ReturnType<typeof createPaymentNetwork>>,
  quotedAt: Date,
  seconds: number,
): void => clock.advance(QUOTE_LIFETIME_SECONDS - seconds - (clock.now().getTime() - quotedAt.getTime()) / 1000);

/** A pending grant answer sending the user to `redirect` instead; any other answer as it is. */
const withRedirect = async (answer: Response, redirect: string): Promise<Response> => {
  const body = await answer.json();

  return Response.json(body.interact ? { ...body, interact: { ...body.interact, redirect } } : body);
};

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

  it.each([
    ["a script", "javascript:alert(1)"],
    ["a document in the URL", "data:text/html,<script>alert(1)</script>"],
    ["plain http on another host", "http://auth.test/interact/1"],
    ["nothing", ""],
  ])("never returns %s as the redirect: it fails with validation and cancels the grant", async (_, unsafe) => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const client = network.clientWith(async (request) => {
      const answer = await network.fetch(request);

      return request.url === BASE_URL ? withRedirect(answer, unsafe) : answer;
    });

    const error = await fail(
      startPayment(client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );

    expect(error.reason).toBe("validation");
    expect(deletes(network.requests)).toEqual([expect.stringMatching(CANCEL)]);
  });

  it("returns a redirect to localhost over http", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const client = network.clientWith(async (request) => {
      const answer = await network.fetch(request);

      return request.url === BASE_URL ? withRedirect(answer, "http://localhost:3006/interact/1") : answer;
    });

    const { redirect } = await run(
      startPayment(client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );

    expect(redirect).toBe("http://localhost:3006/interact/1");
  });

  it("allows http on any host for the redirect and the finish of an authorisation server that is http itself", async () => {
    const network = await createPaymentNetwork([]);
    const next = { uri: "http://auth.local/continue/1", access_token: { value: "continue" } };
    // A development server: the harness speaks https only, so its answers are canned.
    const answers: Readonly<Record<string, object>> = {
      "GET http://wallet.local/alice": {
        id: "http://wallet.local/alice",
        authServer: "http://auth.local/",
        resourceServer: "http://rs.local",
      },
      "POST http://rs.local/quotes": { id: "http://rs.local/quotes/1", debitAmount: usd("500") },
      "POST http://auth.local/": { access_token: { value: "quote" }, continue: next },
      "POST http://auth.local/ interact": {
        interact: { redirect: "http://auth.local/interact/1", finish: "server-nonce" },
        continue: next,
      },
    };
    const client = createAuthenticatedClient({
      walletAddressUrl: WALLET,
      keyId: network.clientKey.signingKey.keyId,
      privateKey: network.clientKey.signingKey.privateKey,
      useHttp: true,
      validateResponses: false,
      fetch: async (input, init) => {
        const request = new Request(input, init);
        const interactive = (await request.clone().text()).includes('"interact"') ? " interact" : "";

        return Response.json(answers[`${request.method} ${request.url}${interactive}`]);
      },
    });

    const { redirect } = await run(
      startPayment(client, {
        walletAddress: "http://wallet.local/alice",
        receiver: { incomingPayment: "http://rs.local/incoming-payments/1" },
        amount: { debitAmount: usd("500") },
        finishUri: "http://shop.local/finish",
      }),
    );

    expect(redirect).toBe("http://auth.local/interact/1");
  });

  it("leaves an application's own scheme in finishUri to the authorisation server", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const sent: string[] = [];
    const client = network.clientWith(async (request) => {
      if (request.url === BASE_URL) sent.push(await request.clone().text());

      return network.fetch(request);
    });

    await Effect.runPromiseExit(
      startPayment(client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: "shop.app:/finish",
      }),
    );

    expect(sent.at(-1)).toContain('"uri":"shop.app:/finish"');
  });

  it.each([
    ["is not absolute", { finishUri: "/finish" }],
    ["has a fragment", { finishUri: `${FINISH}#done` }],
    ["has an empty fragment", { finishUri: `${FINISH}#` }],
  ])("refuses a finishUri that %s before anything is sent", async (_, input) => {
    const network = await createPaymentNetwork([ALICE, BOB]);

    const error = await fail(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        ...input,
      }),
    );

    expect(error.reason).toBe("invalid-request");
    expect(network.requests).toEqual([]);
  });

  it("refuses limits with both amounts before anything is sent", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);

    const error = await fail(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
        // @ts-expect-error -- the type allows one of the two; a caller without types can pass both.
        limits: { debitAmount: usd("500"), receiveAmount: usd("500") },
      }),
    );

    expect(error.reason).toBe("invalid-request");
    expect(network.requests).toEqual([]);
  });

  it("refuses an http finishUri on another host before it creates an incoming payment", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);

    const error = await fail(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: "http://shop.test/finish",
      }),
    );

    expect(error.reason).toBe("invalid-request");
    expect(network.incoming.size).toBe(0);
  });

  it("refuses an http finishUri when the wallet names an authorisation server that is not a URL", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const client = network.clientWith(async (request) => {
      const answer = await network.fetch(request);

      return request.url === ALICE ? Response.json({ ...(await answer.json()), authServer: "not a url" }) : answer;
    });

    const error = await fail(
      startPayment(client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: "http://shop.test/finish",
      }),
    );

    expect(error.reason).toBe("invalid-request");
  });

  it("creates no incoming payment when the sender's authorisation server refuses the quote grant", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const client = network.clientWith(async (request) =>
      request.url === BASE_URL && (await request.clone().text()).includes('"quote"')
        ? Response.json({ error: "request_denied" }, { status: 403 })
        : network.fetch(request),
    );

    const error = await fail(
      startPayment(client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );

    expect(error).toMatchObject({ reason: "http", status: 403 });
    expect(network.incoming.size).toBe(0);
  });

  it("still fails with grant-not-approved when revoking the grant issued without interaction fails", async () => {
    const network = await createPaymentNetwork([ALICE, BOB], { requiresInteraction: () => false });
    const refused: string[] = [];
    const client = network.clientWith(async (request) => {
      if (request.method !== "DELETE") return network.fetch(request);
      refused.push(`DELETE ${request.url}`);

      return Response.json({ error: "invalid_request" }, { status: 400 });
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
    expect(refused).toEqual([expect.stringMatching(CANCEL)]);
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
        clock: network.clock.now,
      }),
    );
    const back = await network.consent(redirect);

    network.clock.advance(QUOTE_LIFETIME_SECONDS + 1);

    const { payment } = await run(finishPayment(network.client, { pending, ...back, clock: network.clock.now }));

    expect(payment.quoteId).not.toBe(pending.quoteId);
    expect(payment.debitAmount).toEqual(usd("500"));
    expect(count(network.requests, `POST ${RS}/quotes`)).toBe(2);
  });

  it("re-quotes at the finish when the stored quote would expire while the payment is on its way", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const quotedAt = network.clock.now();
    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
        clock: network.clock.now,
      }),
    );
    const back = await network.consent(redirect);

    leaveOnQuote(network, quotedAt, 1);

    const slow = network.clientWith((request) => {
      if (request.method === "POST" && request.url === `${RS}/outgoing-payments`) network.clock.advance(2);

      return network.fetch(request);
    });

    const { payment } = await run(finishPayment(slow, { pending, ...back, clock: network.clock.now }));

    expect(payment.debitAmount).toEqual(usd("500"));
    expect(count(network.requests, `POST ${RS}/quotes`)).toBe(2);
  });

  it("pays a stored quote that never expires", async () => {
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
      const response = await network.fetch(request);

      if (request.method !== "GET" || request.url !== pending.quoteId) return response;
      const { expiresAt: _dropped, ...quote } = await response.json();

      return Response.json(quote);
    });

    const { payment } = await run(finishPayment(client, { pending, ...back }));

    expect(payment.quoteId).toBe(pending.quoteId);
  });

  it.each([
    ["ten seconds left: pays it", 10, 1],
    ["nine seconds left: quotes again", 9, 2],
  ])("the stored quote has %s", async (_name, left, quotes) => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const quotedAt = network.clock.now();
    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
        clock: network.clock.now,
      }),
    );
    const back = await network.consent(redirect);

    leaveOnQuote(network, quotedAt, left);
    await run(finishPayment(network.client, { pending, ...back, clock: network.clock.now }));

    expect(count(network.requests, `POST ${RS}/quotes`)).toBe(quotes);
  });

  it("refuses a second finish of the same pending payment: one payment, and the grant lives on", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
        limits: { debitAmount: usd("2000") },
      }),
    );
    const back = await network.consent(redirect);

    await run(finishPayment(network.client, { pending, ...back }));
    const error = await fail(finishPayment(network.client, { pending, ...back }));

    expect(error).toMatchObject({ reason: "http", status: 401 });
    expect(network.outgoing.size).toBe(1);
    expect(deletes(network.requests)).toEqual([]);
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

describe("the wait before the grant is continued (RFC 9635 §3.1)", () => {
  /** A payment whose user comes back at once: `wait` replaces what the authorisation server announced. */
  const quickUser = async (wait: number | undefined) => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const client = network.clientWith(async (request) => {
      const answer = await network.fetch(request);

      if (request.url !== BASE_URL) return answer;
      const body = await answer.json();

      return Response.json({ ...body, continue: { ...body.continue, wait } });
    });

    vi.setSystemTime("2026-01-01T00:00:00Z");
    const { redirect, pending } = await run(
      startPayment(client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
      }),
    );
    const back = await network.consent(redirect);

    vi.setSystemTime("2026-01-01T00:00:02Z");
    const continuations = (): number => count(network.requests, `POST ${pending.continueUri}`);
    /** `[milliseconds slept, continuation requests sent by then]` */
    const slept: Array<readonly [number, number]> = [];
    const nanos = () => BigInt(Date.now()) * 1_000_000n;
    const clock: Clock.Clock = {
      currentTimeMillisUnsafe: () => Date.now(),
      currentTimeMillis: Effect.sync(() => Date.now()),
      currentTimeNanosUnsafe: nanos,
      currentTimeNanos: Effect.sync(nanos),
      monotonicTimeNanosUnsafe: nanos,
      monotonicTimeNanos: Effect.sync(nanos),
      sleep: (duration) => Effect.sync(() => void slept.push([Duration.toMillis(duration), continuations()])),
    };
    const finish = (stored: PendingPayment) =>
      finishPayment(client, { pending: stored, ...back }).pipe(Effect.provideService(Clock.Clock, clock));

    return { pending, finish, slept, continuations };
  };

  it.each([
    ["the five seconds an omitted wait stands for", undefined, 3000],
    ["the wait the server announced", 7, 5000],
  ])("sits out what is left of %s, then pays", async (_, wait, left) => {
    const { pending, finish, slept } = await quickUser(wait);

    const { payment } = await run(finish(JSON.parse(JSON.stringify(pending))));

    expect(payment.debitAmount).toEqual(usd("500"));
    expect(slept[0]).toEqual([left, 0]);
  });

  it("fails with too-early when the wait is longer than a request can take, and pays when called again later", async () => {
    const { pending, finish, continuations } = await quickUser(60);

    const error = await fail(finish(pending));

    expect(error.reason).toBe("too-early");
    expect(continuations()).toBe(0);

    vi.setSystemTime(pending.continueAt!);
    const { payment } = await run(finish(pending));

    expect(payment.debitAmount).toEqual(usd("500"));
  });

  it("measures the wait with the caller's clock on both sides of the redirect", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const at = (time: string) => () => new Date(time);

    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
        clock: at("2040-01-01T00:00:00Z"),
      }),
    );
    const back = await network.consent(redirect);
    const early = await fail(finishPayment(network.client, { pending, ...back, clock: at("2039-12-31T23:59:00Z") }));

    expect(early.reason).toBe("too-early");
    await run(finishPayment(network.client, { pending, ...back, clock: at("2040-01-01T00:00:05Z") }));
    expect(network.outgoing.size).toBe(1);
  });

  it("stores no time to wait for when the clock answers an Invalid Date, so the payment can be finished", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);

    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
        clock: () => new Date(Number.NaN),
      }),
    );
    const stored: PendingPayment = JSON.parse(JSON.stringify(pending));

    await run(finishPayment(network.client, { pending: stored, ...(await network.consent(redirect)) }));
    expect(network.outgoing.size).toBe(1);
  });

  it("finishes a pending payment stored before it knew the wait", async () => {
    const { pending, finish, slept } = await quickUser(undefined);
    const { continueAt: _, ...stored } = pending;

    await run(finish(stored));

    expect(slept).toEqual([]);
  });
});

describe("a payment whose outcome is unknown", () => {
  type Network = Awaited<ReturnType<typeof createPaymentNetwork>>;

  /** A client whose request to create the outgoing payment is answered by `handle`; everything else goes through. */
  const interfering = (network: Network, handle: (request: Request) => Promise<Response>) =>
    network.clientWith((request) =>
      request.method === "POST" && request.url === `${RS}/outgoing-payments` ? handle(request) : network.fetch(request),
    );

  const consented = async (network: Network, limits?: StartPaymentInput["limits"]) => {
    const { redirect, pending } = await run(
      startPayment(network.client, {
        walletAddress: ALICE,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
        finishUri: FINISH,
        clock: network.clock.now,
        ...(limits !== undefined && { limits }),
      }),
    );

    return { pending, ...(await network.consent(redirect)) };
  };

  const unknownOutcome = async (effect: Effect.Effect<unknown, OpenPaymentsError>) => {
    const error = await fail(effect);

    if (!(error instanceof PaymentOutcomeUnknownError)) throw error;

    return error;
  };

  /** The resource server and the access token of the grant that came with the error. */
  const asGranted = ({ grant }: PaymentOutcomeUnknownError) => ({
    url: RS,
    accessToken: grant?.accessToken.value ?? "",
  });

  it.each<[string, () => Response]>([
    [
      "the connection breaks",
      () => {
        throw new TypeError("socket hang up");
      },
    ],
    ["the server answers 500", () => new Response("", { status: 500 })],
    ["a gateway answers 504", () => new Response("gateway timeout", { status: 504 })],
    ["a proxy answers 408", () => new Response("", { status: 408 })],
    ["the 201 cannot be read", () => Response.json({}, { status: 201 })],
  ])(
    "is reported as such when %s after it was made: the grant lives on and shows what it spent",
    async (_name, answer) => {
      const network = await createPaymentNetwork([ALICE, BOB]);
      const input = await consented(network);

      const lossy = interfering(network, async (request) => {
        await network.fetch(request);

        return answer();
      });

      const error = await unknownOutcome(finishPayment(lossy, input));

      expect(error).toMatchObject({ reason: "payment-outcome-unknown", quoteId: input.pending.quoteId });
      expect(error.cause).toBeInstanceOf(OpenPaymentsError);
      expect(deletes(network.requests)).toEqual([]);

      // What the README says to do next: the grant has spent something, so the payment was made.
      expect(await run(network.client.outgoingPayment.getGrantSpentAmounts(asGranted(error)))).toMatchObject({
        spentDebitAmount: usd("500"),
      });
      expect(network.outgoing.size).toBe(1);
    },
  );

  it("is settled once the quote has expired: a request that arrives only then makes no payment", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const input = await consented(network);
    let late: Request | undefined;

    const slow = interfering(network, async (request) => {
      late = request;
      throw new TypeError("socket hang up");
    });

    const error = await unknownOutcome(finishPayment(slow, input));

    network.clock.advance(QUOTE_LIFETIME_SECONDS + 1);

    expect(await run(network.client.outgoingPayment.getGrantSpentAmounts(asGranted(error)))).toMatchObject({
      spentDebitAmount: null,
    });
    expect((await network.fetch(late!)).status).toBe(400);
    expect(network.outgoing.size).toBe(0);
  });

  it("names the quote made at the finish when the stored one had expired", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const input = await consented(network);

    network.clock.advance(QUOTE_LIFETIME_SECONDS + 1);

    const lossy = interfering(network, async (request) => {
      await network.fetch(request);
      throw new TypeError("socket hang up");
    });

    const error = await unknownOutcome(finishPayment(lossy, { ...input, clock: network.clock.now }));

    expect(error.reason).toBe("payment-outcome-unknown");
    expect(error.quoteId).not.toBe(input.pending.quoteId);
    expect([...network.outgoing.values()]).toEqual([expect.objectContaining({ quoteId: error.quoteId })]);
  });

  it("is not hidden by a client that repeats every POST: the payment is requested once, even with room for two", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const input = await consented(network, { debitAmount: usd("2000") });
    let sent = 0;

    const client = createAuthenticatedClient({
      walletAddressUrl: WALLET,
      keyId: network.clientKey.signingKey.keyId,
      privateKey: network.clientKey.signingKey.privateKey,
      clock: network.clock.now,
      retry: { maxAttempts: 2, retryNonIdempotent: true, sleep: () => Effect.void },
      fetch: async (url, init) => {
        const request = new Request(url, init);
        const pays = request.method === "POST" && request.url === `${RS}/outgoing-payments`;
        const response = await network.fetch(request);

        if (pays && (sent += 1) === 1) throw new TypeError("socket hang up");

        return response;
      },
    });

    const error = await unknownOutcome(finishPayment(client, input));

    expect(sent).toBe(1);
    expect(error).toMatchObject({ reason: "payment-outcome-unknown", cause: { reason: "transport", attempts: 1 } });
    expect(network.outgoing.size).toBe(1);
  });

  it("is not claimed for a refusal: the error is the server's and the grant is revoked", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const input = await consented(network);

    const refusing = interfering(network, async () =>
      Response.json({ error: { code: "forbidden", description: "no" } }, { status: 403 }),
    );

    const error = await fail(finishPayment(refusing, input));

    expect(error).toMatchObject({ reason: "http", status: 403 });
    expect(error).not.toBeInstanceOf(PaymentOutcomeUnknownError);
    expect(deletes(network.requests)).toEqual([expect.stringMatching(CANCEL)]);
  });

  it("is reported by payWithGrant with the quote, and without a grant the caller already has", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const input = await consented(network);
    const { accessToken } = await run(finishPayment(network.client, input));

    const lossy = interfering(network, async () => Promise.reject(new TypeError("socket hang up")));

    const error = await unknownOutcome(
      payWithGrant(lossy, {
        walletAddress: ALICE,
        accessToken: accessToken.value,
        receiver: { walletAddress: BOB },
        amount: { debitAmount: usd("500") },
      }),
    );

    expect(error).toMatchObject({
      reason: "payment-outcome-unknown",
      quoteId: expect.stringContaining(`${RS}/quotes/`),
    });
    expect(error.quoteId).not.toBe(input.pending.quoteId);
    expect(error.grant).toBeUndefined();
  });

  it("keeps the grant's tokens out of what a log prints of the error", async () => {
    const network = await createPaymentNetwork([ALICE, BOB]);
    const input = await consented(network);
    const cut = interfering(network, async () => Promise.reject(new TypeError("socket hang up")));
    const error = await unknownOutcome(finishPayment(cut, input));
    const secrets = [error.grant?.accessToken.value, error.grant?.continue.access_token.value];
    const printed = [inspect(error, { depth: null, showHidden: true }), JSON.stringify(error), String(error)].join(
      "\n",
    );

    for (const secret of secrets) {
      expect(secret).toEqual(expect.any(String));
      expect(printed).not.toContain(secret);
    }
  });
});

describe("a grant continuation whose answer is lost", () => {
  it.each([
    ["the connection breaks", () => Promise.reject(new TypeError("socket hang up")), "transport", 1],
    ["the server refuses it", async () => new Response("{}", { status: 401 }), "http", 0],
  ])("when %s: cancels the grant only if a token may have been issued", async (_name, answer, reason, cancelled) => {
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

    let lost = "";

    const lossy = network.clientWith(async (request) => {
      const response = await network.fetch(request);

      if (request.method !== "POST" || request.url !== pending.continueUri) return response;
      lost = (await response.json()).access_token.value;

      return answer();
    });

    expect((await fail(finishPayment(lossy, { pending, ...back }))).reason).toBe(reason);
    expect(network.requests.filter((sent) => sent === `DELETE ${pending.continueUri}`)).toHaveLength(cancelled);
    expect(network.outgoing.size).toBe(0);

    // The token of the lost answer: dead when the grant was cancelled.
    const spent = await Effect.runPromise(
      Effect.result(network.client.outgoingPayment.getGrantSpentAmounts({ url: RS, accessToken: lost })),
    );

    expect(spent).toMatchObject(
      cancelled === 1 ? { _tag: "Failure", failure: { reason: "http", status: 401 } } : { _tag: "Success" },
    );
  });
});
