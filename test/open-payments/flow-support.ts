import * as Effect from "effect/Effect";
import { afterEach, vi } from "vite-plus/test";
import type { AccessItem } from "../../src/gnap/index";
import { createAuthenticatedClient, type Amount, type Quote } from "../../src/open-payments/index";
import { BASE_URL, WALLET, createRafikiHarness } from "../gnap-server/support";

afterEach(() => void vi.useRealTimers());

export const RS = "https://rs.test";

export const QUOTE_LIFETIME_SECONDS = 60;

export const usd = (value: string): Amount => ({ value, assetCode: "USD", assetScale: 2 });

const json = (status: number, body: unknown): Response => Response.json(body, { status });

const problem = (status: number, code: string): Response => json(status, { error: { code, description: code } });

/**
 * The package's own authorisation server (Rafiki-compatible, with consent) and a minimal Rafiki-like resource server
 * that authorises every call by in-process introspection, quotes 1:1 with a {@link QUOTE_LIFETIME_SECONDS} lifetime,
 * refuses an expired quote, answers what a grant has spent and, like Rhyza, gives payments opaque ids and does not refuse
 * a quote that an unfinished payment already uses; it refuses an outgoing payment that would take the grant's spent `debitAmount` past its
 * limit. `wallets` are served as wallet address documents on that server; the client identifies as `WALLET`, whose
 * key the authorisation server knows. The resource server does not verify request signatures and ignores `interval`.
 */
export const createPaymentNetwork = async (
  wallets: ReadonlyArray<string>,
  policy?: Parameters<typeof createRafikiHarness>[1],
) => {
  const harness = await createRafikiHarness(undefined, policy);
  const { server, clock } = harness;
  const incoming = new Map<string, { readonly walletAddress: string; readonly incomingAmount?: Amount }>();
  const quotes = new Map<string, Quote>();
  const spent = new Map<string, bigint>();
  const outgoing = new Map<string, object>();
  const received = new Map<string, bigint>();
  /** `METHOD url` of every request any server received, in order. */
  const requests: Array<string> = [];
  let next = 0;

  const authorize = async (request: Request, item: AccessItem) => {
    const token = request.headers.get("authorization")?.replace(/^GNAP /, "") ?? "";
    const result = await Effect.runPromise(server.introspectToken(token, [item]));

    return result.active && result.access[0] !== undefined
      ? { grant: result.grant, item: result.access[0] }
      : undefined;
  };

  const resourceServer = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const now = clock.now();

    if (request.method === "GET" && wallets.includes(request.url)) {
      return json(200, {
        id: request.url,
        assetCode: "USD",
        assetScale: 2,
        authServer: BASE_URL,
        resourceServer: RS,
      });
    }

    if (request.method === "POST" && request.url === `${RS}/incoming-payments`) {
      if (!(await authorize(request, { type: "incoming-payment", actions: ["create"] }))) {
        return problem(401, "unauthorized");
      }
      const body: { walletAddress: string; incomingAmount?: Amount } = await request.json();
      const id = `${RS}/incoming-payments/${(next += 1)}`;

      incoming.set(id, body);

      return json(201, {
        id,
        walletAddress: body.walletAddress,
        completed: false,
        ...(body.incomingAmount && { incomingAmount: body.incomingAmount }),
        receivedAmount: usd("0"),
        createdAt: now.toISOString(),
        methods: [{ type: "ilp", ilpAddress: "test.rs.receiver", sharedSecret: "c2VjcmV0" }],
      });
    }

    // The public answer, for a reader without a token. Money arrives at once here.
    if (request.method === "GET" && incoming.has(request.url)) {
      return json(200, { authServer: BASE_URL, receivedAmount: usd((received.get(request.url) ?? 0n).toString()) });
    }

    if (request.method === "POST" && request.url === `${RS}/quotes`) {
      if (!(await authorize(request, { type: "quote", actions: ["create"] }))) return problem(401, "unauthorized");
      const body: { walletAddress: string; receiver: string; debitAmount?: Amount; receiveAmount?: Amount } =
        await request.json();

      if (!incoming.has(body.receiver)) return problem(400, "invalid_receiver");
      const value = body.debitAmount ?? body.receiveAmount ?? usd("0");
      const quote: Quote = {
        id: `${RS}/quotes/${(next += 1)}`,
        walletAddress: body.walletAddress,
        receiver: body.receiver,
        debitAmount: value,
        receiveAmount: value,
        method: "ilp",
        createdAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + QUOTE_LIFETIME_SECONDS * 1000).toISOString(),
      };

      quotes.set(quote.id, quote);

      return json(201, quote);
    }

    if (request.method === "GET" && quotes.has(request.url)) {
      if (!(await authorize(request, { type: "quote", actions: ["read"] }))) return problem(401, "unauthorized");

      return json(200, quotes.get(request.url));
    }

    if (request.method === "POST" && request.url === `${RS}/outgoing-payments`) {
      const body: { walletAddress: string; quoteId: string } = await request.json();
      const granted = await authorize(request, {
        type: "outgoing-payment",
        actions: ["create"],
        identifier: body.walletAddress,
      });

      if (!granted) return problem(401, "unauthorized");
      const quote = quotes.get(body.quoteId);

      const id = `${RS}/outgoing-payments/${(next += 1)}`;

      if (!quote || Date.parse(quote.expiresAt ?? "") <= now.getTime()) {
        return problem(400, "invalid_quote");
      }

      const { item } = granted;
      const total = (spent.get(granted.grant) ?? 0n) + BigInt(quote.debitAmount.value);
      const limit =
        item.type === "outgoing-payment" && item.limits && "debitAmount" in item.limits
          ? item.limits.debitAmount
          : undefined;

      if (limit && total > BigInt(limit.value)) return problem(403, "insufficient_grant");
      spent.set(granted.grant, total);

      const payment = {
        id,
        walletAddress: body.walletAddress,
        quoteId: quote.id,
        failed: false,
        receiver: quote.receiver,
        debitAmount: quote.debitAmount,
        receiveAmount: quote.receiveAmount,
        sentAmount: usd("0"),
        createdAt: now.toISOString(),
      };

      outgoing.set(id, payment);
      received.set(quote.receiver, (received.get(quote.receiver) ?? 0n) + BigInt(quote.receiveAmount.value));

      return json(201, { ...payment, grantSpentDebitAmount: usd(total.toString()) });
    }

    if (request.method === "GET" && request.url === `${RS}/outgoing-payment-grant`) {
      const granted = await authorize(request, {
        type: "outgoing-payment",
        actions: ["create"],
        identifier: wallets[0]!,
      });

      if (!granted) return problem(401, "unauthorized");
      const total = spent.get(granted.grant);

      return json(200, { spentDebitAmount: total ? usd(total.toString()) : null, spentReceiveAmount: null });
    }

    if (request.method === "GET" && outgoing.has(request.url)) {
      if (!(await authorize(request, { type: "outgoing-payment", actions: ["read"], identifier: wallets[0]! }))) {
        return problem(401, "unauthorized");
      }

      return json(200, outgoing.get(request.url));
    }

    return problem(404, `not_found ${url.pathname}`);
  };

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);

    requests.push(`${request.method} ${request.url}`);

    return new URL(request.url).origin === new URL(BASE_URL).origin
      ? Effect.runPromise(server.route(request))
      : resourceServer(request);
  };

  const clientWith = (handle: (request: Request) => Promise<Response>) =>
    createAuthenticatedClient({
      walletAddressUrl: WALLET,
      keyId: harness.clientKey.signingKey.keyId,
      privateKey: harness.clientKey.signingKey.privateKey,
      fetch: (input, init) => handle(new Request(input, init)),
      clock: clock.now,
    });

  const client = clientWith(fetch);

  /**
   * The user consents (or refuses) at the authorisation server, which takes them longer than the server's `wait`;
   * returns the finish redirect's parameters.
   */
  const consent = async (redirect: string, choice: "accept" | "reject" = "accept") => {
    const back = new URL(await harness.consent(redirect, choice));

    vi.setSystemTime(Date.now() + 6000);

    return { interactRef: back.searchParams.get("interact_ref") ?? "", hash: back.searchParams.get("hash") ?? "" };
  };

  /** An incoming payment that exists before the flow starts, as a receiver's checkout page would hand out. */
  const seedIncomingPayment = (walletAddress: string): string => {
    const id = `${RS}/incoming-payments/${(next += 1)}`;

    incoming.set(id, { walletAddress });

    return id;
  };

  return {
    client,
    /** A client on the same network whose requests go through `handle` (pass on with `fetch`). */
    clientWith,
    clock,
    fetch,
    requests,
    incoming,
    /** The outgoing payments created, by id. */
    outgoing,
    consent,
    seedIncomingPayment,
    clientKey: harness.clientKey,
  };
};
