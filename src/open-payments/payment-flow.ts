import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { verifyInteractionHash } from "../gnap/interaction";
import { encodeBase64Url } from "../internal/bytes";
import { isSecureUri } from "../internal/url";
import type { AuthenticatedClient } from "./client";
import { OpenPaymentsError, PaymentOutcomeUnknownError, type UnresolvedGrant } from "./errors";
import * as schemas from "./schemas";
import {
  isFinalizedGrantWithAccessToken,
  isPendingGrant,
  type AccessOutgoingLimits,
  type Amount,
  type Grant,
  type GrantRequestAccessItem,
  type GrantWithAccessToken,
  type OutgoingPaymentWithSpentAmounts,
  type Quote,
} from "./types";

/** What one payment is worth: the sender's debit or the receiver's credit, as in a quote request. */
export type PaymentAmount =
  | { readonly debitAmount: Amount; readonly receiveAmount?: never }
  | { readonly receiveAmount: Amount; readonly debitAmount?: never };

/**
 * Who is paid: a wallet address URL (an incoming payment is created there under a non-interactive grant, with
 * `incomingAmount` set to a `receiveAmount`), or the URL of an existing incoming payment, used as it is.
 */
export type PaymentReceiver =
  | { readonly walletAddress: string; readonly incomingPayment?: never }
  | { readonly incomingPayment: string; readonly walletAddress?: never };

/**
 * What {@link finishPayment} needs after the redirect, JSON-serializable: store it between {@link startPayment} and the
 * finish request. It carries the grant's continue token, a credential that turns the user's
 * consent into an access token: keep it server-side, or in a sealed (encrypted and authenticated) cookie. Use it once: a
 * second {@link finishPayment} with it fails although the first one paid. A database can guarantee that, a cookie cannot.
 * {@link finishPayment} checks its shape and fails with `invalid-pending` on a value of another version or shape.
 */
export interface PendingPayment {
  /** Format version, `1`. A value stored by another version of this package fails with `invalid-pending`. */
  readonly v: 1;
  /** The sender's wallet address (`id` of its document). */
  readonly walletAddress: string;
  /** The sender's resource server. */
  readonly resourceServer: string;
  /** URL of the receiver's incoming payment. */
  readonly incomingPayment: string;
  /** URL of the quote made at the start; re-made at the finish when it has expired or is about to. */
  readonly quoteId: string;
  /** `continue.uri` of the pending grant. */
  readonly continueUri: string;
  /** `continue.access_token.value` of the pending grant: a credential. */
  readonly continueToken: string;
  /**
   * When the grant may be continued, in epoch milliseconds: the server's `continue.wait` after its answer, five seconds
   * when it named none (RFC 9635 §3.1). Absent from a value stored by an earlier release.
   */
  readonly continueAt?: number;
  /** The `interact.finish.nonce` this client sent. */
  readonly clientNonce: string;
  /**
   * The server nonce: the `interact.finish` the authorisation server returned (`serverNonce` of the interaction hash,
   * `sn` in `/hono`). Named after the response member; the stored format `v: 1` keeps the name.
   */
  readonly finishNonce: string;
  /** The grant endpoint the grant request was sent to (the sender's `authServer`). */
  readonly grantEndpoint: string;
  /** The amount of the payment, for re-quoting. */
  readonly amount: PaymentAmount;
}

/** Input of {@link startPayment}. */
export interface StartPaymentInput {
  /** The sender's wallet address URL. */
  readonly walletAddress: string;
  readonly receiver: PaymentReceiver;
  readonly amount: PaymentAmount;
  /**
   * Where the authorisation server sends the user back, with `interact_ref` and `hash` (or `result=grant_rejected`): an
   * absolute URI without fragment, `https:` (`http:` for localhost, or when the authorisation server is itself `http:`)
   * or of a scheme your application handles.
   */
  readonly finishUri: string;
  /**
   * Limits of the outgoing-payment grant, for a mandate that pays several times (`interval` an ISO 8601 repeating
   * interval). Without a `debitAmount` or `receiveAmount` here, the grant is limited to the quote's `debitAmount`.
   */
  readonly limits?: AccessOutgoingLimits;
  /**
   * Time source for `pending.continueAt`. Defaults to `new Date()`. Give {@link finishPayment} one that agrees with it.
   */
  readonly clock?: () => Date;
}

/** Input of {@link finishPayment}: the stored pending payment and the finish redirect's query parameters. */
export interface FinishPaymentInput {
  readonly pending: PendingPayment;
  /** `interact_ref` of the finish redirect. */
  readonly interactRef: string;
  /** `hash` of the finish redirect. */
  readonly hash: string;
  /** Time source for the quote's `expiresAt` and `pending.continueAt`. Defaults to `new Date()`. */
  readonly clock?: () => Date;
}

/** Result of {@link finishPayment}: the payment, and the grant's token and continuation to keep paying or manage it. */
export interface FinishedPayment {
  /**
   * What the *sender's* server answered, not proof that the receiver was paid: see {@link finishPayment}. Its
   * `walletAddress` does not identify the user either.
   */
  readonly payment: OutgoingPaymentWithSpentAmounts;
  /** The granted access token (`value`, `manage`, `expires_in`, `access`); pass `value` to {@link payWithGrant}. */
  readonly accessToken: GrantWithAccessToken["access_token"];
  readonly continue: Grant["continue"];
}

/** Input of {@link payWithGrant}. */
export interface PayWithGrantInput {
  /** The sender's wallet address URL: the one the grant was issued for. */
  readonly walletAddress: string;
  /** Access token value of a grant with outgoing-payment `create` and quote `create`, such as {@link finishPayment}'s. */
  readonly accessToken: string;
  readonly receiver: PaymentReceiver;
  readonly amount: PaymentAmount;
}

interface Payer {
  readonly walletAddress: string;
  readonly resourceServer: string;
  readonly accessToken: string;
}

const decodePendingPayment = Schema.decodeUnknownResult(
  Schema.Struct({
    v: Schema.Literal(1),
    walletAddress: Schema.String,
    resourceServer: Schema.String,
    incomingPayment: Schema.String,
    quoteId: Schema.String,
    continueUri: Schema.String,
    continueToken: Schema.String,
    continueAt: Schema.optionalKey(Schema.Finite),
    clientNonce: Schema.String,
    finishNonce: Schema.String,
    grantEndpoint: Schema.String,
    amount: Schema.Union([
      Schema.Struct({ debitAmount: schemas.amount }),
      Schema.Struct({ receiveAmount: schemas.amount }),
    ]),
  }),
);

/** How long a stored quote must still live to be paid: the request takes time, and the two clocks differ. */
const QUOTE_MARGIN_MS = 10_000;

/** RFC 9635 §3.1: omission of `continue.wait` MUST be interpreted as five seconds. */
const DEFAULT_WAIT_SECONDS = 5;

/** The longest part of a `continue.wait` {@link finishPayment} sits out, as in `/hono`: a browser is waiting. */
const MAX_WAIT_MS = 10_000;

const notApproved = (description: string): OpenPaymentsError =>
  new OpenPaymentsError({ reason: "grant-not-approved", message: "Grant not approved", description });

const nonInteractiveToken = (
  client: AuthenticatedClient,
  authServer: string,
  item: GrantRequestAccessItem,
): Effect.Effect<string, OpenPaymentsError> =>
  client.grant
    .request({ url: authServer }, { access_token: { access: [item] } })
    .pipe(
      Effect.flatMap((grant) =>
        isPendingGrant(grant) || !isFinalizedGrantWithAccessToken(grant)
          ? Effect.fail(notApproved(`${authServer} did not grant ${item.type} access without interaction`))
          : Effect.succeed(grant.access_token.value),
      ),
    );

const resolveIncomingPayment = (
  client: AuthenticatedClient,
  receiver: PaymentReceiver,
  amount: PaymentAmount,
): Effect.Effect<string, OpenPaymentsError> =>
  receiver.incomingPayment !== undefined
    ? Effect.succeed(receiver.incomingPayment)
    : Effect.gen(function* () {
        const wallet = yield* client.walletAddress.get({ url: receiver.walletAddress });
        const accessToken = yield* nonInteractiveToken(client, wallet.authServer, {
          type: "incoming-payment",
          actions: ["create", "read"],
        });
        const payment = yield* client.incomingPayment.create(
          { url: wallet.resourceServer, accessToken },
          {
            walletAddress: wallet.id,
            ...(amount.receiveAmount !== undefined && { incomingAmount: amount.receiveAmount }),
          },
        );

        return payment.id;
      });

const createQuote = (
  client: AuthenticatedClient,
  payer: Payer,
  incomingPayment: string,
  amount: PaymentAmount,
): Effect.Effect<Quote, OpenPaymentsError> =>
  client.quote.create(
    { url: payer.resourceServer, accessToken: payer.accessToken },
    { walletAddress: payer.walletAddress, receiver: incomingPayment, method: "ilp", ...amount },
  );

/**
 * Whether a request that failed with `error` may still have been carried out by the server. Any reason not known to rule
 * that out counts as "may have": a wrong "no" pays twice, a wrong "maybe" costs a lookup.
 */
const mayHaveHappened = ({ reason, status = 500 }: OpenPaymentsError): boolean =>
  // A 4xx is a refusal, except `408`: a proxy may send it for a request it had passed on.
  reason === "http" ? status === 408 || status >= 500 : reason !== "invalid-request" && reason !== "signing";

/** The last step of {@link finishPayment} and all of {@link payWithGrant}: quote unless given one, then pay it. */
const pay = (
  client: AuthenticatedClient,
  order: {
    readonly payer: Payer;
    readonly incomingPayment: string;
    readonly amount: PaymentAmount;
    readonly quote?: Quote | undefined;
    /** Handed to the caller with a {@link PaymentOutcomeUnknownError}. */
    readonly grant?: UnresolvedGrant;
  },
): Effect.Effect<OutgoingPaymentWithSpentAmounts, OpenPaymentsError> =>
  Effect.gen(function* () {
    const { payer, incomingPayment, amount, grant } = order;
    const quote = order.quote ?? (yield* createQuote(client, payer, incomingPayment, amount));

    return yield* client.outgoingPayment
      .create(
        // Never repeated, whatever the client's `retry` says: when the lost attempt had paid, a second one that succeeds
        // would pay again and report nothing.
        { url: payer.resourceServer, accessToken: payer.accessToken, retryNonIdempotent: false },
        { walletAddress: payer.walletAddress, quoteId: quote.id },
      )
      .pipe(
        Effect.mapError((cause) =>
          mayHaveHappened(cause) ? new PaymentOutcomeUnknownError({ quoteId: quote.id, cause, grant }) : cause,
        ),
      );
  });

const invalidStart = (description: string): OpenPaymentsError =>
  new OpenPaymentsError({ reason: "invalid-request", message: "Invalid payment request", description });

/** `isSecureUri`, or `http:` at an `http:` authorisation server: only a client with `useHttp` gets an answer from one. */
const isBrowserUri = (uri: string, authServer: string): boolean =>
  isSecureUri(uri) || [uri, authServer].every((url) => URL.canParse(url) && new URL(url).protocol === "http:");

const grantLimits = (limits: AccessOutgoingLimits | undefined, quote: Quote): AccessOutgoingLimits =>
  limits !== undefined && (limits.debitAmount !== undefined || limits.receiveAmount !== undefined)
    ? limits
    : { ...limits, debitAmount: quote.debitAmount };

/**
 * First half of the Open Payments flow (https://openpayments.dev/concepts/op-flow): reads the sender's wallet
 * address, resolves the receiver's incoming payment, quotes under a non-interactive quote grant, then requests the
 * interactive grant: outgoing-payment `create`/`read` for the sender with `limits`, plus quote `create`/`read` so
 * {@link finishPayment} can re-quote. Send the user to `redirect` and store `pending` until they come back.
 * Fails with `OpenPaymentsError`: the client's reasons, and `grant-not-approved` when a non-interactive grant asks for
 * interaction or comes without an access token, or the outgoing-payment grant does not ask for interaction. A
 * `finishUri` or `limits` that cannot work is an `invalid-request` before anything is created. `redirect` is `https:`
 * (`http:` for localhost, or when the authorisation server is itself `http:`): anything else the server sends, such as
 * `javascript:`, is a `validation` error and the grant is cancelled (best effort).
 *
 * When the user types in `walletAddress`, the client requests URLs of their choosing: give it a `urlPolicy`.
 */
export function startPayment(
  client: AuthenticatedClient,
  input: StartPaymentInput,
): Effect.Effect<{ readonly redirect: string; readonly pending: PendingPayment }, OpenPaymentsError> {
  return Effect.gen(function* () {
    const { finishUri, limits, clock = () => new Date() } = input;

    // Not left to the authorisation server: one that refuses these does so once an incoming payment nobody will use
    // exists, and Rhyza accepts any `finishUri`, `http:` ones that would carry `interact_ref` in the clear included.
    // RFC 9635 §2.5.2. The text is checked for `#`: `URL.hash` is `""` for a bare one.
    if (!URL.canParse(finishUri) || finishUri.includes("#")) {
      return yield* Effect.fail(invalidStart("finishUri must be an absolute URI without fragment"));
    }

    if (limits?.debitAmount !== undefined && limits.receiveAmount !== undefined) {
      return yield* Effect.fail(invalidStart("limits may have a debitAmount or a receiveAmount, not both"));
    }

    const sender = yield* client.walletAddress.get({ url: input.walletAddress });

    if (new URL(finishUri).protocol === "http:" && !isBrowserUri(finishUri, sender.authServer)) {
      return yield* Effect.fail(
        invalidStart("finishUri must use https (http is only allowed for localhost or with an http authServer)"),
      );
    }

    // Before the incoming payment: a server that refuses this must not leave one behind that nobody will use.
    const quoteToken = yield* nonInteractiveToken(client, sender.authServer, {
      type: "quote",
      actions: ["create", "read"],
    });
    const incomingPayment = yield* resolveIncomingPayment(client, input.receiver, input.amount);
    const payer: Payer = {
      walletAddress: sender.id,
      resourceServer: sender.resourceServer,
      accessToken: quoteToken,
    };
    const quote = yield* createQuote(client, payer, incomingPayment, input.amount);
    const clientNonce = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));

    const grant = yield* client.grant.request(
      { url: sender.authServer },
      {
        access_token: {
          access: [
            {
              type: "outgoing-payment",
              actions: ["create", "read"],
              identifier: sender.id,
              limits: grantLimits(limits, quote),
            },
            { type: "quote", actions: ["create", "read"] },
          ],
        },
        interact: { start: ["redirect"], finish: { method: "redirect", uri: finishUri, nonce: clientNonce } },
      },
    );

    const cancelGrant = Effect.ignore(
      client.grant.cancel({ url: grant.continue.uri, accessToken: grant.continue.access_token.value }),
    );

    if (!isPendingGrant(grant)) {
      // Granted outright: a live outgoing-payment token this flow will not hand out, so it is revoked (best effort, as
      // in `finishPayment`) before failing with the reason the caller acts on.
      yield* cancelGrant;

      return yield* Effect.fail(notApproved(`${sender.authServer} did not ask for interaction`));
    }

    // RFC 9635 §4.1.1. The server is of the user's choosing: `location.href = "javascript:…"` runs in the caller's page.
    if (!isBrowserUri(grant.interact.redirect, sender.authServer)) {
      yield* cancelGrant;

      return yield* Effect.fail(
        new OpenPaymentsError({
          reason: "validation",
          message: "Unsafe interaction redirect",
          description: `${sender.authServer} sent an interaction redirect that is neither https nor localhost`,
        }),
      );
    }

    const continueAt = clock().getTime() + (grant.continue.wait ?? DEFAULT_WAIT_SECONDS) * 1000;

    return {
      redirect: grant.interact.redirect,
      pending: {
        v: 1,
        walletAddress: sender.id,
        resourceServer: sender.resourceServer,
        incomingPayment,
        quoteId: quote.id,
        continueUri: grant.continue.uri,
        continueToken: grant.continue.access_token.value,
        // Not a NaN of an Invalid Date: JSON would store it as `null`, which the finish refuses after the user consented.
        ...(Number.isFinite(continueAt) && { continueAt }),
        clientNonce,
        finishNonce: grant.interact.finish,
        grantEndpoint: sender.authServer,
        amount: input.amount,
      },
    };
  });
}

/**
 * Second half of the flow, on the finish redirect: checks that `pending` is a {@link PendingPayment} of this version
 * (`invalid-pending`) and `hash` (`interaction-hash-mismatch`), both before anything is sent, sits out what is left of
 * the server's `continue.wait` (five seconds after the start by default), continues the grant with `interactRef`
 * (`grant-not-approved` when no access token comes back), re-quotes with the granted token when the stored quote's
 * `expiresAt` is less than ten seconds away, and creates the outgoing payment. With more than ten seconds of the wait
 * left it fails with `too-early` and sends nothing: call it again with the same input after `pending.continueAt`.
 *
 * When the continuation's answer is lost, or, with the token, reading the quote, the re-quote or the payment fails, the
 * grant is revoked (best effort) before the error is returned: `interactRef` is spent, so start over. Do not start over
 * on `payment-outcome-unknown`: the payment may exist, so the grant is kept and comes with the
 * {@link PaymentOutcomeUnknownError}, next to the `quoteId`: what the grant has spent
 * (`outgoingPayment.getGrantSpentAmounts`) tells.
 *
 * Call it once per `pending`: a repeat (a reloaded page) fails with `http`, like a refusal, although the first call paid.
 * Success is the word of the *sender's* server, which a payer can run themselves: before you hand anything over, read
 * `receivedAmount` of `pending.incomingPayment` at the receiver's server (`incomingPayment.getPublic`, or `get` with a token)
 * and compare value, currency and scale.
 * Keep `accessToken` to pay again under the same grant with {@link payWithGrant}. A redirect with
 * `result=grant_rejected` (Rafiki) has nothing to finish; after a denial at Rhyza this fails with `http` `401`.
 */
export function finishPayment(
  client: AuthenticatedClient,
  input: FinishPaymentInput,
): Effect.Effect<FinishedPayment, OpenPaymentsError> {
  return Effect.gen(function* () {
    const { clock = () => new Date() } = input;
    const decoded = decodePendingPayment(input.pending);

    if (Result.isFailure(decoded)) {
      // The schema issue is not passed on: it would quote the stored values, one of them the continue token.
      return yield* Effect.fail(
        new OpenPaymentsError({
          reason: "invalid-pending",
          message: "Invalid pending payment",
          description: "The stored pending payment is not a version 1 PendingPayment",
        }),
      );
    }

    const pending: PendingPayment = decoded.success;

    const matches = yield* verifyInteractionHash({
      clientNonce: pending.clientNonce,
      serverNonce: pending.finishNonce,
      interactRef: input.interactRef,
      grantEndpoint: pending.grantEndpoint,
      hash: input.hash,
    });

    if (!matches) {
      return yield* Effect.fail(
        new OpenPaymentsError({
          reason: "interaction-hash-mismatch",
          message: "Interaction hash mismatch",
          description: "The finish redirect's hash does not match this pending payment",
        }),
      );
    }

    const left = (pending.continueAt ?? 0) - clock().getTime();

    if (left > MAX_WAIT_MS) {
      return yield* Effect.fail(
        new OpenPaymentsError({
          reason: "too-early",
          message: "Too early to continue the grant",
          description: `The grant may only be continued in ${Math.ceil(left / 1000)} s`,
        }),
      );
    }

    // Continuing earlier is forbidden, and refused with `too_fast`: a user who approves within seconds gets here in time.
    if (left > 0) yield* Effect.sleep(left);

    const continuation = { url: pending.continueUri, accessToken: pending.continueToken };

    const grant = yield* client.grant.continue(continuation, { interact_ref: input.interactRef }).pipe(
      // The lost answer may have carried a live outgoing-payment token nobody holds: end the grant with the credential
      // that is left. A server that has replaced it by then (Rhyza) refuses this, and the token lives until it expires.
      Effect.tapError((error) =>
        mayHaveHappened(error) ? Effect.ignore(client.grant.cancel(continuation)) : Effect.void,
      ),
    );

    if (!isFinalizedGrantWithAccessToken(grant)) {
      return yield* Effect.fail(notApproved("The grant continuation returned no access token"));
    }

    const payer: Payer = {
      walletAddress: pending.walletAddress,
      resourceServer: pending.resourceServer,
      accessToken: grant.access_token.value,
    };
    // `interactRef` is spent: a failure from here on would strand a live outgoing-payment token nobody holds, so the
    // grant is revoked and the error passed on; the user starts over. Not when the payment may exist: the caller gets the
    // token with the error, to ask what the grant has spent.
    const payment = yield* Effect.gen(function* () {
      const quote = yield* client.quote.get({ url: pending.quoteId, accessToken: payer.accessToken });
      // An Invalid Date from `clock` compares false: the quote is made anew rather than trusted.
      const live = quote.expiresAt === undefined || Date.parse(quote.expiresAt) - clock().getTime() >= QUOTE_MARGIN_MS;

      return yield* pay(client, {
        payer,
        incomingPayment: pending.incomingPayment,
        amount: pending.amount,
        quote: live ? quote : undefined,
        grant: { accessToken: grant.access_token, continue: grant.continue },
      });
    }).pipe(
      Effect.tapError((error) =>
        error instanceof PaymentOutcomeUnknownError
          ? Effect.void
          : Effect.ignore(
              client.grant.cancel({ url: grant.continue.uri, accessToken: grant.continue.access_token.value }),
            ),
      ),
    );

    return { payment, accessToken: grant.access_token, continue: grant.continue };
  });
}

/**
 * Pays again under a grant already obtained (a mandate): resolves the receiver's incoming payment, quotes and creates
 * the outgoing payment with `accessToken`. The resource server refuses a payment beyond the grant's limits (`http`).
 * Every call quotes anew, so after `payment-outcome-unknown` check what the grant has spent before calling
 * again: a second call can pay twice. That check needs one payment at a time per grant: read what it has spent before
 * the call, once every earlier payment has completed or failed.
 */
export function payWithGrant(
  client: AuthenticatedClient,
  input: PayWithGrantInput,
): Effect.Effect<OutgoingPaymentWithSpentAmounts, OpenPaymentsError> {
  return Effect.gen(function* () {
    const sender = yield* client.walletAddress.get({ url: input.walletAddress });
    const incomingPayment = yield* resolveIncomingPayment(client, input.receiver, input.amount);
    const payer: Payer = {
      walletAddress: sender.id,
      resourceServer: sender.resourceServer,
      accessToken: input.accessToken,
    };

    return yield* pay(client, { payer, incomingPayment, amount: input.amount });
  });
}
