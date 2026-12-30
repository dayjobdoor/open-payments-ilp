import type { YieldableError } from "effect/Cause";
import * as Data from "effect/Data";
import type { JsonObject } from "effect/Schema";
import type { Grant, GrantWithAccessToken } from "./types";

/** Why an Open Payments operation failed. */
export type OpenPaymentsErrorReason =
  /**
   * The server answered with a 4xx or 5xx status (a 3xx is not followed and fails as `transport`). `status` and
   * `description` are always set (the description says so when the body was longer than `maxResponseBytes`); `code` and `details` when the `{ error: { code, description, details } }` body carries them.
   */
  | "http"
  /**
   * The response did not match the Open Payments schema (amounts are checked as `uint64`, `assetScale` as 0-255), or
   * violated a payment invariant (assets differ, sent more than debited, …), including an amount value the
   * invariants cannot read when `validateResponses` is off. `startPayment`: the authorisation server sent an
   * interaction redirect that is neither `https:` nor localhost.
   */
  | "validation"
  /**
   * No usable response: `fetch` rejected (network failure, abort, timeout), the URL does not parse, the server
   * redirected (redirects are not followed), a successful response's body exceeded `maxResponseBytes`, or reading
   * a body failed or stalled past `requestTimeoutMs`. `status` is not set. (An error response whose body is too long is
   * an `http` error with its `status`.)
   */
  | "transport"
  /**
   * The request was refused before being sent: a grant request without `access_token` or `subject` or with both a
   * `debitAmount` and a `receiveAmount` limit, a request URL that is not `https:` (`http:` with `useHttp`) or has
   * credentials or a fragment or is refused by `urlPolicy` (which includes a policy that throws), an access token that
   * is empty or cannot be sent as an HTTP header value, a `requestTimeoutMs` that is not an integer from 0 to 2147483647, or
   * a `maxResponseBytes`, `retry.baseDelayMs` or `retry.maxDelayMs` that is not a finite number of at least 0.
   * `startPayment`: a `finishUri` that is not an absolute URI without fragment, or is `http:` on another host than
   * localhost while the authorisation server is not `http:` itself; `limits` with both amounts.
   */
  | "invalid-request"
  /** Returned by the amount helpers (`parseAmountValue`, `compareAmounts`, `addAmounts`, …): a value out of range or malformed, or assets differ. */
  | "invalid-amount"
  /** HTTP message signing of the request failed. */
  | "signing"
  /**
   * `finishPayment`: the stored `pending` is not a `PendingPayment` of this version (another `v`, a missing or
   * mistyped field); nothing was sent.
   */
  | "invalid-pending"
  /** `finishPayment`: the finish redirect's `hash` does not match the pending payment; the grant was not continued. */
  | "interaction-hash-mismatch"
  /**
   * `finishPayment`: the authorisation server asked to wait for more than ten seconds longer (`continue.wait`). Nothing
   * was sent and the user's consent still stands: call it again with the same input after `pending.continueAt`.
   */
  | "too-early"
  /**
   * The payment flow got no usable grant: a non-interactive grant asked for interaction or came without an access
   * token, the outgoing-payment grant did not ask for interaction, or its continuation came back without an access token.
   */
  | "grant-not-approved"
  /**
   * `finishPayment`, `payWithGrant`: the request that creates the outgoing payment was sent, but its answer was lost, was
   * a `408` or 5xx, or could not be read. The payment may exist: check what the grant has spent
   * (`outgoingPayment.getGrantSpentAmounts`) before paying again. The error is a {@link PaymentOutcomeUnknownError},
   * which holds what that takes.
   */
  | "payment-outcome-unknown";

/** The live grant behind a payment whose outcome is unknown: credentials. */
export interface UnresolvedGrant {
  readonly accessToken: GrantWithAccessToken["access_token"];
  readonly continue: Grant["continue"];
}

interface OpenPaymentsErrorFields {
  readonly reason: OpenPaymentsErrorReason;
  readonly message: string;
  readonly status?: number;
  readonly code?: string;
  readonly description?: string;
  readonly details?: JsonObject;
  readonly validationErrors?: readonly string[];
  readonly cause?: unknown;
  readonly attempts?: number;
}

// Explicit annotation: `isolatedDeclarations` forbids a call expression in an `extends` clause.
const Base: new (fields: OpenPaymentsErrorFields) => YieldableError & {
  readonly _tag: "OpenPaymentsError";
} & Readonly<OpenPaymentsErrorFields> = Data.TaggedError("OpenPaymentsError")<OpenPaymentsErrorFields>;

/**
 * Single error type of the `open-payments` subpath, discriminated by `reason`.
 * For `reason: "http"`, `status`, `code`, `description` and `details` mirror the Open Payments
 * `{ error: { code, description, details? } }` response body. With `ClientOptions.retry`, `attempts` is the number of
 * attempts made when the request failed (the last attempt's error is the one reported); without it, and for an answer
 * whose body failed the checks (`validation`), `attempts` is unset.
 */
export class OpenPaymentsError extends Base {}

/**
 * The `payment-outcome-unknown` failure of `finishPayment` and `payWithGrant`: narrow to it with `instanceof`. `quoteId`
 * names the quote of the payment that may exist; `cause` is the failure of the request that creates it.
 */
export class PaymentOutcomeUnknownError extends OpenPaymentsError {
  declare readonly reason: "payment-outcome-unknown";
  declare readonly cause: OpenPaymentsError;
  readonly quoteId: string;
  // Private, not a field: errors get logged, and this one holds access tokens. `inspect` and `JSON.stringify` skip it.
  readonly #grant: UnresolvedGrant | undefined;

  constructor(fields: {
    readonly quoteId: string;
    readonly cause: OpenPaymentsError;
    readonly grant: UnresolvedGrant | undefined;
  }) {
    super({
      reason: "payment-outcome-unknown",
      message: "Payment outcome unknown",
      description: `The outgoing payment for quote ${fields.quoteId} may have been created: check what the grant has spent before paying again`,
      cause: fields.cause,
    });
    this.quoteId = fields.quoteId;
    this.#grant = fields.grant;
  }

  /** The grant `finishPayment` obtained and did not revoke; `undefined` from `payWithGrant`, whose caller holds the token. */
  get grant(): UnresolvedGrant | undefined {
    return this.#grant;
  }
}
