/**
 * ILP-over-HTTP client, synchronous profile: POST one ILP Prepare to a peer and read the Fulfill or Reject from the
 * HTTP response body. Not the asynchronous mode of RFC 35 draft 3 (`Request-Id`/`Callback-Url`, `202`); no `Accept`
 * header is sent. Web Standards only. Parse the reply with `deserializeReply`.
 *
 * @see https://interledger.org/developers/rfcs/ilp-over-http/
 * @module
 */
import type { YieldableError } from "effect/Cause";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import { announcesMoreThan, readCapped, untilAborted } from "../internal/http";
import { MAX_TIMER_MS } from "../internal/limits";

/** Why a Prepare could not be exchanged with the peer. */
export type IlpHttpErrorReason =
  /** The peer answered with a 4xx or 5xx status; `status` is set (a 3xx fails as `network`). */
  | "status"
  /** The reply is longer than `maxReplyBytes`. */
  | "too-large"
  /** `timeoutMs` elapsed. */
  | "timeout"
  /**
   * No usable reply: the request failed before a reply arrived (DNS, TLS, reset, aborted), or the peer redirected
   * (redirects are not followed; no `status`).
   */
  | "network"
  /**
   * `url` (not an absolute http(s) URL, or one with credentials), `timeoutMs`, `maxReplyBytes` or `token` is not usable
   * (NaN, infinite, out of range, control characters); nothing was sent.
   */
  | "invalid-option";

interface IlpHttpErrorFields {
  readonly reason: IlpHttpErrorReason;
  readonly message: string;
  readonly status?: number | undefined;
  /** For `network` and `timeout`: an `Error` with the name, message, `code` and `cause` of the original, without the URL. */
  readonly cause?: unknown;
}

// Explicit annotation: `isolatedDeclarations` forbids a call expression in an `extends` clause.
const Base: new (fields: IlpHttpErrorFields) => YieldableError & {
  readonly _tag: "IlpHttpError";
} & Readonly<IlpHttpErrorFields> = Data.TaggedError("IlpHttpError")<IlpHttpErrorFields>;

/** Failure of {@link postPrepare}. A Reject from the peer is not a failure: it is a valid reply. */
export class IlpHttpError extends Base {}

/** Request timeout when `timeoutMs` is not given. */
export const DEFAULT_ILP_HTTP_TIMEOUT_MS: number = 30_000;

/** Reply cap when `maxReplyBytes` is not given; an ILP packet is at most 32 KiB of data plus its envelope. */
export const DEFAULT_ILP_HTTP_MAX_REPLY_BYTES: number = 64 * 1024;

/** Options of {@link postPrepare}. */
export interface PostPrepareOptions {
  /** The peer's ILP-over-HTTP endpoint. */
  readonly url: string;
  /**
   * Sent as `Authorization: Bearer <token>`; omitted when not given. Printable ASCII or Latin-1 only (no control
   * characters, so it can be a header value), else the call fails with `invalid-option`. A secret: no error message
   * quotes it.
   */
  readonly token?: string;
  /** Defaults to the global `fetch`. */
  readonly fetch?: typeof fetch;
  /**
   * Milliseconds until the exchange fails with reason `timeout`; `0` disables it. Default 30 000.
   * Must be finite and between 0 and 2^31-1 (about 24.8 days), else the call fails with `invalid-option`.
   */
  readonly timeoutMs?: number;
  /** Longest reply accepted, announced or streamed. Finite and positive, else `invalid-option`. Default 64 KiB. */
  readonly maxReplyBytes?: number;
}

const isTimeout = (cause: unknown): boolean => cause instanceof DOMException && cause.name === "TimeoutError";

/**
 * A field value of RFC 9110 (visible ASCII, space, obs-text). Checked here because `fetch` rejects anything else with
 * a `TypeError` that, on some runtimes, quotes the whole value, and the token is a credential.
 */
const isHeaderValue = (value: string): boolean => !/[^\x20-\x7e\x80-\xff]/.test(value);

/** `fetch` rejects any other URL with an error that, on Node, quotes it whole; it may carry an account secret. */
const isSendableUrl = (url: string): boolean => {
  if (!URL.canParse(url)) return false;
  const { protocol, username, password } = new URL(url);

  return /^https?:$/.test(protocol) && username === "" && password === "";
};

/**
 * The name, message and `code` of what `fetch` failed with, and of its direct `cause`; nothing else, and not `url`. Bun
 * keeps the whole URL as a property of the error and Deno quotes it, without the fragment, in the message of the `cause`,
 * where a log would find the secret.
 */
const withoutUrl = (cause: unknown, url: string, nested = true): Error => {
  const { href, host } = new URL(url);
  const text = cause instanceof Error ? cause.message : String(cause);
  const inner = nested && cause instanceof Error && cause.cause !== undefined;

  const copy = new Error(
    [url, href, href.replace(/#.*$/s, "")].reduce((message, form) => message.replaceAll(form, host), text),
    inner ? { cause: withoutUrl(cause.cause, url, false) } : undefined,
  );

  if (!(cause instanceof Error)) return copy;
  copy.name = cause.name;

  return "code" in cause ? Object.assign(copy, { code: cause.code }) : copy;
};

const invalidOption = (message: string): Effect.Effect<never, IlpHttpError> =>
  Effect.fail(new IlpHttpError({ reason: "invalid-option", message }));

/**
 * Sends the serialized `prepare` to `options.url` and resolves with the reply bytes (a Fulfill or a Reject).
 * Fails with {@link IlpHttpError} on a 4xx/5xx status, a redirect, an oversized reply, a timeout, a network error
 * or an unusable `url`/`timeoutMs`/`maxReplyBytes`/`token`. The timeout timer is cleared when the exchange ends, and
 * interrupting the effect aborts the request.
 */
export function postPrepare(
  prepare: Uint8Array<ArrayBuffer> | ArrayBuffer,
  options: PostPrepareOptions,
): Effect.Effect<Uint8Array<ArrayBuffer>, IlpHttpError> {
  const {
    url,
    token,
    timeoutMs = DEFAULT_ILP_HTTP_TIMEOUT_MS,
    maxReplyBytes = DEFAULT_ILP_HTTP_MAX_REPLY_BYTES,
  } = options;

  if (!Number.isFinite(timeoutMs) || timeoutMs < 0 || timeoutMs > MAX_TIMER_MS) {
    return invalidOption(`timeoutMs must be between 0 and ${MAX_TIMER_MS}, got ${timeoutMs}`);
  }

  if (token !== undefined && !isHeaderValue(token)) {
    return invalidOption("token must be printable ASCII or Latin-1 without control characters");
  }

  if (!Number.isFinite(maxReplyBytes) || maxReplyBytes <= 0) {
    return invalidOption(`maxReplyBytes must be finite and positive, got ${maxReplyBytes}`);
  }

  if (!isSendableUrl(url)) return invalidOption("url must be an absolute http(s) URL without credentials");

  const send = options.fetch ?? fetch;

  return Effect.tryPromise({
    try: async (interrupt) => {
      // Our own timer rather than `AbortSignal.timeout`, which cannot be cleared and keeps running after the reply.
      const deadline = new AbortController();

      const timer =
        timeoutMs > 0
          ? setTimeout(() => deadline.abort(new DOMException("The operation timed out.", "TimeoutError")), timeoutMs)
          : undefined;

      const signal = timer === undefined ? interrupt : AbortSignal.any([interrupt, deadline.signal]);

      try {
        const response = await untilAborted(
          send(url, {
            method: "POST",
            headers: {
              "Content-Type": "application/octet-stream",
              ...(token !== undefined && { Authorization: `Bearer ${token}` }),
            },
            body: prepare,
            redirect: "manual",
            signal,
          }),
          signal,
        );

        if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
          await response.body?.cancel().catch(() => undefined);
          throw new IlpHttpError({ reason: "network", message: "Redirects are not followed" });
        }

        if (!response.ok) {
          await response.body?.cancel().catch(() => undefined);
          throw new IlpHttpError({
            reason: "status",
            status: response.status,
            message: `ILP over HTTP failed: ${response.status}`,
          });
        }

        const reply = announcesMoreThan(response.headers, maxReplyBytes)
          ? null
          : await readCapped(response.body, maxReplyBytes, signal);

        if (reply === null) {
          await response.body?.cancel().catch(() => undefined);
          throw new IlpHttpError({ reason: "too-large", message: "ILP reply too large" });
        }

        return reply;
      } finally {
        clearTimeout(timer);
      }
    },
    catch: (error) => {
      if (error instanceof IlpHttpError) return error;
      const cause = withoutUrl(error, url);

      return new IlpHttpError({ reason: isTimeout(error) ? "timeout" : "network", message: cause.message, cause });
    },
  }).pipe(
    // The host only: a connector URL may carry an account secret in its path.
    Effect.withSpan("ilp-over-http POST", {
      kind: "client",
      attributes: {
        "http.request.method": "POST",
        ...(URL.canParse(url) && { "server.address": new URL(url).host }),
      },
    }),
  );
}
