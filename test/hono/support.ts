import type { Hono } from "hono";
import { beforeEach, vi } from "vite-plus/test";
import { encodeBase64 } from "../../src/internal/bytes";
import type { ClientKey } from "../gnap-server/support";

/** The middleware reads `process.env` on Node: a variable of the developer's own shell must not decide a test. */
beforeEach(() => {
  for (const name of Object.keys(process.env)) if (name.startsWith("GNAP_")) vi.stubEnv(name, undefined);
});

export const APP = "https://app.test";

/** What a browser sends when it asks for a page: the only kind of request that starts a login. */
export const PAGE = { accept: "text/html" };

export const SECRET = "a-session-secret-of-at-least-32-characters";

/** An Ed25519 private key in the two formats the middleware accepts. */
export const exportPrivateKey = async (key: ClientKey) => {
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", key.signingKey.privateKey));
  const jwk = await crypto.subtle.exportKey("jwk", key.signingKey.privateKey);

  return {
    pem: `-----BEGIN PRIVATE KEY-----\n${encodeBase64(pkcs8)}\n-----END PRIVATE KEY-----`,
    jwk,
  };
};

interface StoredCookie {
  readonly name: string;
  readonly value: string;
  readonly domain: string;
  /** No `Domain` attribute: only the exact host gets it back. */
  readonly hostOnly: boolean;
  readonly path: string;
  readonly secure: boolean;
  /** Epoch milliseconds; `undefined` for a session cookie. */
  readonly expiresAt: number | undefined;
}

const domainMatches = (host: string, cookie: StoredCookie): boolean =>
  host === cookie.domain || (!cookie.hostOnly && host.endsWith(`.${cookie.domain}`));

/** RFC 6265 §5.1.4. */
const pathMatches = (requestPath: string, cookiePath: string): boolean =>
  requestPath === cookiePath ||
  (requestPath.startsWith(cookiePath) && (cookiePath.endsWith("/") || requestPath[cookiePath.length] === "/"));

/** RFC 6265 §5.1.4: the directory of the request path. */
const defaultPath = (requestPath: string): string => {
  const last = requestPath.lastIndexOf("/");

  return last <= 0 ? "/" : requestPath.slice(0, last);
};

/**
 * The cookie jar and manual redirects of a browser talking to one Hono app, RFC 6265: cookies are scoped by `Domain`
 * and `Path`, `Secure` ones only travel over https, and `Max-Age` / `Expires` are judged by the real time, not by the
 * clock of the app: a cookie the app has let expire is still sent, so the app has to refuse it. The browser sees
 * the URLs it is given; `upstream` maps them to what the app sees (a reverse proxy).
 */
export const createBrowser = (app: Hono, options: { readonly upstream?: (url: URL) => string } = {}) => {
  const { upstream = (url: URL) => url.toString() } = options;
  const jar = new Map<string, StoredCookie>();
  const key = (cookie: StoredCookie): string => `${cookie.domain}\n${cookie.path}\n${cookie.name}`;

  const live = (): Array<StoredCookie> => {
    for (const [id, cookie] of jar)
      if (cookie.expiresAt !== undefined && cookie.expiresAt <= Date.now()) jar.delete(id);

    return [...jar.values()];
  };

  const absorb = (response: Response, url: URL): void => {
    for (const line of response.headers.getSetCookie()) {
      const [pair = "", ...attributes] = line.split(";").map((part) => part.trim());
      const [name = "", ...value] = pair.split("=");

      const attribute = (wanted: string): string | undefined =>
        attributes
          .find((entry) => entry.toLowerCase().split("=")[0] === wanted)
          ?.split("=")
          .slice(1)
          .join("=");

      const domainAttribute = attribute("domain")?.replace(/^\./, "").toLowerCase();
      const maxAge = attribute("max-age");
      const expires = attribute("expires");
      const secure = attributes.some((entry) => entry.toLowerCase() === "secure");
      const path = attribute("path");
      const host = url.hostname;

      // A browser refuses a cookie for another host, and a `Secure` one from an insecure origin.
      if (domainAttribute !== undefined && host !== domainAttribute && !host.endsWith(`.${domainAttribute}`)) continue;

      if (secure && url.protocol !== "https:") continue;

      // RFC 6265bis §5.4: a prefixed name promises attributes, and a browser drops the cookie that does not keep it.
      if (name.startsWith("__Secure-") && !secure) continue;

      if (name.startsWith("__Host-") && (!secure || domainAttribute !== undefined || path !== "/")) continue;

      const cookie: StoredCookie = {
        name,
        value: value.join("="),
        domain: domainAttribute ?? host,
        hostOnly: domainAttribute === undefined,
        path: path?.startsWith("/") === true ? path : defaultPath(url.pathname),
        secure,
        expiresAt:
          maxAge !== undefined
            ? Date.now() + Number(maxAge) * 1000
            : expires === undefined
              ? undefined
              : Date.parse(expires),
      };

      jar.set(key(cookie), cookie);
    }

    live();
  };

  const header = (url: URL): string =>
    live()
      .filter(
        (cookie) =>
          domainMatches(url.hostname, cookie) &&
          pathMatches(url.pathname, cookie.path) &&
          (!cookie.secure || url.protocol === "https:"),
      )
      .sort((a, b) => b.path.length - a.path.length)
      .map((cookie) => `${cookie.name}=${cookie.value}`)
      .join("; ");

  return {
    /** Stores the cookies `response` to a request for `url` sets, and drops the ones it deletes. */
    absorb,
    /** The live cookies by name (what the browser stores, whatever URL they would be sent to). */
    get cookies(): Map<string, string> {
      return new Map(live().map((cookie) => [cookie.name, cookie.value]));
    },
    /** The cookie jar's stored cookies, `Path` and all. */
    stored: (): ReadonlyArray<StoredCookie> => live(),
    /** `GET` without following redirects, as a browser does: `Accept: text/html` unless `headers` say otherwise. */
    get: async (url: string, headers: Record<string, string> = {}): Promise<Response> => {
      const target = new URL(url);
      const cookie = header(target);
      const requestHeaders = new Headers(headers);

      if (cookie !== "") requestHeaders.set("cookie", cookie);

      // A browser asks for a page this way (a script's `fetch()` sends `Sec-Fetch-Mode: cors`; `curl` sends `*/*`).
      if (!requestHeaders.has("accept")) requestHeaders.set("accept", "text/html,application/xhtml+xml,*/*;q=0.8");
      const response = await app.request(upstream(target), { headers: requestHeaders });

      absorb(response, target);

      return response;
    },
  };
};

/** Far above the fake seconds any login sleeps through, so only a hang reaches it. */
const MAX_PUMPS = 1_000_000;

/** WebCrypto calls that have not settled: real work off the event loop, which fake time must not overtake. */
let pendingCrypto = 0;

const { subtle } = crypto;

for (const method of [
  "decrypt",
  "deriveKey",
  "digest",
  "encrypt",
  "exportKey",
  "importKey",
  "sign",
  "verify",
] as const) {
  const original: (...args: never[]) => Promise<unknown> = subtle[method].bind(subtle);

  Object.defineProperty(subtle, method, {
    configurable: true,
    writable: true,
    value: async (...args: never[]): Promise<unknown> => {
      pendingCrypto += 1;

      try {
        return await original(...args);
      } finally {
        pendingCrypto -= 1;
      }
    },
  });
}

/**
 * The browser's `fetch` runs on fake time: let the middleware's sleeps elapse (a second at a time) until `work` is
 * done. Fails when it is still pending after `MAX_PUMPS` rounds, instead of spinning on after a hang.
 */
export const pump = async <T>(work: Promise<T>): Promise<T> => {
  let settled = false;

  const guarded = work.finally(() => {
    settled = true;
  });

  for (let round = 0; !settled; round += 1) {
    if (round >= MAX_PUMPS) throw new Error(`pump: still pending after ${MAX_PUMPS} rounds`);

    // On a loaded machine a signature takes longer than a round: a fake second then would time out a healthy request.
    if (pendingCrypto === 0 && vi.getTimerCount() > 0) await vi.advanceTimersByTimeAsync(1000);
    await new Promise((resolve) => setImmediate(resolve));
  }

  return guarded;
};
