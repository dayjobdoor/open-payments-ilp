/**
 * URL helpers shared by `gnap/server`, `hono` and `open-payments`. Web Standards only.
 * @internal Not exported from any public entry point.
 */

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Whether a WHATWG `URL.hostname` is one of the three canonical loopback names `localhost`, `127.0.0.1` and `[::1]`
 * (IPv6 literals keep their brackets). Other loopback spellings (`127.0.0.2`, `foo.localhost`, `[::ffff:7f00:1]`)
 * are not matched.
 */
export const isLoopbackHost = (hostname: string): boolean => LOOPBACK_HOSTS.has(hostname);

/**
 * Whether `uri` is HTTPS, or local to the user's browser. Narrower than RFC 9635 §2.5.2.1 and §4.1.1, which also allow
 * an application-specific scheme.
 */
export const isSecureUri = (uri: string): boolean => {
  if (!URL.canParse(uri)) return false;
  const { protocol, hostname } = new URL(uri);

  return protocol === "https:" || (protocol === "http:" && isLoopbackHost(hostname));
};

/**
 * Whether `uri` may be the callback of a grant here: absolute and without fragment (RFC 9635 §2.5.2), and
 * {@link isSecureUri}: an application-specific scheme is refused although §2.5.2.1 allows it (docs/requirements.md).
 * The text is checked for `#`: `URL.hash` is `""` for a bare one.
 */
export const isCallbackUri = (uri: string): boolean => isSecureUri(uri) && !uri.includes("#");
