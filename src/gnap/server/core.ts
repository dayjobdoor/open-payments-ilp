import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import { hashToken } from "../token";
import { getGrantClientIdentity, type ParsedClientField } from "../client-field";
import type { AccessItem, GrantAccessToken } from "../index";
import { HttpSignatureError } from "../../http-signatures/errors";
import { parseDictionary } from "../../http-signatures/structured-fields";
import { verifyRequest } from "../../http-signatures/verify";
import { encodeBase64Url } from "../../internal/bytes";
import { isOptionalNonNegative, MAX_SECONDS } from "../../internal/limits";
import type { JWK } from "../../open-payments/types";
import type { GnapServerConfig, TenantConfig } from "./config";
import { fetchClientKeys, selectKey } from "./client-keys";
import { fail, GnapRouteError } from "./http";
import type { GnapStore, GrantPatch, GrantRecord, TokenRecord } from "./store";

/** The configuration with defaults applied, shared by every handler. */
export interface Core {
  readonly config: GnapServerConfig;
  readonly store: GnapStore;
  /** `config.baseUrl` without trailing slash. */
  readonly baseUrl: string;
  /** The path of `baseUrl` without trailing slash (`""` at the origin root). */
  readonly basePath: string;
  /** Whether `baseUrl` is `https:`: its cookies are `Secure`. */
  readonly secure: boolean;
  readonly now: () => number;
  readonly generateToken: () => string;
  readonly waitSeconds: number;
  readonly accessTokenExpiresInSeconds: number;
  readonly interactionExpiresInSeconds: number;
  readonly maxBodyBytes: number;
}

/** 256 random bits as base64url. */
const randomToken = (): string => encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));

/** A lifetime in seconds: unset, or a whole number from `min` to {@link MAX_SECONDS} (it becomes a cookie `Max-Age`). */
const isSecondsOption = (value: number | undefined, min: number): boolean =>
  value === undefined || (Number.isSafeInteger(value) && value >= min && value <= MAX_SECONDS);

/** An absolute `http(s)` URL that can be extended with a path: no credentials, query or fragment. */
const isBaseUrl = (baseUrl: string): boolean => {
  if (!URL.canParse(baseUrl) || /[?#]/.test(baseUrl)) return false;
  const { protocol, username, password } = new URL(baseUrl);

  return (protocol === "https:" || protocol === "http:") && username === "" && password === "";
};

const invalid = (option: string, requirement: string): RangeError =>
  new RangeError(`GnapServerConfig.${option} must be ${requirement}`);

/**
 * Refuses a configuration that would switch a protection off (a body cap, the `wait` throttle, token and interaction
 * expiry) or build wrong URLs, when the server is created rather than on the first request. `baseUrl` is checked when
 * given (the Better Auth plugin learns it per request).
 */
export const validateConfig = (
  config: Omit<GnapServerConfig, "baseUrl" | "store"> & { readonly baseUrl?: string },
): void => {
  if (config.baseUrl !== undefined && !isBaseUrl(config.baseUrl)) {
    throw invalid("baseUrl", "an absolute http(s) URL without credentials, query or fragment");
  }

  if (!isOptionalNonNegative(config.maxBodyBytes)) {
    throw invalid("maxBodyBytes", "a finite number of at least 0");
  }

  if (!isSecondsOption(config.waitSeconds, 0)) {
    throw invalid("waitSeconds", `an integer from 0 to ${MAX_SECONDS}`);
  }

  if (!isSecondsOption(config.accessTokenExpiresInSeconds, 1)) {
    throw invalid("accessTokenExpiresInSeconds", `an integer from 1 to ${MAX_SECONDS}`);
  }

  if (!isSecondsOption(config.interaction?.expiresInSeconds, 1)) {
    throw invalid("interaction.expiresInSeconds", `an integer from 1 to ${MAX_SECONDS}`);
  }

  if (config.finishHashEncoding !== undefined && !["base64", "base64url"].includes(config.finishHashEncoding)) {
    throw invalid("finishHashEncoding", '"base64" or "base64url"');
  }
};

/** The configuration with defaults applied; throws a `RangeError` for one that {@link validateConfig} refuses. */
export const createCore = (config: GnapServerConfig): Core => {
  validateConfig(config);
  const baseUrl = config.baseUrl.replace(/\/+$/, "");

  return {
    config,
    store: config.store,
    baseUrl,
    basePath: new URL(baseUrl).pathname.replace(/\/+$/, ""),
    secure: new URL(baseUrl).protocol === "https:",
    now: () => {
      const time = (config.clock ?? (() => new Date()))().getTime();

      // An Invalid Date would make every expiry and `wait` comparison false, so nothing would expire: refuse the request.
      if (!Number.isFinite(time)) throw new RangeError("GnapServerConfig.clock returned an Invalid Date");

      return time;
    },
    generateToken: config.generateToken ?? randomToken,
    // RFC 9635 §3.1: `wait` SHOULD NOT be less than five seconds.
    waitSeconds: Math.max(5, config.waitSeconds ?? 5),
    accessTokenExpiresInSeconds: config.accessTokenExpiresInSeconds ?? 600,
    interactionExpiresInSeconds: config.interaction?.expiresInSeconds ?? 600,
    maxBodyBytes: config.maxBodyBytes ?? 64 * 1024,
  };
};

/** The path of `request` below the base path (`""` for the root), or `null` when it is outside it. */
export const relativePath = (core: Core, request: Request): string | null => {
  const { pathname } = new URL(request.url);

  if (!pathname.startsWith(core.basePath)) return null;
  const rest = pathname.slice(core.basePath.length);

  return rest === "" || rest.startsWith("/") ? rest : null;
};

/**
 * The URL the client addressed, rebuilt from `baseUrl`: signature bases use what the server told the client, not
 * whatever proxy-rewritten URL reached the handler.
 */
const publicUrl = (core: Core, request: Request): string => {
  const rest = relativePath(core, request);

  return rest === null ? request.url : `${core.baseUrl}${rest}${new URL(request.url).search}`;
};

/** The `sig1` member of the structured-field dictionary in header `name` of `request`. */
const sig1Of = (request: Request, name: string) => {
  const parsed = parseDictionary(request.headers.get(name) ?? "");

  return Result.isSuccess(parsed) ? parsed.success.find(([label]) => label === "sig1")?.[1] : undefined;
};

/**
 * Whether `request` has a usable `sig1` in `Signature-Input` but none in `Signature`. Rafiki's `validateSignatureHeaders`
 * reads `Signature-Input` and `Content-Digest` only, so such a `Signature` fails verification afterwards.
 */
const onlySignatureIsBroken = (request: Request): boolean => {
  const input = sig1Of(request, "signature-input");
  const signature = sig1Of(request, "signature");

  return (
    input !== undefined &&
    "items" in input &&
    (signature === undefined || "items" in signature || signature.value.type !== "binary")
  );
};

const signatureFailure = (request: Request, error: HttpSignatureError): GnapRouteError =>
  error.reason === "unknown-key"
    ? new GnapRouteError({ status: 400, code: "invalid_client", description: "could not determine client" })
    : new GnapRouteError({
        status: 401,
        code: "invalid_client",
        description:
          // Rafiki's `validateSignatureHeaders` also checks the body against `Content-Digest`.
          (error.reason === "missing" || error.reason === "malformed" || error.reason === "digest-mismatch") &&
          !onlySignatureIsBroken(request)
            ? "invalid signature headers"
            : "invalid signature",
      });

/** `401 invalid_client` unless the request carries `Signature` and `Signature-Input`. */
export const requireSignatureHeaders = (request: Request): Effect.Effect<void, GnapRouteError> =>
  request.headers.has("signature") && request.headers.has("signature-input")
    ? Effect.void
    : fail(401, "invalid_client", "invalid signature headers");

/** Signatures of one request tried at most: each costs a verification, and the header is attacker-sized. */
const MAX_SIGNATURE_LABELS = 3;

/** Signature labels of `request` to try: `sig1` (what Open Payments clients use) first, then a few others. */
const signatureLabels = (request: Request): ReadonlyArray<string> => {
  const parsed = parseDictionary(request.headers.get("signature-input") ?? "");
  const labels = Result.isSuccess(parsed) ? parsed.success.map(([label]) => label) : [];

  return ["sig1", ...labels.filter((label) => label !== "sig1")].slice(0, MAX_SIGNATURE_LABELS);
};

/**
 * Verifies the RFC 9421 signature of `request` as `identity`, against the body already read. Any one acceptable
 * signature of several suffices (RFC 9635 §7.3.1), but at most the first three labels are tried; a `nonce` may be used
 * once per client (a replay is `401`).
 */
export const verifyClient = (
  core: Core,
  request: Request,
  identity: ParsedClientField,
  body: Uint8Array<ArrayBuffer>,
): Effect.Effect<void, GnapRouteError> =>
  Effect.gen(function* () {
    // The client's keys are looked up once per request, however many signatures are tried (a failure is kept too).
    const clientKeys = yield* Effect.cached(
      identity.jwk === undefined
        ? (core.config.resolveClientKeys ?? fetchClientKeys(core.config.fetch))(identity.client)
        : Effect.succeed<ReadonlyArray<JWK>>([identity.jwk]),
    );

    let failure: HttpSignatureError | undefined;

    for (const label of signatureLabels(request)) {
      const result = yield* Effect.result(
        verifyRequest(
          new Request(publicUrl(core, request), {
            method: request.method,
            headers: request.headers,
            ...(body.byteLength > 0 && { body }),
          }),
          {
            label,
            resolveKey: (keyId) => Effect.flatMap(clientKeys, (candidates) => selectKey(candidates, keyId)),
            clock: () => new Date(core.now()),
            // The body was already read within this limit; the verifier's own cap must not be the smaller one.
            maxBodyBytes: core.maxBodyBytes,
          },
        ),
      );

      if (Result.isFailure(result)) {
        // The first failure (`sig1`'s) is the one worth reporting.
        failure ??= result.failure;
        continue;
      }

      const { keyId, nonce, replayWindowSeconds } = result.success;

      if (nonce === undefined) return;
      const now = core.now();

      // The nonce is only remembered once the signature verified, so nobody can burn another client's nonces. A `keyid`
      // is the client's own choice, so the client identity is part of the key: two clients may both use `key-1`.
      const client = identity.client ?? `jwk:${identity.jwk.x}`;

      if (yield* core.store.claimNonce(`${client}\n${keyId}\n${nonce}`, now + replayWindowSeconds * 1000, now)) {
        return;
      }

      return yield* fail(401, "invalid_client", "invalid signature");
    }

    return yield* failure === undefined
      ? fail(401, "invalid_client", "invalid signature headers")
      : Effect.fail(signatureFailure(request, failure));
  });

/**
 * Changes a grant atomically, starting from `initial` (already read by the caller: no extra round trip). `decide`
 * sees the grant and returns the patch (or fails); if somebody else changed the grant meanwhile, the write loses and
 * `decide` runs again on the freshly read grant: three attempts in all, then `500`.
 */
export const updateGrant = <E>(
  core: Core,
  initial: GrantRecord,
  decide: (grant: GrantRecord) => Effect.Effect<GrantPatch, E>,
): Effect.Effect<GrantRecord, E | GnapRouteError> =>
  Effect.gen(function* () {
    let grant: GrantRecord | null = initial;

    for (let attempt = 0; attempt < 3; attempt += 1) {
      if (attempt > 0) grant = yield* core.store.findGrant("id", initial.id);

      if (grant === null) return yield* fail(404, "invalid_continuation", "grant not found");
      const patch = { ...(yield* decide(grant)), updatedAt: core.now() };

      if (yield* core.store.updateGrant(grant.id, grant.version, patch)) {
        return { ...grant, ...patch, version: grant.version + 1 };
      }
    }

    return yield* fail(500, "request_denied", "internal server error");
  });

/**
 * The identity provider settings that apply to a grant of `tenantId`: the top-level `interaction.consentUrl` and
 * `idpSecret` for the single-tenant server (`null`), `tenants(tenantId)` otherwise. `null` when the tenant is unknown.
 */
export const tenantConfig = (core: Core, tenantId: string | null): Effect.Effect<TenantConfig | null> =>
  tenantId === null
    ? Effect.succeed({
        ...(core.config.interaction?.consentUrl !== undefined && { consentUrl: core.config.interaction.consentUrl }),
        ...(core.config.idpSecret !== undefined && { idpSecret: core.config.idpSecret }),
      })
    : // A hook that is a plain lookup answers `undefined` for a tenant it does not know: that is no tenant either.
      Effect.map(core.config.tenants?.(tenantId) ?? Effect.succeed(null), (tenant) => tenant ?? null);

/**
 * The URL the grant request was POSTed to (`baseUrl` as configured, trailing slash included, or the tenant's URL below
 * it): the grant endpoint the interaction finish `hash` is computed over, as in Rafiki.
 */
export const grantEndpoint = (core: Core, grant: GrantRecord): string => {
  if (grant.tenantId === null) return core.config.baseUrl;
  // As a client writes it: only what would end or split the segment is escaped here, the rest as `URL` does it.
  // `encodeURIComponent` would also escape `:` or `@`, which a URL keeps, and the client would compute another hash.
  const segment = grant.tenantId.replace(/[%/\\?#]/g, encodeURIComponent);

  return `${core.baseUrl}${new URL(`http://tenant/${segment}`).pathname}`;
};

/** The identity a stored grant's requests must be signed by. */
export const grantIdentity = (grant: GrantRecord): Effect.Effect<ParsedClientField, never> => {
  const identity = getGrantClientIdentity({ client: grant.client, jwk: grant.jwk });

  // A stored grant always has one of the two: `parseClientField` refuses a request with neither.
  return Result.isSuccess(identity) ? Effect.succeed(identity.success) : Effect.die("grant without client identity");
};

/** A freshly stored access token: its record id (to undo it) and the wire form; the plaintext is never stored. */
export interface IssuedToken {
  readonly id: string;
  readonly token: GrantAccessToken;
}

/** What a token carries: its access items and its `label` (`null`: none). */
interface TokenSpec {
  readonly access: ReadonlyArray<AccessItem>;
  readonly label: string | null;
}

/** Whether the store persists the optional record fields (see {@link GnapStore.extendedRecords}). */
export const hasExtendedRecords = (core: Core): boolean => core.store.extendedRecords === true;

/** Whether the store persists the browser binding of an interaction (see {@link GnapStore.interactionBinding}). */
export const hasInteractionBinding = (core: Core): boolean => core.store.interactionBinding === true;

/** Whether the store persists what the owner is told about the client (see {@link GnapStore.clientDisplay}). */
export const hasClientDisplay = (core: Core): boolean => core.store.clientDisplay === true;

/** Issues one token for `grant`: of the grant's access and label unless `spec` says otherwise. */
export const issueToken = (
  core: Core,
  grant: GrantRecord,
  spec: TokenSpec = { access: grant.access, label: grant.label },
): Effect.Effect<IssuedToken> =>
  Effect.gen(function* () {
    const now = core.now();
    const value = core.generateToken();

    const record: TokenRecord = {
      id: crypto.randomUUID(),
      grantId: grant.id,
      valueHash: yield* hashToken(value),
      managementId: crypto.randomUUID(),
      expiresAt: now + core.accessTokenExpiresInSeconds * 1000,
      revokedAt: null,
      createdAt: now,
      // A store that drops the optional fields never sees them: the token then carries the grant's access.
      ...(hasExtendedRecords(core) && { access: spec.access, label: spec.label }),
    };

    yield* core.store.createToken(record);

    return {
      id: record.id,
      token: {
        value,
        manage: `${core.baseUrl}/token/${record.managementId}`,
        expires_in: core.accessTokenExpiresInSeconds,
        access: [...spec.access],
        ...(spec.label !== null && { label: spec.label }),
      },
    };
  });
