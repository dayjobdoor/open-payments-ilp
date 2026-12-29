import * as Effect from "effect/Effect";
import { HttpSignatureError } from "../http-signatures/errors";
import * as digest from "../http-signatures/digest";
import * as keys from "../http-signatures/keys";
import * as signatureBase from "../http-signatures/signature-base";
import * as signing from "../http-signatures/sign";
import * as structuredFields from "../http-signatures/structured-fields";
import * as verification from "../http-signatures/verify";
import { attemptResolver, sync, task, type Sync, type Task } from "../internal/plain";

/**
 * Promise flavour of `open-payments-ilp/http-signatures` (RFC 9421, Ed25519): async functions return a `Promise` that
 * rejects with `HttpSignatureError`, and the codecs return the value and throw it. Keys are WebCrypto keys, JWKs or
 * PKCS#8 PEM strings; nothing reads the file system.
 */

export { HttpSignatureError, type HttpSignatureErrorReason } from "../http-signatures/errors";
export { type SignatureParams, type SignatureParamValue, type SignedMessage } from "../http-signatures/signature-base";
export {
  type SfBareItem,
  type SfDictionary,
  type SfInnerList,
  type SfItem,
  type SfParams,
} from "../http-signatures/structured-fields";
export { SIGNATURE_REPLAY_WINDOW_SECONDS, type VerifiedSignature } from "../http-signatures/verify";
export { type SignOptions, type SigningKey } from "../http-signatures/sign";
export { type PrivateKeyInput } from "../http-signatures/keys";

/** Builds the RFC 9421 signature base; throws `HttpSignatureError` for a missing header or an invalid component. */
export const createSignatureBase: Sync<typeof signatureBase.createSignatureBase> = /* @__PURE__ */ sync(
  signatureBase.createSignatureBase,
);
/** Serializes the `@signature-params` value; throws `HttpSignatureError` for an invalid component or parameter. */
export const serializeSignatureParams: Sync<typeof signatureBase.serializeSignatureParams> = /* @__PURE__ */ sync(
  signatureBase.serializeSignatureParams,
);
/** Parses an RFC 8941 Dictionary Structured Field; throws `HttpSignatureError` (`malformed`) on invalid input. */
export const parseDictionary: Sync<typeof structuredFields.parseDictionary> = /* @__PURE__ */ sync(
  structuredFields.parseDictionary,
);
/** Serializes an RFC 8941 Item; throws `HttpSignatureError` (`malformed`) for an invalid value or parameter. */
export const serializeItem: Sync<typeof structuredFields.serializeItem> = /* @__PURE__ */ sync(
  structuredFields.serializeItem,
);
/** Serializes an RFC 8941 Inner List; throws `HttpSignatureError` (`malformed`) for an invalid item or parameter. */
export const serializeInnerList: Sync<typeof structuredFields.serializeInnerList> = /* @__PURE__ */ sync(
  structuredFields.serializeInnerList,
);

export const generateEd25519KeyPair: Task<typeof keys.generateEd25519KeyPair> = /* @__PURE__ */ task(
  keys.generateEd25519KeyPair,
);
export const importEd25519PublicJwk: Task<typeof keys.importEd25519PublicJwk> = /* @__PURE__ */ task(
  keys.importEd25519PublicJwk,
);
export const importEd25519PrivateJwk: Task<typeof keys.importEd25519PrivateJwk> = /* @__PURE__ */ task(
  keys.importEd25519PrivateJwk,
);
export const importEd25519PrivateKeyPem: Task<typeof keys.importEd25519PrivateKeyPem> = /* @__PURE__ */ task(
  keys.importEd25519PrivateKeyPem,
);
export const exportPublicJwk: Task<typeof keys.exportPublicJwk> = /* @__PURE__ */ task(keys.exportPublicJwk);
/** Resolves a private `CryptoKey`, JWK or PKCS#8 PEM string to a signing key; rejects with `HttpSignatureError`. */
export const importPrivateKey: Task<typeof keys.importPrivateKey> = /* @__PURE__ */ task(keys.importPrivateKey);
export const createContentDigest: Task<typeof digest.createContentDigest> = /* @__PURE__ */ task(
  digest.createContentDigest,
);
export const verifyContentDigest: Task<typeof digest.verifyContentDigest> = /* @__PURE__ */ task(
  digest.verifyContentDigest,
);
export const signRequest: Task<typeof signing.signRequest> = /* @__PURE__ */ task(signing.signRequest);

type VerifyOptions = Parameters<typeof verification.verifyRequest>[1];

/**
 * Verifies the RFC 9421 signature on `request`. `resolveKey` maps a `keyid` to the signer's public JWK and may be
 * async. Returning `null`/`undefined` fails with `HttpSignatureError` reason `unknown-key`; an `HttpSignatureError` that
 * it throws is passed through with its own reason. Any other throw is a bug in the resolver: the returned promise
 * rejects with that error itself.
 */
export const verifyRequest = (
  request: Request,
  options: Omit<VerifyOptions, "resolveKey"> & {
    readonly resolveKey: (keyId: string) => JsonWebKey | null | undefined | Promise<JsonWebKey | null | undefined>;
  },
): Promise<verification.VerifiedSignature> =>
  Effect.runPromise(
    verification.verifyRequest(request, {
      ...options,
      resolveKey: (keyId) =>
        attemptResolver(() => options.resolveKey(keyId)).pipe(
          Effect.flatMap((jwk) =>
            jwk == null
              ? Effect.fail(new HttpSignatureError({ reason: "unknown-key", message: "Unknown keyid" }))
              : Effect.succeed(jwk),
          ),
        ),
    }),
  );
