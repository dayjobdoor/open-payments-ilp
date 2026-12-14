/**
 * Adapter between caller-supplied `Uint8Array<ArrayBufferLike>` and WebCrypto's `Uint8Array<ArrayBuffer>`.
 * @internal Not exported from any public entry point.
 */

/**
 * Narrowing `bytes.buffer` does not narrow the type argument of `bytes` itself, so the check is a predicate on `bytes`.
 */
const isArrayBufferBacked = (bytes: Uint8Array): bytes is Uint8Array<ArrayBuffer> =>
  bytes.buffer instanceof ArrayBuffer;

/** Returns `bytes` itself when it is `ArrayBuffer`-backed, otherwise a copy (e.g. `SharedArrayBuffer` views). */
export function owned(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return isArrayBufferBacked(bytes) ? bytes : new Uint8Array(bytes);
}
