/**
 * Adapter between caller-supplied `Uint8Array<ArrayBufferLike>` and WebCrypto's `Uint8Array<ArrayBuffer>`.
 * @internal Not exported from any public entry point.
 */

/**
 * Whether every runtime's WebCrypto takes `bytes`: none takes a view of a `SharedArrayBuffer`, Bun none of a resizable
 * `ArrayBuffer`. Narrowing `bytes.buffer` does not narrow the type argument of `bytes` itself, hence the predicate.
 */
const isUsable = (bytes: Uint8Array): bytes is Uint8Array<ArrayBuffer> =>
  bytes.buffer instanceof ArrayBuffer && !("resizable" in bytes.buffer && bytes.buffer.resizable === true);

/** Returns `bytes` itself when WebCrypto takes it as it is, otherwise a copy. */
export function owned(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return isUsable(bytes) ? bytes : new Uint8Array(bytes);
}
