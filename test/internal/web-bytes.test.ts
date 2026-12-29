import { describe, expect, it } from "vite-plus/test";
import { owned } from "../../src/internal/web-bytes";

describe("owned", () => {
  it("returns an ArrayBuffer-backed array itself, view included", () => {
    const bytes = Uint8Array.of(1, 2, 3);
    const view = bytes.subarray(1);

    expect(owned(bytes)).toBe(bytes);
    expect(owned(view)).toBe(view);
  });

  it("copies an array backed by a resizable ArrayBuffer, which WebCrypto refuses on Bun", () => {
    // @ts-expect-error -- `lib` is ES2023; resizable buffers came with ES2024.
    const resizable = new Uint8Array(new ArrayBuffer(4, { maxByteLength: 8 }));
    resizable.set([9, 8, 7, 6]);
    const copy = owned(resizable);

    expect(copy).toEqual(Uint8Array.of(9, 8, 7, 6));
    expect(copy.buffer).not.toBe(resizable.buffer);
    expect("resizable" in copy.buffer && copy.buffer.resizable).toBe(false);
  });

  it("copies an array backed by a SharedArrayBuffer into an ArrayBuffer-backed one", () => {
    const shared = new Uint8Array(new SharedArrayBuffer(4));
    shared.set([9, 8, 7, 6]);
    const copy = owned(shared.subarray(1, 3));

    expect(copy).toEqual(Uint8Array.of(8, 7));
    expect(copy.buffer).toBeInstanceOf(ArrayBuffer);

    shared[1] = 0;

    expect(copy[0]).toBe(8);
  });
});
