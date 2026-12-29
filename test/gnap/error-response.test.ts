import { describe, expect, expectTypeOf, it } from "vite-plus/test";
import { gnapErrorBody, type GnapErrorCode } from "../../src/gnap/index";

describe("gnapErrorBody", () => {
  it("nests the code and description the way auth-server.yaml does", () => {
    expect(gnapErrorBody("invalid_client", "bad key")).toEqual({
      error: { code: "invalid_client", description: "bad key" },
    });
  });

  it("accepts codes outside the GNAP registry", () => {
    expect(gnapErrorBody("not_found", "tenant not found").error.code).toBe("not_found");
  });
});

describe("GnapErrorCode", () => {
  // The "GNAP Error Codes" registry of RFC 9635 §10.15.2 and the "GNAP RS-Facing Error Codes" of RFC 9767 §5.9.
  // Checked by the type checker only: a code added to or dropped from the union stops the check of this file.
  const registry = [
    "invalid_request",
    "invalid_client",
    "invalid_interaction",
    "invalid_flag",
    "invalid_rotation",
    "key_rotation_not_supported",
    "invalid_continuation",
    "user_denied",
    "request_denied",
    "unknown_user",
    "unknown_interaction",
    "too_fast",
    "too_many_attempts",
    "invalid_resource_server",
    "invalid_access",
  ] as const;

  it("is exactly the codes of the two registries", () => {
    expectTypeOf<(typeof registry)[number]>().toEqualTypeOf<GnapErrorCode>();
    // @ts-expect-error control: the registry with one code missing must not match.
    expectTypeOf<Exclude<(typeof registry)[number], "invalid_access">>().toEqualTypeOf<GnapErrorCode>();
  });
});
