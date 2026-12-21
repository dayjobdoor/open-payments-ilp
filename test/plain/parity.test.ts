/** Every plain entry exports the names of its Effect counterpart; the differences are listed here, and only here. */
import { describe, expect, expectTypeOf, it } from "vite-plus/test";
import * as betterAuth from "../../src/better-auth";
import * as gnap from "../../src/gnap";
import * as gnapServer from "../../src/gnap/server";
import * as gnapServerTesting from "../../src/gnap/server/testing";
import * as httpSignatures from "../../src/http-signatures";
import * as ildcp from "../../src/ildcp";
import * as ilp from "../../src/ilp";
import * as openPayments from "../../src/open-payments";
import * as stream from "../../src/stream";
import * as webhooks from "../../src/webhooks";
import * as plainStream from "../../src/plain/stream";
import * as plainIlp from "../../src/plain/ilp";
import { plainEntries } from "./entries";

interface Parity {
  readonly effect: object;
  /** Names only the Effect entry has. */
  readonly lacks?: ReadonlyArray<string>;
  /** Names only the plain entry has. */
  readonly adds?: ReadonlyArray<string>;
  /** Functions that need no wrapper: the very same ones. */
  readonly same?: ReadonlyArray<string>;
}

/** The ilp-packet spellings of the packet codecs, by the codec each one is. */
const ILP_PACKET_NAMES = {
  deserializeIlpFulfill: "deserializeFulfill",
  deserializeIlpPacket: "deserializePacket",
  deserializeIlpPrepare: "deserializePrepare",
  deserializeIlpReject: "deserializeReject",
  deserializeIlpReply: "deserializeReply",
  serializeIlpFulfill: "serializeFulfill",
  serializeIlpPrepare: "serializePrepare",
  serializeIlpReject: "serializeReject",
  serializeIlpReply: "serializeReply",
} as const;

const parity: Record<keyof typeof plainEntries, Parity> = {
  // README: `revokeUserGrants` already returns a Promise in the main entry.
  "plain/better-auth": { effect: betterAuth, lacks: ["revokeUserGrants"] },
  "plain/gnap": { effect: gnap },
  "plain/gnap/server": { effect: gnapServer, same: ["bindingFromRequest"] },
  "plain/gnap/server/testing": { effect: gnapServerTesting },
  "plain/http-signatures": { effect: httpSignatures },
  "plain/ildcp": { effect: ildcp, adds: ["IlpCodecError"], same: ["serveIldcp"] },
  // README: the OER primitives stay Result-based.
  "plain/ilp": {
    effect: ilp,
    lacks: ["OerReader", "OerWriter", "readOer", "writeOer"],
    adds: Object.keys(ILP_PACKET_NAMES),
    same: ["isValidIlpAddress"],
  },
  "plain/open-payments": { effect: openPayments },
  "plain/stream": { effect: stream, same: ["planStreamChunks"] },
  "plain/webhooks": { effect: webhooks },
};

const isErrorClass = (value: unknown): boolean => value instanceof Function && value.prototype instanceof Error;

describe.each(Object.entries(parity))(
  "%s mirrors its Effect entry",
  (name, { effect, lacks = [], adds = [], same = [] }) => {
    const plain = new Map(Object.entries(Object(Reflect.get(plainEntries, name))));
    const original = new Map(Object.entries(effect));

    it("exports the same names, but for the listed ones", () => {
      expect([...original.keys()].filter((key) => !plain.has(key)).sort()).toEqual([...lacks].sort());
      expect([...plain.keys()].filter((key) => !original.has(key)).sort()).toEqual([...adds].sort());
    });

    it("re-exports constants, error classes and unwrapped functions themselves, so `instanceof` works across both", () => {
      for (const [key, value] of original) {
        if (!plain.has(key)) continue;

        if (!(value instanceof Function) || isErrorClass(value) || same.includes(key)) {
          expect(plain.get(key), key).toBe(value);
        }
      }
    });
  },
);

it("spells the packet codecs of /plain/ilp as ilp-packet does, each being its codec", () => {
  for (const [alias, codec] of Object.entries(ILP_PACKET_NAMES)) {
    expect(Reflect.get(plainIlp, alias), alias).toBe(Reflect.get(plainIlp, codec));
  }
});

it("exports the types of /stream, including the options of decryptStreamPacket", () => {
  expectTypeOf<plainStream.DecryptStreamPacketOptions>().toEqualTypeOf<stream.DecryptStreamPacketOptions>();
  expectTypeOf<plainStream.ExpectedStreamPacket>().toEqualTypeOf<stream.ExpectedStreamPacket>();
  expectTypeOf<plainStream.StreamPacket>().toEqualTypeOf<stream.StreamPacket>();
  expectTypeOf<plainStream.StreamReceipt>().toEqualTypeOf<stream.StreamReceipt>();
  expectTypeOf<plainStream.StreamFrame>().toEqualTypeOf<stream.StreamFrame>();
  expectTypeOf<plainStream.StreamCredentials>().toEqualTypeOf<stream.StreamCredentials>();
  expectTypeOf<plainStream.BuildStreamPrepareOptions>().toEqualTypeOf<stream.BuildStreamPrepareOptions>();

  // Control: the comparison fails for types that differ.
  expectTypeOf<plainStream.StreamPacket>().not.toEqualTypeOf<plainStream.StreamReceipt>();

  // The third argument of `decryptStreamPacket` is the very options type that is exported.
  expectTypeOf<Parameters<typeof plainStream.decryptStreamPacket>[2]>().toEqualTypeOf<
    plainStream.DecryptStreamPacketOptions | undefined
  >();
});
