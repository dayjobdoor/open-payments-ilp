import * as Effect from "effect/Effect";
import * as Tracer from "effect/Tracer";

export interface RecordedSpan {
  readonly name: string;
  readonly kind: Tracer.SpanKind;
  readonly attributes: ReadonlyMap<string, unknown>;
}

/**
 * Runs `effect` under a tracer that records every span it opens, through the public `Span.attribute` only (Effect's
 * native span keeps its attributes in a private field).
 */
export const traced = async <A, E>(effect: Effect.Effect<A, E>) => {
  const spans: Array<RecordedSpan> = [];
  const tracer = Tracer.make({
    span(options) {
      const span = Tracer.nativeTracer.span(options);
      const attributes = new Map<string, unknown>();
      const write = span.attribute.bind(span);

      span.attribute = (key, value) => {
        attributes.set(key, value);
        write(key, value);
      };
      spans.push({ name: options.name, kind: options.kind, attributes });

      return span;
    },
  });
  const exit = await Effect.runPromiseExit(Effect.withTracer(effect, tracer));

  return { exit, spans };
};
