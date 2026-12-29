import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import { buildFinishUrl, computeInteractionHash } from "../interaction";
import { hashToken } from "../token";
import { constantTimeEqualText } from "../../internal/bytes";
import type { ConsentUrlParams, InteractionDetails } from "./config";
import { grantEndpoint, hasInteractionBinding, tenantConfig, updateGrant, type Core } from "./core";
import { fail, redirect, report, respond, GnapRouteError, type ParamHandler } from "./http";
import { postFinish } from "./push";
import type { ClientDisplayRecord, GrantPatch, GrantRecord, GrantState } from "./store";

interface InteractionParams {
  readonly id: string;
  readonly nonce: string;
}

/**
 * The interaction columns of a grant, read once. The server writes them together, so a row with only some of them
 * (a store that dropped one) is refused as an unknown interaction instead of being finished with empty nonces.
 */
export interface Interaction {
  readonly id: string;
  readonly nonce: string;
  readonly ref: string;
  /** Epoch milliseconds. */
  readonly expiresAt: number;
  /** How the client hears the outcome; `null` when it polls. */
  readonly finish: InteractionFinish | null;
}

interface InteractionFinish {
  /** `redirect` sends the owner's browser to `uri`; `push` POSTs the result there (RFC 9635 §2.5.2.2). */
  readonly method: "redirect" | "push";
  readonly uri: string;
  readonly clientNonce: string;
  readonly hashMethod: NonNullable<GrantRecord["finishHashMethod"]>;
}

/** The {@link Interaction} of `grant`, or `null` when its interaction columns are absent or incomplete. */
export const interactionOf = (grant: GrantRecord): Interaction | null => {
  const { interactId: id, interactNonce: nonce, interactRef: ref, interactExpiresAt: expiresAt } = grant;

  if (id === null || nonce === null || ref === null || expiresAt === null) return null;
  if (grant.finishUri === null) return { id, nonce, ref, expiresAt, finish: null };
  if (grant.clientNonce === null) return null;

  return {
    id,
    nonce,
    ref,
    expiresAt,
    finish: {
      method: grant.finishMethod === "push" ? "push" : "redirect",
      uri: grant.finishUri,
      clientNonce: grant.clientNonce,
      hashMethod: grant.finishHashMethod ?? "sha-256",
    },
  };
};

/** The name the owner is shown for a client whose display was not kept: the host of its wallet address. */
export const clientNameOf = (client: string): string => (URL.canParse(client) ? new URL(client).hostname : client);

/** What the owner is told about the client of `grant`, whose wallet address is `client`: as stored, else its host. */
export const clientDisplayOf = (grant: GrantRecord, client: string): ClientDisplayRecord =>
  grant.clientDisplay ?? { name: clientNameOf(client) };

/** An interaction found by `interactId` + `nonce`, with the wallet address of the client the owner is asked about. */
interface Found {
  readonly grant: GrantRecord;
  readonly interaction: Interaction;
  readonly client: string;
}

/** The interaction `interactId` + `nonce` name, whatever state its grant is in. */
const findInteraction = (
  core: Core,
  interactId: string,
  nonce: string,
  status = 404,
): Effect.Effect<Found, GnapRouteError> =>
  Effect.gen(function* () {
    const grant = yield* core.store.findGrant("interactId", interactId);
    const interaction = grant === null ? null : interactionOf(grant);

    if (
      grant === null ||
      interaction === null ||
      grant.client === null ||
      !constantTimeEqualText(nonce, interaction.nonce)
    ) {
      return yield* fail(status, "unknown_interaction", "unknown interaction");
    }

    return { grant, interaction, client: grant.client };
  });

/** The finish of a client the owner's browser is sent back to; `null` for a client that polls or is pushed. */
const redirectFinish = (interaction: Interaction): InteractionFinish | null =>
  interaction.finish?.method === "redirect" ? interaction.finish : null;

/**
 * Whether `current` is still the interaction `seen` was read from. A `PATCH /continue/:id` keeps a grant `PENDING` but
 * issues a new interaction (id and nonce) for a different request, so a decision that lost an optimistic-lock race
 * must not be applied to whatever the grant has become: the owner decided on what `seen` named.
 */
const sameInteraction = (current: GrantRecord, seen: GrantRecord): boolean =>
  current.interactId === seen.interactId && current.interactNonce === seen.interactNonce;

const isExpired = (core: Core, interaction: Interaction): boolean => core.now() >= interaction.expiresAt;

/** What the owner decided (Rafiki's interaction state), whether or not `/finish` has recorded it on the grant yet. */
const decisionOf = (state: GrantState): InteractionDetails["state"] =>
  state === "ACCEPTED" || state === "APPROVED" || state === "FINALIZED"
    ? "APPROVED"
    : state === "DENIED" || state === "REJECTED"
      ? "DENIED"
      : "PENDING";

const detailsOf = ({ grant, interaction, client }: Found): InteractionDetails => {
  const { name, displayUri } = clientDisplayOf(grant, client);

  return {
    grantId: grant.id,
    client,
    clientName: name,
    clientUri: client,
    ...(displayUri !== undefined && { clientDisplayUri: displayUri }),
    access: grant.access,
    ...(grant.subject !== null && { subject: grant.subject }),
    state: decisionOf(grant.state),
    finish: interaction.finish !== null,
    expiresAt: new Date(interaction.expiresAt).toISOString(),
  };
};

/** The client's finish URI with `result` (and `message`) set; a query parameter of that name already on it is replaced. */
const finishWith = (finishUri: string, result: string, message?: string): string => {
  const url = new URL(finishUri);

  url.searchParams.set("result", result);

  if (message !== undefined) url.searchParams.set("message", message);

  return url.toString();
};

/** The `interact_ref` and the `hash` that proves the server, the payload of a finish redirect or push. */
const finishPayload = (core: Core, { grant, interaction }: Found, finish: InteractionFinish) =>
  Effect.map(
    computeInteractionHash({
      clientNonce: finish.clientNonce,
      serverNonce: interaction.nonce,
      interactRef: interaction.ref,
      grantEndpoint: grantEndpoint(core, grant),
      encoding: core.config.finishHashEncoding ?? "base64",
      method: finish.hashMethod,
    }),
    (hash) => ({ interactRef: interaction.ref, hash }),
  );

/** The client's finish redirect for an approved interaction: `interact_ref` and the `hash` that proves the server. */
const approvedRedirect = (core: Core, found: Found, finish: InteractionFinish): Effect.Effect<string> =>
  Effect.map(finishPayload(core, found, finish), (payload) => buildFinishUrl(finish.uri, payload));

/**
 * `finish.method: "push"` (RFC 9635 §4.2.2): hands the client the finish payload in one `POST`. A delivery that fails
 * is reported to `onError`. The owner's decision stands; the client cannot poll the grant (a grant with a finish URI is
 * refused polling), so with `interactionBinding` the bound browser's next visit to `/finish` delivers it again. Without
 * a binding nothing repeats it, and the client starts a new grant.
 */
const pushFinish = (core: Core, found: Found, finish: InteractionFinish) =>
  Effect.gen(function* () {
    const { interactRef, hash } = yield* finishPayload(core, found, finish);
    const failure = yield* postFinish(core.config.fetch, finish.uri, { hash, interact_ref: interactRef });

    if (failure !== null) yield* report(core, Cause.die(new Error(`finish push failed: ${failure}`)));
  });

/** Rafiki's interaction session cookie: set on the way to the consent page, required back at `/finish`. */
const sessionCookieName = (interactId: string): string => `gnap-interaction-${interactId}`;

const cookieValue = (request: Request, name: string): string | undefined =>
  request.headers
    .get("cookie")
    ?.split(";")
    .map((pair) => pair.trim())
    .find((pair) => pair.startsWith(`${name}=`))
    ?.slice(name.length + 1);

const bindingCookieName = (interactId: string): string => `gnap-binding-${interactId}`;

/**
 * The binding secret the browser of `request` presents for `interactId`: pass it as `binding` to
 * {@link GnapServer.decideInteraction} when a signed-in user decides through your own consent endpoint.
 */
export const bindingFromRequest = (request: Request, interactId: string): string | undefined =>
  cookieValue(request, bindingCookieName(interactId));

/** `Max-Age` of an interaction's cookies: what is left of it, whatever lifetime is configured by now. */
const cookieMaxAge = (core: Core, interaction: Interaction): number =>
  Math.max(1, Math.ceil((interaction.expiresAt - core.now()) / 1000));

/** The `Set-Cookie` value of the binding secret. Scoped to the whole server, so the consent endpoints see it too. */
const bindingCookie = (core: Core, interaction: Interaction, secret: string): string =>
  [
    `${bindingCookieName(interaction.id)}=${secret}`,
    `Path=${core.basePath === "" ? "/" : core.basePath}`,
    `Max-Age=${cookieMaxAge(core, interaction)}`,
    "HttpOnly",
    "SameSite=Lax",
    ...(core.baseUrl.startsWith("https:") ? ["Secure"] : []),
  ].join("; ");

/** Whether `presented` is the binding secret whose hash the grant stores. */
const matchesBinding = (grant: GrantRecord, presented: string | undefined) =>
  Effect.gen(function* () {
    if (grant.interactBinding === undefined || grant.interactBinding === null || presented === undefined) return false;

    return constantTimeEqualText(yield* hashToken(presented), grant.interactBinding);
  });

/**
 * Ties the interaction to the first browser that opens it (`GET /interact/:id/:nonce`): that visit gets a random
 * secret in a cookie, and only its hash is stored. A later visit keeps (re-sets) the secret it presents, and gets none
 * when another browser bound first. Returns the `Set-Cookie` value, or `null` for an unbound visit.
 */
const bindBrowser = (core: Core, request: Request, { grant, interaction }: Found) =>
  Effect.gen(function* () {
    const presented = cookieValue(request, bindingCookieName(interaction.id));

    if (grant.interactBinding !== undefined && grant.interactBinding !== null) {
      return (yield* matchesBinding(grant, presented)) && presented !== undefined
        ? bindingCookie(core, interaction, presented)
        : null;
    }

    const secret = core.generateToken();
    const hash = yield* hashToken(secret);

    // First visit wins: a grant that was bound, replaced or decided in the meantime leaves this visit unbound.
    const bound = yield* updateGrant(core, grant, (current) =>
      current.state === "PENDING" && sameInteraction(current, grant) && (current.interactBinding ?? null) === null
        ? Effect.succeed({ interactBinding: hash })
        : fail(409, "invalid_interaction", "interaction already bound"),
    ).pipe(
      Effect.as(true),
      Effect.catch(() => Effect.succeed(false)),
    );

    return bound ? bindingCookie(core, interaction, secret) : null;
  });

/** `GET /interact/:id/:nonce`: where `interact.redirect` points; binds the browser and forwards to the consent page. */
const startInteraction = (core: Core, request: Request, { id, nonce }: InteractionParams) =>
  Effect.gen(function* () {
    const found = yield* findInteraction(core, id, nonce, 400);
    const { grant, interaction } = found;
    const redirectTo = redirectFinish(interaction);

    if (grant.state !== "PENDING" || isExpired(core, interaction)) {
      if (redirectTo === null) return yield* fail(403, "invalid_interaction", "invalid interaction");

      return redirect(finishWith(redirectTo.uri, "invalid_interaction", "invalid interaction"));
    }

    const forwarded = yield* forwardToConsent(core, request, found).pipe(
      // Rafiki's `start` catch: an unexpected failure sends a finishable client its finish URI (and is still reported).
      Effect.catchCauseIf(Cause.hasDies, (cause) =>
        redirectTo === null
          ? Effect.failCause(cause)
          : report(core, cause).pipe(
              Effect.as(redirect(finishWith(redirectTo.uri, "request_denied", "internal server error"))),
            ),
      ),
    );

    if (forwarded !== null) return forwarded;

    if (redirectTo === null) return yield* fail(500, "request_denied", "internal server error");

    // The browser goes back to the client, so no `500` is answered that would tell the operator.
    yield* report(
      core,
      Cause.die(
        new GnapRouteError({ status: 500, code: "request_denied", description: "the grant has no consent URL" }),
      ),
    );

    return redirect(finishWith(redirectTo.uri, "request_denied", "internal server error"));
  });

/** The redirect of a valid interaction start to the consent page, with its cookies; `null` without a consent page. */
const forwardToConsent = (core: Core, request: Request, found: Found) =>
  Effect.gen(function* () {
    const { grant, interaction, client: clientUri } = found;
    const { id, nonce } = interaction;
    const consentUrl = (yield* tenantConfig(core, grant.tenantId))?.consentUrl;

    if (consentUrl === undefined) return null;

    const { name, displayUri } = clientDisplayOf(grant, clientUri);
    const params: ConsentUrlParams = {
      interactId: id,
      nonce,
      clientName: name,
      clientUri,
      ...(displayUri !== undefined && { clientDisplayUri: displayUri }),
    };

    const location =
      // oxlint-disable-next-line anti-slop/no-runtime-typeof -- `consentUrl` is a URL or a callback by contract.
      typeof consentUrl === "function"
        ? consentUrl(params)
        : (() => {
            const url = new URL(consentUrl);

            for (const [name, value] of Object.entries(params)) url.searchParams.set(name, value);

            return url.toString();
          })();

    // Rafiki's session cookie, with the nonce as its value: it ties the browser to this URL, but anyone who knows the
    // nonce can set it, so it is not a proof that this browser started the interaction.
    const cookie = [
      `${sessionCookieName(id)}=${nonce}`,
      `Path=${core.basePath}/interact/${id}`,
      `Max-Age=${cookieMaxAge(core, interaction)}`,
      "HttpOnly",
      "SameSite=Lax",
      ...(core.baseUrl.startsWith("https:") ? ["Secure"] : []),
    ].join("; ");

    const response = redirect(location, { "set-cookie": cookie });
    const binding = hasInteractionBinding(core) ? yield* bindBrowser(core, request, found) : null;

    if (binding !== null) response.headers.append("set-cookie", binding);

    return response;
  });

/**
 * Moves a decided grant on when the owner's browser reaches `/finish` (`ACCEPTED` to `APPROVED`, `DENIED` to
 * `REJECTED`); a grant that is past that point, or that another request moved meanwhile, is left alone. Returns the
 * state the grant is in now, and whether this call made the move.
 */
const settle = (core: Core, grant: GrantRecord) =>
  Effect.gen(function* () {
    if (grant.state !== "ACCEPTED" && grant.state !== "DENIED") return { state: grant.state, moved: false };
    const settled: GrantState = grant.state === "ACCEPTED" ? "APPROVED" : "REJECTED";
    let found: GrantState = grant.state;

    const moved = yield* updateGrant(core, grant, (current) => {
      found = current.state;

      return found === grant.state ? Effect.succeed({ state: settled }) : Effect.fail("moved" as const);
    }).pipe(
      Effect.as(true),
      Effect.catch((error) => (error === "moved" ? Effect.succeed(false) : Effect.fail(error))),
    );

    return { state: moved ? settled : found, moved };
  });

/**
 * `GET /interact/:id/:nonce/finish`: sends the user back to a client that asked for a redirect finish. A client that
 * polls or is pushed the result (`finish.method: "push"`) gets `202` instead. The visit that approved the grant
 * pushes; with `interactionBinding` every later visit of the bound browser pushes again until the client continues.
 */
const finishInteraction = (core: Core, request: Request, { id, nonce }: InteractionParams) =>
  Effect.gen(function* () {
    const found = yield* findInteraction(core, id, nonce);
    const { grant, interaction } = found;
    const redirectTo = redirectFinish(interaction);

    if (isExpired(core, interaction)) {
      if (redirectTo === null) return yield* fail(401, "invalid_interaction", "interaction expired");

      return redirect(finishWith(redirectTo.uri, "invalid_interaction", "interaction expired"));
    }

    const session = cookieValue(request, sessionCookieName(id));

    if (session === undefined || !constantTimeEqualText(session, nonce)) {
      return yield* fail(401, "invalid_request", "invalid session");
    }

    // The nonce cookie only proves knowledge of the nonce; the binding proves this is the browser that opened the URL.
    if (hasInteractionBinding(core) && !(yield* matchesBinding(grant, cookieValue(request, bindingCookieName(id))))) {
      return yield* fail(401, "invalid_request", "invalid session");
    }

    const { state, moved } = yield* settle(core, grant);

    if (state === "REVOKED") {
      if (redirectTo === null) return yield* fail(404, "unknown_interaction", "unknown interaction");

      return redirect(finishWith(redirectTo.uri, "unknown_interaction", "unknown interaction"));
    }

    const decision = decisionOf(state);
    const approvedNow = moved && state === "APPROVED";

    if (redirectTo !== null) {
      if (decision === "APPROVED") return redirect(yield* approvedRedirect(core, found, redirectTo));

      return redirect(finishWith(redirectTo.uri, decision === "DENIED" ? "grant_rejected" : "grant_invalid"));
    }

    if (decision === "PENDING") return yield* fail(401, "invalid_interaction", "interaction is not active");

    // A push that failed is never confirmed, so with a binding (nobody else can reach this point) every later visit of the
    // bound browser repeats it until the client continues: `interact_ref` is single-use, a second delivery is harmless.
    const resend = hasInteractionBinding(core) && grant.state === "APPROVED";

    if ((approvedNow || resend) && interaction.finish !== null) yield* pushFinish(core, found, interaction.finish);

    return new Response(null, { status: 202 });
  });

/**
 * The identity provider's back channel is authenticated by the `x-idp-secret` of the grant's tenant; a tenant
 * without a secret (or none configured) has no back channel and the interaction is `404`.
 */
const requireIdpSecret = (
  core: Core,
  request: Request,
  grant: GrantRecord,
  code: "invalid_request" | "invalid_interaction",
) =>
  Effect.gen(function* () {
    const secret = (yield* tenantConfig(core, grant.tenantId))?.idpSecret;

    // An empty secret is no secret: `x-idp-secret:` (empty) must not authenticate anybody.
    if (secret === undefined || secret === "") return yield* fail(404, "unknown_interaction", "unknown interaction");
    const presented = request.headers.get("x-idp-secret");

    // Digests have one length whatever was presented, so the comparison time does not tell how long the secret is.
    if (presented === null || !constantTimeEqualText(yield* hashToken(presented), yield* hashToken(secret))) {
      return yield* fail(401, code, "invalid x-idp-secret");
    }
  });

/** What the consent UI shows for `interactId` + `nonce`. Fails `404 unknown_interaction` when there is none. */
export const getInteraction = (
  core: Core,
  args: { readonly interactId: string; readonly nonce: string },
): Effect.Effect<InteractionDetails, GnapRouteError> =>
  Effect.gen(function* () {
    const found = yield* findInteraction(core, args.interactId, args.nonce);

    if (found.grant.state === "REVOKED") return yield* fail(404, "unknown_interaction", "unknown interaction");

    return detailsOf(found);
  });

// Repeated as `GNAP_ERROR_CODES.REQUEST_DENIED` in better-auth/schema.ts, which the browser client imports: importing
// it from here would bundle the server into the client.
const MAY_NOT_DECIDE = "the user may not decide on this interaction";

/**
 * Whether the decision of `args` may be stored on `grant`. Only a signed-in user is bound to a browser (the identity
 * provider's back channel and a `userId`-less call are vouched for by their caller): once a browser opened the
 * interaction, only that one decides.
 */
const mayDecide = (core: Core, grant: GrantRecord, args: { readonly userId?: string; readonly binding?: string }) =>
  Effect.gen(function* () {
    if (args.userId === undefined || !hasInteractionBinding(core)) return true;
    if (grant.interactBinding === undefined || grant.interactBinding === null) return true;

    return yield* matchesBinding(grant, args.binding);
  });

/** Records a decision on an interaction already looked up (one store read less than {@link decideInteraction}). */
const decide = (
  core: Core,
  found: Found,
  args: { readonly choice: string; readonly userId?: string; readonly binding?: string },
): Effect.Effect<{ readonly redirect: string }, GnapRouteError> =>
  Effect.gen(function* () {
    const { grant, interaction } = found;

    if (grant.state === "REJECTED" || grant.state === "REVOKED") {
      return yield* fail(401, "user_denied", "user denied interaction");
    }

    if (grant.state !== "PENDING" || isExpired(core, interaction)) {
      return yield* fail(400, "invalid_interaction", "invalid interaction");
    }

    if (args.choice !== "accept" && args.choice !== "reject") {
      return yield* fail(400, "invalid_request", "invalid interaction choice");
    }

    // A signed-in user decides in the browser that opened the interaction, or not at all: the consent URL is not secret.
    if (!(yield* mayDecide(core, grant, args))) return yield* fail(403, "request_denied", MAY_NOT_DECIDE);

    const authorize = core.config.interaction?.authorize;

    // A signed-in user owns nothing the grant names (a wallet, a subject) until the hook says so: no hook, no decision.
    if (args.userId !== undefined) {
      if (authorize === undefined || (yield* authorize({ userId: args.userId, details: detailsOf(found) })) !== true) {
        return yield* fail(403, "request_denied", MAY_NOT_DECIDE);
      }
    }

    yield* updateGrant(core, grant, (current) =>
      Effect.gen(function* () {
        if (current.state !== "PENDING" || !sameInteraction(current, grant)) {
          return yield* fail(400, "invalid_interaction", "invalid interaction");
        }

        // A first visit may have bound the interaction after the check above: the write re-checks what it was computed from.
        if (!(yield* mayDecide(core, current, args))) return yield* fail(403, "request_denied", MAY_NOT_DECIDE);

        const patch: GrantPatch = {
          state: args.choice === "accept" ? "ACCEPTED" : "DENIED",
          userId: args.userId ?? null,
        };

        return patch;
      }),
    );

    return { redirect: `${core.baseUrl}/interact/${interaction.id}/${interaction.nonce}/finish` };
  });

/**
 * Records the resource owner's decision, as `POST /grant/:id/:nonce/:choice` does for the identity provider. With a
 * `userId` (an authenticated consent page) `interaction.authorize` is asked first and the user is stored. Returns
 * the URL of `/finish`: like Rafiki, the grant only becomes `APPROVED` (or `REJECTED`) when the owner's browser
 * arrives there, and from there it is sent back to the client.
 */
export const decideInteraction = (
  core: Core,
  args: {
    readonly interactId: string;
    readonly nonce: string;
    readonly choice: string;
    readonly userId?: string;
    readonly binding?: string;
  },
): Effect.Effect<{ readonly redirect: string }, GnapRouteError> =>
  Effect.flatMap(findInteraction(core, args.interactId, args.nonce), (found) =>
    decide(core, found, {
      choice: args.choice,
      ...(args.userId !== undefined && { userId: args.userId }),
      ...(args.binding !== undefined && { binding: args.binding }),
    }),
  );

const idpGetGrant = (core: Core, request: Request, { id, nonce }: InteractionParams) =>
  Effect.gen(function* () {
    const found = yield* findInteraction(core, id, nonce);

    if (found.grant.state === "REVOKED") return yield* fail(404, "unknown_interaction", "unknown interaction");
    yield* requireIdpSecret(core, request, found.grant, "invalid_request");
    const { grantId, access, subject, state, clientName, clientUri, clientDisplayUri } = detailsOf(found);

    return Response.json({
      grantId,
      access,
      ...(subject !== undefined && { subject }),
      state,
      clientName,
      clientUri,
      ...(clientDisplayUri !== undefined && { clientDisplayUri }),
    });
  });

const idpDecide = (
  core: Core,
  request: Request,
  { id, nonce, choice }: InteractionParams & { readonly choice: string },
) =>
  Effect.gen(function* () {
    const found = yield* findInteraction(core, id, nonce);

    yield* requireIdpSecret(core, request, found.grant, "invalid_interaction");
    yield* decide(core, found, { choice });

    return new Response(null, { status: 202 });
  });

interface InteractionHandlers {
  readonly startInteraction: ParamHandler<InteractionParams>;
  readonly finishInteraction: ParamHandler<InteractionParams>;
  readonly idpGetGrant: ParamHandler<InteractionParams>;
  readonly idpDecide: ParamHandler<InteractionParams & { readonly choice: string }>;
}

/** Handlers of the front channel (`/interact/…`) and the identity provider's back channel (`/grant/…`). */
export const interactionHandlers = (core: Core): InteractionHandlers => ({
  startInteraction: (request, params) => respond(core, startInteraction(core, request, params)),
  finishInteraction: (request, params) => respond(core, finishInteraction(core, request, params)),
  idpGetGrant: (request, params) => respond(core, idpGetGrant(core, request, params)),
  idpDecide: (request, params) => respond(core, idpDecide(core, request, params)),
});
