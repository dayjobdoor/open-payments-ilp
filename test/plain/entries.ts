import * as plainBetterAuth from "../../src/plain/better-auth";
import * as plainGnap from "../../src/plain/gnap";
import * as plainGnapServer from "../../src/plain/gnap-server";
import * as plainGnapServerTesting from "../../src/plain/gnap-server-testing";
import * as plainHttpSignatures from "../../src/plain/http-signatures";
import * as plainIldcp from "../../src/plain/ildcp";
import * as plainIlp from "../../src/plain/ilp";
import * as plainOpenPayments from "../../src/plain/open-payments";
import * as plainStream from "../../src/plain/stream";
import * as plainWebhooks from "../../src/plain/webhooks";

/**
 * Every `plain/*` entry point, under the name `vite.config.ts` packs it as (and `package.json` exports it as). Adding
 * an entry there without adding it here fails "covers every plain entry" in `no-effect-leak.test.ts`: the checks of
 * the plain tests run over this object, so an entry that is not in it is not checked at all.
 */
export const plainEntries = {
  "plain/better-auth": plainBetterAuth,
  "plain/gnap": plainGnap,
  "plain/gnap/server": plainGnapServer,
  "plain/gnap/server/testing": plainGnapServerTesting,
  "plain/http-signatures": plainHttpSignatures,
  "plain/ildcp": plainIldcp,
  "plain/ilp": plainIlp,
  "plain/open-payments": plainOpenPayments,
  "plain/stream": plainStream,
  "plain/webhooks": plainWebhooks,
} as const;
