import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { z } from "zod";
import { dashboardRedirect, type Dashboard } from "./dashboard.ts";
import { allowsLogin, type LoginOrigins } from "./loginOrigins.ts";
import {
  issueSchema,
  revokeSchema,
  royUniqueIdSchema,
  siteSchema,
  tokenSchema,
  type Site,
} from "./protocol.ts";
import { sessionSeconds, type Sessions } from "./sessions.ts";

function app() {
  const router = new Hono();
  router.onError((_, c) => c.text("Request failed", 500));
  router.use(async (c, next) => {
    c.header("Cache-Control", "no-store");
    await next();
  });
  router.use(bodyLimit({ maxSize: 4096, onError: (c) => c.body(null, 413) }));
  return router;
}

// Only the owner of the control socket can reach these handlers.
export function controlApp(sessions: Sessions) {
  const router = app();
  router.post("/issue-ticket", async (c) => {
    const launch = issueSchema.safeParse(await c.req.json<unknown>().catch(() => null));
    if (!launch.success) {
      return c.body(null, 400);
    }
    const ticket = sessions.issue(launch.data);
    return ticket ? c.text(ticket) : c.body(null, 503);
  });
  router.post("/revoke", async (c) => {
    const scope = revokeSchema.safeParse(await c.req.json<unknown>().catch(() => null));
    if (!scope.success) {
      return c.body(null, 400);
    }
    sessions.revoke(scope.data);
    return c.body(null, 204);
  });
  return router;
}

const cookieName = "__Host-roy-session";
const embeddedCookieName = "__Host-roy-embedded-session";

function cookie(value: string, seconds: number, embedded: boolean) {
  const name = embedded ? embeddedCookieName : cookieName;
  const policy = embedded ? "SameSite=None; Partitioned" : "SameSite=Lax";
  return `${name}=${value}; Path=/; Secure; HttpOnly; ${policy}; Max-Age=${seconds}`;
}

// Never send either credential to a workspace, even if both arrive together.
function cookies(header: string | undefined) {
  const others: string[] = [];
  let session: string | undefined;
  let embedded: string | undefined;
  for (const part of header?.split(";") ?? []) {
    const pair = part.trim();
    if (pair.startsWith(`${cookieName}=`)) {
      if (session !== undefined) {
        return null;
      }
      session = pair.slice(cookieName.length + 1);
    } else if (pair.startsWith(`${embeddedCookieName}=`)) {
      if (embedded !== undefined) {
        return null;
      }
      embedded = pair.slice(embeddedCookieName.length + 1);
    } else {
      others.push(pair);
    }
  }
  return { session, embedded, others: others.join("; ") };
}

function isDesktop(site: Site, dashboard: Dashboard) {
  return site.site === `desktop-${site.workspace}.${dashboard.domain}`;
}

const targetSchema = z.object({ site: siteSchema, workspace: royUniqueIdSchema });
function target(headers: Headers) {
  return targetSchema.safeParse({
    site: headers.get("Host"),
    workspace: headers.get("X-Roy-Workspace"),
  }).data;
}

// A sibling website may be same-site without being same-origin.
function allowedRequest(headers: Headers, site: string, desktop: boolean) {
  const method = headers.get("X-Forwarded-Method");
  if (!method) {
    return false;
  }
  const origin = headers.get("Origin");
  if (origin !== null || headers.get("X-Roy-Upgrade") || (method !== "GET" && method !== "HEAD")) {
    return origin === `https://${site}`;
  }
  // Only desktop allows cross-site frames. Its Caddy site limits frame ancestors.
  if (desktop && headers.get("Sec-Fetch-Dest") === "iframe") {
    return method === "GET" && headers.get("Sec-Fetch-Mode") === "navigate";
  }
  const source = headers.get("Sec-Fetch-Site");
  return (
    source === null ||
    source === "none" ||
    source === "same-origin" ||
    (headers.get("Sec-Fetch-Mode") === "navigate" && headers.get("Sec-Fetch-Dest") === "document")
  );
}

export function proxyApp(sessions: Sessions, loginOrigins: LoginOrigins, dashboard: Dashboard) {
  const router = app();
  router.post("/_roy/login", async (c) => {
    const site = target(c.req.raw.headers);
    if (!site || !allowsLogin(loginOrigins, c.req.header("Origin"))) {
      return c.body(null, 403);
    }
    if (c.req.header("Content-Type")?.split(";")[0] !== "application/x-www-form-urlencoded") {
      return c.body(null, 415);
    }
    const form = new URLSearchParams(await c.req.text());
    const ticket = tokenSchema.safeParse(form.get("ticket"));
    if (form.size !== 1 || !ticket.success) {
      return c.body(null, 400);
    }
    const embedded = c.req.header("Sec-Fetch-Dest") === "iframe";
    if (
      embedded &&
      (!isDesktop(site, dashboard) || c.req.header("Sec-Fetch-Mode") !== "navigate")
    ) {
      return c.body(null, 403);
    }
    const login = sessions.redeem(ticket.data, site, embedded);
    if (!login) {
      return c.text(
        "Invalid or expired ticket. Reopen this website from your RoyComputing workspace dashboard.",
        403,
      );
    }
    c.header("Set-Cookie", cookie(login.session, sessionSeconds, embedded));
    return c.redirect(login.destination, 303);
  });
  router.post("/_roy/logout", (c) => {
    const site = target(c.req.raw.headers);
    if (!site || c.req.header("Origin") !== `https://${site.site}`) {
      return c.body(null, 403);
    }
    const auth = cookies(c.req.header("Cookie"));
    if (auth?.session) {
      sessions.logout(auth.session, site);
    }
    c.header("Set-Cookie", cookie("", 0, false));
    if (isDesktop(site, dashboard)) {
      if (auth?.embedded) {
        sessions.logout(auth.embedded, site, true);
      }
      c.header("Set-Cookie", cookie("", 0, true), { append: true });
    }
    return c.body(null, 204);
  });
  router.get("/verify", (c) => {
    const site = target(c.req.raw.headers);
    if (!site) {
      return c.body(null, 403);
    }
    const desktop = isDesktop(site, dashboard);
    if (!allowedRequest(c.req.raw.headers, site.site, desktop)) {
      return c.body(null, 403);
    }
    const auth = cookies(c.req.header("Cookie"));
    const destination = c.req.header("Sec-Fetch-Dest");
    // The viewer's own assets and WebSocket can use either kind of session.
    // The initial navigation must use the cookie for its browsing context.
    const standalone =
      (!desktop || destination !== "iframe") &&
      auth?.session !== undefined &&
      sessions.valid(auth.session, site);
    const embedded =
      desktop &&
      destination !== "document" &&
      auth?.embedded !== undefined &&
      sessions.valid(auth.embedded, site, true);
    if (!auth || !(standalone || embedded)) {
      const redirect = dashboardRedirect(c.req.raw.headers, site, dashboard);
      if (redirect) {
        return c.redirect(redirect, 302);
      }
      return c.text(
        "Open this website from your RoyComputing workspace dashboard to sign in.",
        401,
      );
    }
    // Caddy replaces the original Cookie header with this value.
    c.header("X-Roy-Cookies", auth.others);
    return c.body(null, 204);
  });
  return router;
}
