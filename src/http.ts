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
function cookie(value: string, seconds: number) {
  return `${cookieName}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${seconds}`;
}

function cookies(header: string | undefined) {
  const others: string[] = [];
  let session: string | undefined;
  for (const part of header?.split(";") ?? []) {
    const pair = part.trim();
    if (pair.startsWith(`${cookieName}=`)) {
      if (session !== undefined) {
        return null;
      }
      session = pair.slice(cookieName.length + 1);
    } else {
      others.push(pair);
    }
  }
  return session && tokenSchema.safeParse(session).success
    ? { session, others: others.join("; ") }
    : null;
}

const targetSchema = z.object({ site: siteSchema, workspace: royUniqueIdSchema });
function target(headers: Headers) {
  return targetSchema.safeParse({
    site: headers.get("Host"),
    workspace: headers.get("X-Roy-Workspace"),
  }).data;
}

// A sibling website may be same-site without being same-origin.
function allowedRequest(headers: Headers, site: string) {
  const method = headers.get("X-Forwarded-Method");
  if (!method) {
    return false;
  }
  const origin = headers.get("Origin");
  if (origin !== null || headers.get("X-Roy-Upgrade") || (method !== "GET" && method !== "HEAD")) {
    return origin === `https://${site}`;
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
    const login = sessions.redeem(ticket.data, site);
    if (!login) {
      return c.text(
        "Invalid or expired ticket. Reopen this website from your RoyComputing workspace dashboard.",
        403,
      );
    }
    c.header("Set-Cookie", cookie(login.session, sessionSeconds));
    return c.redirect(login.destination, 303);
  });
  router.post("/_roy/logout", (c) => {
    const site = target(c.req.raw.headers);
    if (!site || c.req.header("Origin") !== `https://${site.site}`) {
      return c.body(null, 403);
    }
    const auth = cookies(c.req.header("Cookie"));
    if (auth) {
      sessions.logout(auth.session, site);
    }
    c.header("Set-Cookie", cookie("", 0));
    return c.body(null, 204);
  });
  router.get("/verify", (c) => {
    const site = target(c.req.raw.headers);
    if (!site || !allowedRequest(c.req.raw.headers, site.site)) {
      return c.body(null, 403);
    }
    const auth = cookies(c.req.header("Cookie"));
    if (!auth || !sessions.valid(auth.session, site)) {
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
