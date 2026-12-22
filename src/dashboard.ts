import { z } from "zod";
import { allowsLogin, type LoginOrigins } from "./loginOrigins.ts";
import { issueSchema, type Site } from "./protocol.ts";

const dashboardSchema = z.object({
  computerId: z.string().regex(/^comp_[A-Za-z0-9]{11}$/u),
  domain: z.string().regex(/^[a-z0-9]{7}\.(?:test\.)?roycomputing\.net$/u),
  origin: z.string(),
});

export type Dashboard = z.infer<typeof dashboardSchema>;

export function readDashboard(env: NodeJS.ProcessEnv, origins: LoginOrigins): Dashboard {
  const dashboard = dashboardSchema.parse({
    computerId: env.ROYCOMPUTING_COMPUTER_ID,
    domain: env.ROYCOMPUTING_COMPUTER_DOMAIN,
    origin: env.DASHBOARD_ORIGIN,
  });
  if (!allowsLogin(origins, dashboard.origin)) {
    throw new Error("Dashboard origin must be an allowed login origin");
  }
  return dashboard;
}

export function dashboardRedirect(headers: Headers, target: Site, dashboard: Dashboard) {
  // A fetch, WebSocket, iframe or POST must never start a sign-in.
  if (
    headers.get("X-Forwarded-Method") !== "GET" ||
    headers.get("Sec-Fetch-Mode") !== "navigate" ||
    headers.get("Sec-Fetch-Dest") !== "document" ||
    headers.get("X-Roy-Upgrade")
  ) {
    return null;
  }
  const suffix = `-${target.workspace}.${dashboard.domain}`;
  if (!target.site.endsWith(suffix)) {
    return null;
  }
  const website = target.site.slice(0, -suffix.length);
  const path = headers.get("X-Forwarded-Uri");
  if (
    !/^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$/u.test(website) ||
    !path?.startsWith("/") ||
    path.includes("#") ||
    !issueSchema.safeParse({ ...target, path }).success
  ) {
    return null;
  }
  const url = new URL(
    `/${dashboard.computerId}/workspaces/${target.workspace}/websites/${website}`,
    dashboard.origin,
  );
  url.searchParams.set("path", path);
  // An explicit empty fragment prevents the browser carrying a website's
  // private fragment across the redirect to RoyComputing and Clerk.
  url.hash = "#";
  return url.href;
}
