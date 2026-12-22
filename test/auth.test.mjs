import assert from "node:assert/strict";
import test from "node:test";
import { proxyApp, controlApp } from "../src/http.ts";
import { loginOriginsSchema } from "../src/loginOrigins.ts";
import { issueSchema } from "../src/protocol.ts";
import { readDashboard } from "../src/dashboard.ts";
import { Sessions, sessionSeconds } from "../src/sessions.ts";

const site = "editor.example.org";
const workspace = "2d6b5a9e0f3c";
const other = "0d6b5a9e0f3c";
const origin = "https://app.example.com";
const request = { site, workspace, path: "/project/123" };
const target = issueSchema.parse(request);
const cookieName = "__Host-roy-session";

function fixture(origins = origin) {
  const sessions = new Sessions();
  const proxy = proxyApp(sessions, loginOriginsSchema.parse(origins), {
    origin,
    computerId: "comp_aB3dE5gH7jK",
    domain: "demo123.test.roycomputing.net",
  });
  const control = controlApp(sessions);
  const headers = { host: site, "X-Roy-Workspace": workspace };
  const ticket = sessions.issue(target);
  const login = (extra = {}, body = new URLSearchParams({ ticket })) =>
    proxy.request("/_roy/login", {
      method: "POST",
      headers: { ...headers, origin, ...extra },
      body,
    });
  const verify = (cookie, extra = {}) =>
    proxy.request("/verify", {
      headers: { ...headers, "X-Forwarded-Method": "GET", cookie, ...extra },
    });
  return { sessions, proxy, control, login, verify, ticket, headers };
}

test("login is a single-use, exact-origin POST bound to both site and workspace", async () => {
  const { login, verify, proxy, ticket } = fixture();
  assert.equal((await proxy.request("/_roy/login?ticket=" + ticket)).status, 404);
  assert.equal((await login({ origin: "https://bad.example.com" })).status, 403);
  assert.equal((await login({ host: "other.example.org" })).status, 403);
  assert.equal((await login({ "X-Roy-Workspace": other })).status, 403);
  assert.equal((await login({}, new URLSearchParams({ ticket, redirect: "/" }))).status, 400);
  assert.equal((await login({}, "x".repeat(4097))).status, 413);
  const results = await Promise.all([login(), login()]);
  assert.deepEqual(results.map((r) => r.status).sort(), [303, 403]);
  const result = results.find((r) => r.status === 303);
  assert.equal(result.headers.get("location"), "https://editor.example.org/project/123");
  assert.equal(result.headers.get("cache-control"), "no-store");
  const header = result.headers.get("set-cookie");
  assert.match(
    header,
    /^__Host-roy-session=[\w-]{43}; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=604800$/,
  );
  const cookie = header.split(";")[0];
  assert.notEqual(cookie, cookieName + "=" + ticket);
  assert.equal((await verify(cookie)).status, 204);
  assert.equal((await verify(cookie, { host: "other.example.org" })).status, 401);
  assert.equal((await verify(cookie, { "X-Roy-Workspace": other })).status, 401);
  assert.equal((await verify(cookie + "; " + cookie)).status, 401);
  assert.equal((await verify(cookieName + "=" + ticket)).status, 401);
  assert.equal(
    (await verify(cookie + "; theme=dark; a=b=c")).headers.get("X-Roy-Cookies"),
    "theme=dark; a=b=c",
  );
});

test("only the computer's desktop accepts iframe logins from the dashboard", async () => {
  const { sessions, login } = fixture();
  const iframe = { "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe" };
  assert.equal((await login(iframe)).status, 403);
  assert.equal((await login()).status, 303);
  for (const host of [
    `desktop-${workspace}.demo123.roycomputing.net`,
    `desktop-${other}.demo123.test.roycomputing.net`,
    `desktop-editor-${workspace}.demo123.test.roycomputing.net`,
  ]) {
    const ticket = sessions.issue(issueSchema.parse({ site: host, workspace }));
    assert.equal((await login({ host, ...iframe }, new URLSearchParams({ ticket }))).status, 403);
  }
});

test("desktop sessions are separate for the dashboard iframe and a standalone tab", async () => {
  const { sessions, proxy, headers, login, verify } = fixture();
  const host = `desktop-${workspace}.demo123.test.roycomputing.net`;
  const desktop = issueSchema.parse({ site: host, workspace, path: "/?resize=scale" });
  const iframe = {
    host,
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "iframe",
    "Sec-Fetch-Site": "cross-site",
  };
  const page = { ...iframe, "Sec-Fetch-Dest": "document" };
  const form = new URLSearchParams({ ticket: sessions.issue(desktop) });
  assert.equal((await login({ ...iframe, origin: "https://other.example.org" }, form)).status, 403);
  assert.equal((await login({ ...iframe, "Sec-Fetch-Mode": "cors" }, form)).status, 403);
  const response = await login(iframe, form);
  assert.equal(response.status, 303);
  assert.equal(response.headers.get("location"), `https://${host}/?resize=scale`);
  const header = response.headers.get("set-cookie");
  assert.match(
    header,
    /^__Host-roy-embedded-session=[\w-]{43}; Path=\/; Secure; HttpOnly; SameSite=None; Partitioned; Max-Age=604800$/,
  );
  const embedded = header.split(";")[0];
  const tab = await login(page, new URLSearchParams({ ticket: sessions.issue(desktop) }));
  const regular = tab.headers.get("set-cookie").split(";")[0];
  assert.equal((await verify(regular, page)).status, 204);
  assert.equal((await verify(regular, iframe)).status, 401);
  assert.equal((await verify(embedded, iframe)).status, 204);
  assert.equal((await verify(embedded, page)).status, 401);
  assert.equal((await verify(embedded.replace("embedded-", ""), page)).status, 401);
  assert.equal((await verify(embedded + "; " + embedded, iframe)).status, 401);
  assert.equal((await verify(embedded, { ...iframe, "Sec-Fetch-Mode": "cors" })).status, 403);
  const cookie = regular + "; " + embedded + "; theme=dark";
  assert.equal((await verify(cookie, iframe)).headers.get("X-Roy-Cookies"), "theme=dark");
  const logout = await proxy.request("/_roy/logout", {
    method: "POST",
    headers: { ...headers, host, cookie, origin: "https://" + host },
  });
  assert.equal(logout.status, 204);
  assert.equal(logout.headers.getSetCookie().length, 2);
  assert.equal((await verify(embedded, iframe)).status, 401);
  assert.equal((await verify(regular, page)).status, 401);
});

test("the control and Caddy sockets require a 12-digit lowercase hex roy_unique_id", async () => {
  const { control, login, verify, sessions } = fixture();
  const cookie = (await login({}, new URLSearchParams({ ticket: sessions.issue(target) }))).headers
    .get("set-cookie")
    .split(";")[0];
  for (const invalid of [
    "a3f8c2e1-7b4d-4e9a-8c1f-2d6b5a9e0f3c",
    workspace.toUpperCase(),
    workspace.slice(1),
    workspace + "0",
    "2d6b5a9e0f3g",
    "blueberry",
    "",
  ]) {
    const issue = await control.request("/issue-ticket", {
      method: "POST",
      body: JSON.stringify({ site, workspace: invalid }),
    });
    const revoke = await control.request("/revoke", {
      method: "POST",
      body: JSON.stringify({ workspace: invalid }),
    });
    assert.equal(issue.status, 400, invalid);
    assert.equal(revoke.status, 400, invalid);
    assert.equal((await login({ "X-Roy-Workspace": invalid })).status, 403, invalid);
    assert.equal((await verify(cookie, { "X-Roy-Workspace": invalid })).status, 403, invalid);
  }
  assert.equal((await login()).status, 303);
  assert.equal((await verify(cookie)).status, 204);
});

test("requests from sibling sites, unsafe methods and upgrades require origin checks", async () => {
  const { verify, login } = fixture();
  const cookie = (await login()).headers.get("set-cookie").split(";")[0];
  for (const extra of [{ "X-Forwarded-Method": "POST" }, { "X-Roy-Upgrade": "websocket" }]) {
    assert.equal((await verify(cookie, extra)).status, 403);
    assert.equal(
      (await verify(cookie, { ...extra, origin: "https://sibling.example.org" })).status,
      403,
    );
    assert.equal((await verify(cookie, { ...extra, origin: "https://" + site })).status, 204);
  }
  assert.equal((await verify(cookie, { "Sec-Fetch-Site": "same-site" })).status, 403);
  assert.equal(
    (
      await verify(cookie, {
        "Sec-Fetch-Site": "cross-site",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
      })
    ).status,
    204,
  );
});

test("logout invalidates the server session even if a browser retains the cookie", async () => {
  const { login, verify, headers, proxy } = fixture();
  const cookie = (await login()).headers.get("set-cookie").split(";")[0];
  const logout = (origin) =>
    proxy.request("/_roy/logout", { method: "POST", headers: { ...headers, cookie, origin } });
  assert.equal((await logout(origin)).status, 403);
  assert.equal((await verify(cookie)).status, 204);
  const response = await logout("https://" + site);
  assert.equal(response.status, 204);
  assert.match(response.headers.get("set-cookie"), /Max-Age=0$/);
  assert.equal((await verify(cookie)).status, 401);
});

test("server deadlines apply independently of cookie lifetime and cleanup", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1000 });
  const { sessions, ticket } = fixture();
  const session = sessions.redeem(sessions.issue(target), target).session;
  t.mock.timers.tick(30_000);
  assert.equal(sessions.redeem(ticket, target), null);
  assert.equal(sessions.valid(session, target), true);
  t.mock.timers.tick(sessionSeconds * 1000 - 30_000);
  assert.equal(sessions.valid(session, target), false);
  sessions.prune();
  assert.equal(sessions.valid(session, target), false);
});

test("a full session store evicts the oldest login only after pruning expired sessions", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1000 });
  const sessions = new Sessions();
  const login = () => sessions.redeem(sessions.issue(target), target).session;
  const oldest = login();
  const second = login();
  t.mock.timers.tick(1000);
  const third = login();
  for (let i = 3; i < 4096; i++) login();

  const ticket = sessions.issue(target);
  assert.equal(sessions.redeem(ticket, { site, workspace: other }), null);
  // Checking the oldest session does not move it to the back of the queue.
  assert.equal(sessions.valid(oldest, target), true);
  const newest = sessions.redeem(ticket, target);
  assert.ok(newest);
  assert.equal(sessions.valid(oldest, target), false);
  assert.equal(sessions.valid(second, target), true);
  assert.equal(sessions.valid(newest.session, target), true);

  // The second session expires between ticket issuance and redemption.
  t.mock.timers.tick(sessionSeconds * 1000 - 2000);
  const pending = sessions.issue(target);
  t.mock.timers.tick(1000);
  assert.ok(sessions.redeem(pending, target));
  assert.equal(sessions.valid(second, target), false);
  assert.equal(sessions.valid(third, target), true);
});

test("a full ticket store still rejects new tickets and preserves outstanding ones", () => {
  const sessions = new Sessions();
  const first = sessions.issue(target);
  for (let i = 1; i < 4096; i++) assert.ok(sessions.issue(target));
  assert.equal(sessions.issue(target), null);
  assert.ok(sessions.redeem(first, target));
  assert.ok(sessions.issue(target));
});

test("revocation removes outstanding tickets and active sessions only in scope", () => {
  for (const scope of [{ site }, { workspace }, { all: true }]) {
    const { sessions, ticket } = fixture();
    const session = sessions.redeem(sessions.issue(target), target).session;
    const sibling = issueSchema.parse({ site: "chat.example.org", workspace });
    const siblingSession = sessions.redeem(sessions.issue(sibling), sibling).session;
    const unrelated = issueSchema.parse({ site: "another.example.org", workspace: other });
    const second = sessions.issue(unrelated);
    sessions.revoke(scope);
    assert.equal(sessions.redeem(ticket, target), null);
    assert.equal(sessions.valid(session, target), false);
    assert.equal(sessions.valid(siblingSession, sibling), Boolean(scope.site));
    assert.equal(Boolean(sessions.redeem(second, unrelated)), !scope.all);
  }
});

test("tickets preserve the resolved same-origin URL through login", async () => {
  const { control, login } = fixture();
  for (const [path, expected] of [
    [undefined, "/"],
    ["index.html", "/index.html"],
    ["?view=files#readme", "/?view=files#readme"],
    ["/#/settings", "/#/settings"],
    ["/project/my%20project/a%2Fb", "/project/my%20project/a%2Fb"],
    ["/文件/hello.txt", "/%E6%96%87%E4%BB%B6/hello.txt"],
    ["https://EDITOR.example.org:443/a/../chat?x=1&x=2#last", "/chat?x=1&x=2#last"],
    ["/a/..//other.example.org", "//other.example.org"],
  ]) {
    const issued = await control.request("/issue-ticket", {
      method: "POST",
      body: JSON.stringify({ site, workspace, path }),
    });
    assert.equal(issued.status, 200);
    const result = await login({}, new URLSearchParams({ ticket: await issued.text() }));
    assert.equal(result.status, 303);
    assert.equal(result.headers.get("location"), "https://editor.example.org" + expected);
  }
});

test("ticket issuance rejects external, invalid and credential-bearing destinations", async () => {
  const { control } = fixture();
  for (const path of [
    "https://other.example.org/chat",
    "https://editor.example.org.example.com",
    "//other.example.org",
    "/\\other.example.org",
    "http://editor.example.org/",
    "https://editor.example.org:8080/",
    "https://user@editor.example.org/",
    "https://user:password@editor.example.org/",
    "blob:https://editor.example.org/id",
    "javascript:void(0)",
    "https://[",
    "/" + "a".repeat(2048),
  ]) {
    const response = await control.request("/issue-ticket", {
      method: "POST",
      body: JSON.stringify({ site, workspace, path }),
    });
    assert.equal(response.status, 400, path);
  }
});

test("control handlers are separate and validate scope", async () => {
  const { control, proxy } = fixture();
  const post = { method: "POST", body: JSON.stringify(request) };
  assert.equal((await proxy.request("/issue-ticket", post)).status, 404);
  assert.equal((await proxy.request("/revoke", post)).status, 404);
  assert.equal((await control.request("/_roy/login", post)).status, 404);
  assert.equal((await control.request("/issue-ticket", post)).status, 200);
  assert.equal((await control.request("/revoke", { method: "POST", body: "{}" })).status, 400);
});

test("staging allows dashboard previews, machine names and local development ports only for login", async () => {
  const staging = [
    "https://*-dashboard.example.org:*",
    "https://*.machines.example.org:*",
    "http://localhost:*",
    "https://localhost:*",
    "http://127.0.0.1:*",
    "https://127.0.0.1:*",
  ].join(" ");
  for (const from of [
    "https://main-dashboard.example.org",
    "https://branch-123-dashboard.example.org:8443",
    "https://dev-2.machines.example.org:5173",
    "http://localhost:5173",
    "https://localhost",
    "http://127.0.0.1",
    "https://127.0.0.1:5173",
  ]) {
    assert.equal((await fixture().login({ origin: from })).status, 403, from);
    const { login, verify } = fixture(staging);
    const result = await login({ origin: from });
    assert.equal(result.status, 303, from);
    const cookie = result.headers.get("set-cookie").split(";")[0];
    assert.equal((await verify(cookie, { origin: from })).status, 403);
  }
  const { login } = fixture(staging);
  for (const from of [
    origin,
    "null",
    "https://-dashboard.example.org",
    "http://main-dashboard.example.org",
    "https://nested.main-dashboard.example.org",
    "https://main-dashboard.example.org.evil.test",
    "https://machines.example.org",
    "https://deep.dev.machines.example.org",
    "http://dev.machines.example.org",
    "http://localhost.example.org",
    "http://127.0.0.2",
    "http://127.0.0.1:99999",
    "https://user@dev.machines.example.org",
    "https://dev.machines.example.org/path",
    "http://localhost:5173 https://localhost",
  ]) {
    assert.equal((await login({ origin: from })).status, 403, from);
  }
  assert.equal((await login({ origin: "http://localhost" })).status, 303);
});

test("exact dashboard origins include the port and malformed settings fail at startup", async () => {
  const { login } = fixture(origin + " https://other.example.com:8443");
  assert.equal((await login({ origin: origin + ":8443" })).status, 403);
  assert.equal((await login({ origin: "https://other.example.com" })).status, 403);
  assert.equal((await login({ origin: "https://other.example.com:8443" })).status, 303);
  for (const value of [
    "",
    "*",
    "https://*:*",
    "https://app.*.example.com",
    "https://**.example.com",
    "https://example.org/",
    "http://example.org",
    "https://app.example.org:99:*",
    "https://app.example.org bad",
    "https://user@example.com",
    "file:///tmp",
  ]) {
    assert.equal(loginOriginsSchema.safeParse(value).success, false, value);
  }
});

test("only unauthenticated document navigations on the configured computer redirect", async () => {
  const { verify } = fixture();
  const headers = {
    host: "my-editor-" + workspace + ".demo123.test.roycomputing.net",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "document",
    "X-Forwarded-Uri": "/?session=a%2Bb&filter=x+y",
  };
  const result = await verify("", headers);
  assert.equal(result.status, 302);
  const location = new URL(result.headers.get("location"));
  assert.equal(location.origin, origin);
  assert.equal(
    location.pathname,
    "/comp_aB3dE5gH7jK/workspaces/" + workspace + "/websites/my-editor",
  );
  assert.equal(location.searchParams.get("path"), headers["X-Forwarded-Uri"]);
  assert.ok(location.href.endsWith("#"));
  for (const change of [
    { host: "other.example.org" },
    { "X-Roy-Workspace": other },
    { "Sec-Fetch-Mode": "cors" },
    { "Sec-Fetch-Dest": "iframe" },
    { "X-Forwarded-Method": "POST", Origin: "https://" + headers.host },
    { "X-Roy-Upgrade": "websocket", Origin: "https://" + headers.host },
    { "X-Forwarded-Uri": "//other.example.org" },
    { "X-Forwarded-Uri": "//user@" + headers.host },
    { "X-Forwarded-Uri": "/#fragment" },
    { "X-Forwarded-Uri": "/" + "a".repeat(2048) },
  ]) {
    assert.equal((await verify("", { ...headers, ...change })).status, 401);
  }
  assert.equal((await verify("", { ...headers, Origin: "https://other.example.org" })).status, 403);
});

test("the configured dashboard is a concrete allowed origin", () => {
  const env = {
    ROYCOMPUTING_COMPUTER_ID: "comp_aB3dE5gH7jK",
    ROYCOMPUTING_COMPUTER_DOMAIN: "demo123.test.roycomputing.net",
    DASHBOARD_ORIGIN: origin,
  };
  const origins = loginOriginsSchema.parse("https://*.example.com:*");
  assert.equal(readDashboard(env, origins).origin, origin);
  for (const value of ["https://other.test", "https://*.example.com", origin + "/foo", undefined]) {
    assert.throws(() => readDashboard({ ...env, DASHBOARD_ORIGIN: value }, origins));
  }
});
