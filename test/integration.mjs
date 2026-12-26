import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer, request } from "node:http";
import { setTimeout } from "node:timers/promises";
import test from "node:test";

const workspace = "2d6b5a9e0f3c";
const site = `editor-${workspace}.demo123.roycomputing.net`;
const origin = "https://app.roycomputing.com";
const bin = process.env.ROY_TEST_BIN ?? "./dist/roy-caddy-auth";

async function start(t, program, args, socket) {
  const child = spawn(program, args, {
    env: {
      ...process.env,
      DASHBOARD_ORIGIN: origin,
      ROYCOMPUTING_COMPUTER_ID: "comp_aB3dE5gH7jK",
      ROYCOMPUTING_COMPUTER_DOMAIN: "demo123.roycomputing.net",
    },
    stdio: ["ignore", "ignore", "inherit"],
  });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit");
      child.kill();
      await exited;
    }
  });
  for (let i = 0; i < 100 && child.exitCode === null; i++) {
    if ((await stat(socket).catch(() => null))?.isSocket()) return;
    await setTimeout(50);
  }
  assert.fail("Service did not start");
}

function send(socketPath, path, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath,
        path,
        headers: { host: site, ...headers },
        method: body === undefined ? "GET" : "POST",
        agent: false,
        signal: AbortSignal.timeout(3000),
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          text += chunk;
        });
        res.on("end", () => resolve({ code: res.statusCode, headers: res.headers, text }));
      },
    );
    req.on("upgrade", (res, socket) => {
      socket.destroy();
      resolve({ code: res.statusCode });
    });
    req.on("error", reject);
    req.end(body);
  });
}

test("standalone binary, permissions and Caddy request flow", async (t) => {
  const dir = await mkdtemp("/tmp/roy-caddy-auth-");
  const auth = dir + "/auth.sock";
  const proxy = dir + "/caddy.sock";
  const run = (...args) =>
    execFileSync(bin, [...args, "--directory", dir], { encoding: "utf8" }).trim();
  const issue = (path = "/chat") =>
    run("issue-ticket", "--workspace-id", workspace, "--site", site, "--path", path);
  await start(
    t,
    bin,
    [
      "serve",
      "--directory",
      dir,
      "--origins",
      origin + " http://localhost:* https://*-dashboard.example.org:*",
    ],
    auth,
  );
  assert.equal((await stat(auth)).mode & 0o777, 0o660);
  assert.equal((await stat(dir + "/control.sock")).mode & 0o777, 0o600);
  assert.equal((await send(auth, "/issue-ticket", {}, "{}")).code, 404);
  for (const path of ["//other.example.org", `https://user@${site}/`, `blob:https://${site}/id`]) {
    const body = JSON.stringify({ site, workspace, path });
    const rejected = await send(
      dir + "/control.sock",
      "/issue-ticket",
      { "content-type": "application/json" },
      body,
    );
    assert.equal(rejected.code, 400, path);
  }
  const upstream = createServer(async (req, res) => {
    let bytes = 0;
    for await (const chunk of req) bytes += chunk.length;
    res.setHeader("Set-Cookie", [
      "theme=dark; Path=/",
      "__Host-roy-session=invalid; Secure; Path=/",
      "__Host-roy-embedded-session=invalid; Secure; Path=/",
    ]);
    if (req.url === "/deny-frame") res.setHeader("X-Frame-Options", "deny");
    if (req.url === "/own-policy")
      res.setHeader("Content-Security-Policy", "frame-ancestors 'none'");
    if (req.url === "/app.js") {
      res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
      res.setHeader("ETag", '"v1"');
      if (req.headers["if-none-match"] === '"v1"') {
        res.writeHead(304).end();
        return;
      }
    }
    res.end(
      JSON.stringify({
        cookies: req.headers.cookie ?? "",
        internal: req.headers["x-roy-cookies"],
        bytes,
      }),
    );
  });
  upstream.on("upgrade", (req, socket) => {
    socket.end(
      "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    );
  });
  upstream.listen(dir + "/upstream.sock");
  await once(upstream, "listening");
  t.after(() => {
    upstream.close();
  });
  const snippet = (await readFile("deploy/roy-private.caddy", "utf8")).replaceAll(
    "/run/roy-caddy-auth",
    dir,
  );
  await writeFile(
    dir + "/Caddyfile",
    `{
  admin off
  persist_config off
  auto_https off
}
${snippet}
http:// {
  bind unix/${proxy}
  import roy-private ${workspace}
  reverse_proxy unix/${dir}/upstream.sock
}
`,
  );
  await start(t, "caddy", ["run", "--config", dir + "/Caddyfile"], proxy);
  t.after(() => rm(dir, { force: true, recursive: true }));
  const login = (ticket, from = origin) =>
    send(
      proxy,
      "/_roy/login",
      { origin: from, "content-type": "application/x-www-form-urlencoded" },
      "ticket=" + ticket,
    );
  const denied = await send(proxy, "/");
  assert.equal(denied.code, 401);
  assert.equal(denied.headers["cache-control"], "no-store");
  const navigation = { "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document" };
  const pagePath = "/project/123?name=a%26b&empty=&name=two";
  const automatic = await send(proxy, pagePath, { ...navigation, "X-Forwarded-Uri": "/spoofed" });
  assert.equal(automatic.code, 302);
  assert.equal(
    automatic.headers.location,
    origin +
      "/comp_aB3dE5gH7jK/workspaces/" +
      workspace +
      "/websites/editor?path=" +
      encodeURIComponent(pagePath) +
      "#",
  );
  assert.equal(automatic.headers["cache-control"], "no-store");
  const desktop = `desktop-${workspace}.demo123.roycomputing.net`;
  const frame = {
    ...navigation,
    host: desktop,
    "Sec-Fetch-Dest": "iframe",
    "Sec-Fetch-Site": "cross-site",
  };
  assert.equal((await send(proxy, "/", frame)).code, 401);
  const viewerTicket = run("issue-ticket", "--workspace-id", workspace, "--site", desktop);
  const viewer = await send(
    proxy,
    "/_roy/login",
    {
      ...frame,
      origin,
      "content-type": "application/x-www-form-urlencoded",
    },
    "ticket=" + viewerTicket,
  );
  assert.equal(viewer.code, 303);
  const viewerCookie = viewer.headers["set-cookie"][0].split(";")[0];
  const loaded = await send(proxy, "/", { ...frame, cookie: viewerCookie });
  assert.equal(loaded.code, 200);
  assert.equal(JSON.parse(loaded.text).cookies, "");
  assert.deepEqual(loaded.headers["set-cookie"].filter(Boolean), ["theme=dark; Path=/"]);
  const upgrade = {
    host: desktop,
    cookie: viewerCookie,
    connection: "Upgrade",
    upgrade: "websocket",
  };
  assert.equal((await send(proxy, "/websockify", { ...upgrade, origin })).code, 403);
  assert.equal(
    (await send(proxy, "/websockify", { ...upgrade, origin: "https://" + desktop })).code,
    101,
  );
  const previewTicket = issue();
  assert.equal((await login(previewTicket, "https://nested.dev-dashboard.example.org")).code, 403);
  assert.equal((await login(previewTicket, "https://dev-dashboard.example.org:8443")).code, 303);
  assert.equal((await login(issue(), "http://localhost:5173")).code, 303);
  const ticket = issue("/project/my%20project/index.html?view=files#readme");
  const result = await login(ticket);
  assert.equal(result.code, 303);
  assert.equal(
    result.headers.location,
    `https://${site}/project/my%20project/index.html?view=files#readme`,
  );
  assert.equal(
    (await login(issue(`https://${site}/文件`))).headers.location,
    `https://${site}/%E6%96%87%E4%BB%B6`,
  );
  assert.equal(result.headers["cache-control"], "no-store");
  assert.equal((await login(ticket)).code, 403);
  const cookie = result.headers["set-cookie"][0].split(";")[0];
  for (const path of ["/_roy/settings", "/_roy/Login", "/_roy/login/help", "/_roy/logout/"]) {
    assert.equal((await send(proxy, path)).code, 401, path);
    assert.equal((await send(proxy, path, { cookie })).code, 200, path);
  }
  const sibling = {
    cookie,
    origin: `https://chat-${workspace}.demo123.roycomputing.net`,
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-site",
  };
  assert.equal((await send(proxy, "/chat", sibling)).code, 403);
  assert.equal((await send(proxy, "/chat", sibling, "data")).code, 403);
  const ok = await send(proxy, "/chat", { cookie, "X-Roy-Cookies": "forged" });
  const policy = `frame-ancestors 'self' ${origin}`;
  assert.equal(ok.headers["content-security-policy"], policy);
  assert.equal(loaded.headers["content-security-policy"], policy);
  for (const path of ["/deny-frame", "/own-policy"]) {
    const headers = (await send(proxy, path, { cookie })).headers;
    assert.ok(headers["content-security-policy"].includes("frame-ancestors 'none'"));
    assert.ok(headers["content-security-policy"].includes(policy));
  }
  assert.equal(ok.code, 200);
  assert.deepEqual(JSON.parse(ok.text), { cookies: "", bytes: 0 });
  assert.deepEqual(ok.headers["set-cookie"].filter(Boolean), ["theme=dark; Path=/"]);
  assert.equal(ok.headers["cache-control"], undefined);
  const asset = await send(proxy, "/app.js", { cookie });
  assert.equal(asset.headers["cache-control"], "public, max-age=31536000, immutable");
  assert.equal(asset.headers.etag, '"v1"');
  const conditional = { cookie, "If-None-Match": asset.headers.etag };
  assert.equal((await send(proxy, "/app.js", conditional)).code, 304);
  assert.deepEqual(
    JSON.parse((await send(proxy, "/chat", { cookie: cookie + "; theme=dark" })).text),
    { cookies: "theme=dark", bytes: 0 },
  );
  assert.equal((await send(proxy, "/chat", { cookie, host: "other.example.org" })).code, 401);
  assert.equal(
    (await send(proxy, "/chat", { cookie, origin: "https://other.example.org" }, "data")).code,
    403,
  );
  assert.equal(
    (await send(proxy, "/chat", { cookie, origin: "https://" + site }, "data")).code,
    200,
  );
  assert.equal(
    (await send(proxy, "/chat", { cookie, connection: "Upgrade", upgrade: "websocket" })).code,
    403,
  );
  assert.equal(
    (
      await send(proxy, "/chat", {
        cookie,
        origin: "https://" + site,
        connection: "Upgrade",
        upgrade: "websocket",
      })
    ).code,
    101,
  );
  const post = await send(proxy, "/chat", { cookie, origin: "https://" + site }, "x".repeat(8192));
  assert.equal(post.code, 200);
  assert.equal(JSON.parse(post.text).bytes, 8192);
  const pending = issue();
  run("revoke", "--workspace-id", workspace);
  assert.equal((await send(proxy, "/", { ...frame, cookie: viewerCookie })).code, 401);
  assert.equal((await send(proxy, "/app.js", conditional)).code, 401);
  assert.equal((await send(proxy, "/chat", { cookie })).code, 401);
  assert.equal((await login(pending)).code, 403);
  const second = await login(issue());
  const renewed = second.headers["set-cookie"][0].split(";")[0];
  assert.equal(
    (await send(proxy, "/_roy/logout", { cookie: renewed, origin: "https://" + site }, "")).code,
    204,
  );
  assert.equal((await send(proxy, "/chat", { cookie: renewed })).code, 401);
  const last = issue();
  run("revoke-all");
  assert.equal((await login(last)).code, 403);
});
