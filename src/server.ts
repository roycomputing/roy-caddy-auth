import { chmodSync, lstatSync } from "node:fs";
import { serve } from "bun";
import type { Dashboard } from "./dashboard.ts";
import type { LoginOrigins } from "./loginOrigins.ts";
import { controlApp, proxyApp } from "./http.ts";
import { Sessions } from "./sessions.ts";

export function start(directory: string, origins: LoginOrigins, dashboard: Dashboard) {
  // The directory is provisioned by systemd. Only the service can replace sockets.
  const info = lstatSync(directory);
  if (!info.isDirectory() || info.uid !== process.getuid?.() || (info.mode & 0o022) !== 0) {
    throw new Error("Unsafe runtime directory");
  }

  process.umask(0o077);
  const sessions = new Sessions();
  const control = controlApp(sessions);
  const proxy = proxyApp(sessions, origins, dashboard);
  const options = { development: false, maxRequestBodySize: 4096 };
  const admin = serve({ ...options, unix: `${directory}/control.sock`, fetch: control.fetch });
  chmodSync(`${directory}/control.sock`, 0o600);
  const http = serve({ ...options, unix: `${directory}/auth.sock`, fetch: proxy.fetch });
  chmodSync(`${directory}/auth.sock`, 0o660);
  const timer = setInterval(() => {
    sessions.prune();
  }, 60_000);

  function stop() {
    clearInterval(timer);
    Promise.all([admin.stop(true), http.stop(true)]).catch(() => {
      process.exit(1);
    });
  }
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
}
