import { parseArgs } from "node:util";
import { z } from "zod";
import metadata from "../package.json" with { type: "json" };
import { issueRequestSchema, revokeSchema, tokenSchema } from "./protocol.ts";
import { loginOriginsSchema } from "./loginOrigins.ts";
import { readDashboard } from "./dashboard.ts";
import { start } from "./server.ts";

const help = `roy-caddy-auth ${metadata.version}

roy-caddy-auth protects workspace websites served by Caddy on a RoyComputing computer host.

  serve --origins https://app.roycomputing.com
  issue-ticket --site HOST --workspace-id ROY_UNIQUE_ID [--path URL]
  revoke --site HOST
  revoke --workspace-id ROY_UNIQUE_ID
  revoke-all

serve reads ROYCOMPUTING_COMPUTER_ID, ROYCOMPUTING_COMPUTER_DOMAIN and
DASHBOARD_ORIGIN from the host environment.
--origins accepts a space-separated list in one argument. Staging uses
a leading * for preview or machine names and :* for any port.
HOST is the website hostname, e.g. editor-2d6b5a9e0f3c.demo123.roycomputing.net.
ROY_UNIQUE_ID is the last group of the workspace's Incus volatile.uuid
(12 lowercase hexadecimal characters, e.g. 2d6b5a9e0f3c).
--path accepts a relative or absolute URL on the site's HTTPS origin. Defaults to /.
All commands accept --directory /run/roy-caddy-auth.
Only issue-ticket writes a credential to stdout. Never log its output.`;

async function send(directory: string, operation: string, data: unknown) {
  const response = await fetch(`http://localhost/${operation}`, {
    unix: `${directory}/control.sock`,
    redirect: "error",
    signal: AbortSignal.timeout(5000),
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  if (!response.ok) {
    throw new Error("Control request failed");
  }
  if (operation === "issue-ticket") {
    process.stdout.write(`${tokenSchema.parse(await response.text())}\n`);
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || (args.length === 1 && args[0] === "--help")) {
    console.log(help);
    return;
  }
  if (args.length === 1 && args[0] === "--version") {
    console.log(metadata.version);
    return;
  }
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      directory: { type: "string", default: "/run/roy-caddy-auth" },
      origins: { type: "string" },
      site: { type: "string" },
      "workspace-id": { type: "string" },
      path: { type: "string" },
    },
  });
  const { directory, ...options } = values;
  const [command] = z.tuple([z.string()]).parse(positionals);
  if (command === "serve") {
    const { origins } = z.strictObject({ origins: loginOriginsSchema }).parse(options);
    start(directory, origins, readDashboard(process.env, origins));
    return;
  }
  if (command === "revoke-all" && Object.keys(options).length === 0) {
    await send(directory, "revoke", { all: true });
    return;
  }
  const { "workspace-id": workspace, ...rest } = options;
  const scope = workspace === undefined ? rest : { ...rest, workspace };
  if (command === "issue-ticket") {
    await send(directory, command, issueRequestSchema.parse(scope));
  } else if (command === "revoke") {
    await send(directory, command, revokeSchema.parse(scope));
  } else {
    throw new Error("Unknown command");
  }
}

try {
  await main();
} catch {
  // Do not echo arguments, request bodies or server responses.
  console.error("Command failed. Check --help, the service status and socket permissions.");
  process.exit(1);
}
