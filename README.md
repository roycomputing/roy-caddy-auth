# roy-caddy-auth

`roy-caddy-auth` protects private websites served from your [RoyComputing](https://roycomputing.com/) workspaces. RoyComputing handles setup and runs the service for you. There's nothing you need to install, configure or start.

We publish this code so you can inspect what runs on your computer. The service was designed specifically for RoyComputing's workspace dashboard, website addresses and host configuration, though it can be adapted to other environments.

## Opening a private workspace website

You can open a private website from your workspace dashboard or bookmark a page on the website. When you need to sign in, your browser takes you through RoyComputing and back to the requested page. Sharing the URL gives someone else the address without granting them access.

1. RoyComputing verifies your access to the computer and identifies the workspace and website you selected. We then run `roy-caddy-auth issue-ticket` on your computer host over SSH. The command returns a one-time ticket valid only for that website's hostname, workspace ID and destination URL.
2. The dashboard takes you to the website by automatically submitting a form in your browser. The form carries the one-time ticket to `/_roy/login` over HTTPS. The auth service accepts the ticket, sets a session cookie for that website and redirects your browser to the page you requested.
3. For each subsequent request, Caddy checks the session locally using [forward_auth](https://caddyserver.com/docs/caddyfile/directives/forward_auth). After a successful check, Caddy forwards the request to the application in the workspace. The [Caddy snippet](deploy/roy-private.caddy) passes the application's cookies through while keeping Roy session cookies out of the workspace.

The daemon listens on two Unix sockets. It has no TCP listener, database, external authentication calls or telemetry. Tickets and sessions are independent random 32-byte values held in memory. A restart invalidates both. The service does not collect usernames or passwords.

| Credential      | Lifetime               | Scope                                  |
| --------------- | ---------------------- | -------------------------------------- |
| Launch ticket   | 30 seconds, single use | Website, workspace and destination URL |
| Browser session | 7 days from login      | Website and workspace                  |

Each computer host can hold up to 4,096 sessions and 4,096 outstanding tickets across all its workspaces. If the session store is still full after expired entries are removed, a new login replaces the oldest session. The affected browser can sign in again from the dashboard. When the ticket store is full, the service refuses to issue new tickets until space becomes available.

## RoyComputing workspace IDs and website addresses

RoyComputing calls the last group of a workspace's Incus `volatile.uuid` its `roy_unique_id`. It consists of exactly 12 lowercase hexadecimal characters. For example, the workspace with UUID `a3f8c2e1-7b4d-4e9a-8c1f-2d6b5a9e0f3c` has the ID `2d6b5a9e0f3c`. This ID survives a workspace rename and is visible in the website address. Knowing it grants no access.

When a [RoySkill](https://github.com/roycomputing/royskills#serving-a-website-from-a-workspace) publishes a website, it reads the workspace ID on the computer host. This example shows how it builds the hostname for a website named `editor` in a workspace named `blueberry`.

```bash
uuid=$(incus config get local:blueberry volatile.uuid --project default)
roy_unique_id=${uuid##*-}
hostname="editor-$roy_unique_id.$ROYCOMPUTING_COMPUTER_DOMAIN"
```

The examples below use the fictitious computer domain `demo123.roycomputing.net`. The resulting website is `editor-2d6b5a9e0f3c.demo123.roycomputing.net`. The Caddy configuration, ticket issuer and workspace-wide revocation command all use the same ID, `2d6b5a9e0f3c`. The service rejects a full UUID in all three places. Caddy sends the configured ID in `X-Roy-Workspace` and the service checks it alongside the website hostname.

## What runs on your computer host

Each website runs in an Incus container. [Caddy](https://caddyserver.com/) and a single instance of `roy-caddy-auth` run on the computer host and serve all its workspaces. The auth service runs under a dedicated system account named `roy-caddy-auth` with its own group and no interactive login. The [deployment files](deploy/) show how the service is configured on the host.

| Component | Location on the host |
| --- | --- |
| Compiled executable, mode 0755 | `/usr/local/bin/roy-caddy-auth` |
| [Service](deploy/roy-caddy-auth.service) | `/etc/systemd/system/roy-caddy-auth.service` |
| [Caddy group drop-in](deploy/caddy-group.conf) | `/etc/systemd/system/caddy.service.d/roy-caddy-auth.conf` |
| [Caddy snippet](deploy/roy-private.caddy) | `/etc/caddy/roy-private.caddy` |

The service reads the allowed dashboard origins from `/etc/roy-caddy-auth/environment`. In production, the file contains these settings.

```ini
LOGIN_ORIGINS=https://app.roycomputing.com
DASHBOARD_ORIGIN=https://app.roycomputing.com
```

In staging, `LOGIN_ORIGINS` contains a space-separated list of dashboard origins. It includes local development servers, branch previews and Tailscale hosts. A leading `*` matches a nonempty name within the first DNS label, as in `https://*-dashboard.example.org:*`. The optional `:*` allows any port. HTTP is limited to `localhost` and `127.0.0.1`. The service checks the origin of each login form against these patterns. Each ticket and session remains bound to one website and workspace.

The host's `/etc/caddy/Caddyfile` imports the authentication snippet before the individual website configurations. The sites share the host's wildcard TLS certificate.

```caddyfile
import /etc/caddy/roy-private.caddy
import roycomputing.d/*.caddy
```

In the editor example, the RoySkill writes `/etc/caddy/roycomputing.d/editor-2d6b5a9e0f3c.private.caddy` on the host. RoyComputing checks for this private site file before requesting a ticket. Caddy serves the website over HTTPS on port 443 and reaches the editor on port 8080 using the workspace's Incus DNS name.

```caddyfile
editor-2d6b5a9e0f3c.demo123.roycomputing.net {
    import roy-private 2d6b5a9e0f3c
    reverse_proxy blueberry.incus:8080
}
```

During setup, systemd reloads the unit files and starts `roy-caddy-auth`. Caddy's configuration is validated before Caddy restarts with access to the authentication socket.

The application listens on the private workspace network. Caddy checks each incoming request before forwarding it to the application. Only `/_roy/login` and `/_roy/logout` go directly to the auth service. All other paths under `/_roy/` reach the application after the usual session check. Applications can still require their own login.

The auth service sets `Cache-Control: no-store` on its own responses. Caddy preserves the application's cache headers, so browsers can reuse cached content after logout. A shared cache in front of Caddy would need to bypass these sites to preserve the authentication check.

## How the dashboard exchanges a ticket for a session

When you open the editor, RoyComputing uses SSH to run the following command on the host as the service account or root. The command requests a ticket from the local service through `control.sock`. RoyComputing reads the ticket from the command's standard output and returns it to the dashboard. The ticket stays out of the terminal, logs, URLs, analytics and persistent storage.

```sh
roy-caddy-auth issue-ticket \
  --site editor-2d6b5a9e0f3c.demo123.roycomputing.net \
  --workspace-id 2d6b5a9e0f3c \
  --path '/project/123?view=files#readme'
```

The optional `--path` defaults to `/` and accepts up to 2,048 characters. Relative URLs resolve from the root of the website. Absolute URLs must have the same HTTPS origin, including the hostname and port. The service rejects embedded usernames and passwords. Query strings and fragments are supported. The destination is visible in the browser, so the dashboard sends the ticket separately.

In this example, your browser navigates to `https://editor-2d6b5a9e0f3c.demo123.roycomputing.net/_roy/login` by submitting an HTML form using `POST` and `application/x-www-form-urlencoded`. The dashboard fills in the form's only field, a hidden field named `ticket`, just before submission. The service checks the browser's `Origin` header against `LOGIN_ORIGINS`. On success, it consumes the ticket and sets the host-only cookie `__Host-roy-session` with `Secure`, `HttpOnly`, `SameSite=Lax` and `Path=/`. Your browser then follows the service's `303 See Other` redirect to `/project/123?view=files#readme`.

The service checks the website origin on requests such as form submissions and WebSocket upgrades. Ordinary top-level links and bookmarks work with an existing session. When a browser opens a page without a valid session, the service redirects it to the configured RoyComputing dashboard. The host supplies `ROYCOMPUTING_COMPUTER_ID` and `ROYCOMPUTING_COMPUTER_DOMAIN` through systemd. The service checks the hostname against that domain and the workspace’s `roy_unique_id` before extracting the website name. `DASHBOARD_ORIGIN` must be a single allowed login origin. The redirect carries the original path and query string through the dashboard and sign-in provider, so applications should keep credentials out of both. An explicit empty fragment prevents the browser from forwarding the original fragment.

Only top-level GET document navigations with browser Fetch Metadata start automatic sign-in. Requests without a session from API clients, WebSockets and embedded pages receive 401 without a Basic Auth challenge when otherwise allowed. Origin checks reject forbidden requests with 403.

## Embedding private websites

The dashboard can sign in to a private website inside an iframe. For example, when you select Desktop, the dashboard requests a ticket for `desktop-<roy_unique_id>.<computer-domain>` and your browser submits the form into the desktop iframe. The service recognizes an iframe navigation from the browser’s Fetch Metadata and checks the dashboard origin and ticket.

The iframe gets a separate `__Host-roy-embedded-session` cookie with `Secure`, `HttpOnly`, `Path=/`, `SameSite=None` and [`Partitioned`](https://developer.mozilla.org/en-US/docs/Web/Privacy/Guides/Third-party_cookies/Partitioned_cookies). Browsers that support partitioning keep this cookie under the dashboard’s top-level site. If your browser blocks embedded sessions, “Open desktop in a new tab” uses the regular website sign-in flow.

Caddy checks the session for the viewer and its WebSocket connection. It removes both Roy cookies and supplies the workspace’s KasmVNC password only on requests to KasmVNC. The host stores that credential in the desktop site file, readable by root and the Caddy group. The password stays out of the browser and the dashboard.

Caddy adds a `frame-ancestors` policy that allows only the dashboard and the website itself to frame its pages. Applications can restrict framing further. In staging, a login pattern like `https://*-dashboard.example.org:*` becomes `https://*.example.org:*` for framing because CSP only supports a wildcard for an entire DNS label.

The service rejects cross-origin browser API requests, including requests from another private website in the same workspace.

## Sign-out and revocation

A same-origin `POST /_roy/logout` invalidates the sessions whose cookies the browser sends and expires those cookies. The browser can hold separate embedded sessions in different partitions. Signing out of RoyComputing alone leaves website sessions active. The host supports three scopes for revoking outstanding tickets and sessions. The examples below cover a single website, every website in a workspace and the entire computer, respectively.

```sh
roy-caddy-auth revoke --site editor-2d6b5a9e0f3c.demo123.roycomputing.net
roy-caddy-auth revoke --workspace-id 2d6b5a9e0f3c
roy-caddy-auth revoke-all
```

Revocation takes effect on the next request or handshake. Established WebSockets and active streams can continue until disconnected. Application-specific credentials and pairing state have their own lifetimes.

## What the service trusts

- Before requesting a ticket, RoyComputing verifies the computer assignment, matches the workspace ID to a single running workspace and checks for the website’s `.private.caddy` file. The service trusts Caddy’s configuration to route requests to the correct application. It does not inspect Incus containers or detect reassignment. Renaming a workspace requires updating its `.incus` address in Caddy. Reusing a name or reassigning a computer requires revoking access and removing obsolete routes.
- The service owns `/run/roy-caddy-auth` (0750). Only the service account and root can use `control.sock` (0600) to issue tickets or revoke access. Caddy uses `auth.sock` (0660) for login, logout and verification.
- A session grants access to the whole website. Applications on that origin can act with the browser's privileges.

## Building and testing the service locally

These steps are for contributors and anyone who wants to verify the code locally. They run independently of your RoyComputing computer and require neither a RoyComputing account nor an Incus workspace.

Use Node 26, pnpm 12, Bun 1.4.5 and stock Caddy 2.11.9 on Linux.

```sh
pnpm install --frozen-lockfile
pnpm check
pnpm test
pnpm exec oxfmt --check
pnpm build
node test/integration.mjs
```

The integration test runs the compiled executable, Caddy and a temporary application over local Unix sockets. Tests use `--directory` for temporary sockets. The executable at `dist/roy-caddy-auth` includes the runtime. Neither Node nor Bun needs to be installed on the RoyComputing computer host.

The [build workflow](.github/workflows/check.yml) tests Linux x64 and ARM64 binaries. A matching version tag such as `v0.5.0` triggers the [release workflow](.github/workflows/release.yml), which publishes both binaries to GitHub Releases. Each release has its own versioned download URLs.

When reporting a problem, use synthetic hostnames and redact credentials and request bodies. Keep sensitive security reports out of public issues.
