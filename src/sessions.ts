import { randomBytes } from "node:crypto";
import type { Launch, Revocation, Site } from "./protocol.ts";

export const sessionSeconds = 7 * 24 * 60 * 60;
const ticketSeconds = 30;
const capacity = 4096;

type Entry = Site & { expiresAt: number };

function matches(a: Site, b: Site) {
  return a.site === b.site && a.workspace === b.workspace;
}

function token() {
  return randomBytes(32).toString("base64url");
}

export class Sessions {
  readonly #tickets = new Map<string, Entry & Launch>();
  readonly #sessions = new Map<string, Entry & { embedded: boolean }>();

  issue(launch: Launch) {
    this.prune();
    if (this.#tickets.size >= capacity) {
      return null;
    }
    const ticket = token();
    this.#tickets.set(ticket, { ...launch, expiresAt: Date.now() + ticketSeconds * 1000 });
    return ticket;
  }

  // Check and consume synchronously. Two simultaneous POSTs cannot both win.
  redeem(ticket: string, target: Site, embedded = false) {
    const launch = this.#tickets.get(ticket);
    if (!launch || !matches(launch, target) || launch.expiresAt <= Date.now()) {
      return null;
    }
    this.#tickets.delete(ticket);
    if (this.#sessions.size >= capacity) {
      this.prune();
      if (this.#sessions.size >= capacity) {
        // Map iterates in creation order, even when a session was recently used.
        const oldest = this.#sessions.keys().next();
        if (!oldest.done) {
          this.#sessions.delete(oldest.value);
        }
      }
    }
    const session = token();
    this.#sessions.set(session, {
      ...target,
      embedded,
      expiresAt: Date.now() + sessionSeconds * 1000,
    });
    return { session, destination: launch.destination };
  }

  valid(session: string, target: Site, embedded = false) {
    const entry = this.#sessions.get(session);
    return entry?.embedded === embedded && matches(entry, target) && entry.expiresAt > Date.now();
  }

  logout(session: string, target: Site, embedded = false) {
    if (this.valid(session, target, embedded)) {
      this.#sessions.delete(session);
    }
  }

  revoke(scope: Revocation) {
    for (const entries of [this.#tickets, this.#sessions]) {
      for (const [key, entry] of entries) {
        if (
          "all" in scope ||
          ("site" in scope && entry.site === scope.site) ||
          ("workspace" in scope && entry.workspace === scope.workspace)
        ) {
          entries.delete(key);
        }
      }
    }
  }

  prune() {
    const now = Date.now();
    for (const entries of [this.#tickets, this.#sessions]) {
      for (const [key, entry] of entries) {
        if (entry.expiresAt <= now) {
          entries.delete(key);
        }
      }
    }
  }
}
