import { z } from "zod";

export const siteSchema = z.hostname().toLowerCase();
// RoyComputing's roy_unique_id is the last group of the Incus volatile.uuid.
export const royUniqueIdSchema = z.string().regex(/^[0-9a-f]{12}$/u);
export const tokenSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/u);

export const issueRequestSchema = z.strictObject({
  site: siteSchema,
  workspace: royUniqueIdSchema,
  path: z.string().max(2048).default("/"),
});

export const issueSchema = issueRequestSchema.transform(({ site, workspace, path }, ctx) => {
  const origin = `https://${site}`;
  const url = URL.parse(path, origin);
  // A blob URL can inherit the site's origin. Require HTTPS itself as well.
  if (!url || url.protocol !== "https:" || url.origin !== origin || url.username || url.password) {
    ctx.addIssue({
      code: "custom",
      path: ["path"],
      message: "Expected a same-origin HTTPS destination without credentials",
    });
    return z.NEVER;
  }
  // Keep the absolute URL. A normalized pathname can start with two slashes,
  // which a browser would interpret as a new hostname in a relative redirect.
  return { site, workspace, destination: url.href };
});

export const revokeSchema = z.union([
  z.strictObject({ site: siteSchema }),
  z.strictObject({ workspace: royUniqueIdSchema }),
  z.strictObject({ all: z.literal(true) }),
]);

export type Site = Pick<z.infer<typeof issueSchema>, "site" | "workspace">;
export type Launch = z.infer<typeof issueSchema>;
export type Revocation = z.infer<typeof revokeSchema>;
