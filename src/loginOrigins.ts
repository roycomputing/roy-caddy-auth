import { z } from "zod";

// Only staging needs wildcard ports and preview or machine names.
// Validate wildcard hosts as ordinary hostnames with a sample first label.
const hostname = z.hostname();
const loginOrigin = z.string().transform((pattern, ctx) => {
  const anyPort = pattern.endsWith(":*");
  const base = anyPort ? pattern.slice(0, -2) : pattern;
  const wildcard = /^https:\/\/\*[.-]/u.test(base);
  const url = URL.parse(base);
  if (
    !url ||
    url.origin !== base ||
    (anyPort && url.port !== "") ||
    !hostname.safeParse(wildcard ? url.hostname.replace("*", "preview") : url.hostname).success ||
    (url.protocol !== "https:" &&
      !(url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1")))
  ) {
    ctx.addIssue({ code: "custom", message: "Invalid dashboard origin" });
    return z.NEVER;
  }
  const suffix = wildcard ? url.hostname.slice(1) : undefined;
  return { url, anyPort, suffix };
});

export const loginOriginsSchema = z
  .string()
  .transform((value) => value.split(" "))
  .pipe(z.array(loginOrigin));
export type LoginOrigins = z.infer<typeof loginOriginsSchema>;

export function allowsLogin(origins: LoginOrigins, origin: string | undefined) {
  const request = URL.parse(origin ?? "");
  if (!request || request.origin !== origin) {
    return false;
  }
  return origins.some(({ url, anyPort, suffix }) => {
    if (request.protocol !== url.protocol || (!anyPort && request.port !== url.port)) {
      return false;
    }
    if (!suffix) {
      return request.hostname === url.hostname;
    }
    // The wildcard must match a nonempty prefix and cannot cross a dot.
    return (
      request.hostname.endsWith(suffix) &&
      /^[a-z0-9-]+$/u.test(request.hostname.slice(0, -suffix.length))
    );
  });
}
