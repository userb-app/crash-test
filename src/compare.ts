/**
 * Compare two crash tests of the same app: what broke since last time, what got fixed and
 * what is still pending. Each problem is recognized by WHAT it is and WHERE (not its numbers):
 * a page going from 3.1 s to 3.3 s doesn't count as new. Pure functions.
 */
import type { UrlCheckResult } from "./engine/url-check.ts";
import { NOISE } from "./fixes.ts";

export type AtomKind =
  | "notLoaded" | "failedReq" | "overflow" | "brokenImages" | "slow" | "error" | "brokenLink"
  | "tapError" | "menuDead" | "buttonDead" | "searchDead" | "overlap" | "exposed" | "noindex" | "slowLcp" | "secretKey" | "openPage"
  | "sourceMap" | "noHttps" | "ogBroken" | "a11y" | "placeholder" | "newScript" | "authBroken";
export type Atom = { key: string; kind: AtomKind; path: string | null; label: string | null; tap: boolean };
export type Comparison = { fresh: Atom[]; fixed: Atom[]; still: Atom[]; unchecked: Atom[] };

const TEXT: Record<AtomKind, string> = {
  notLoaded: "{path} doesn't load", failedReq: "Data requests fail on {path}", overflow: "{path} doesn't fit on phones",
  brokenImages: "Broken images on {path}", slow: "{path} is slow to load", error: "Page error: {label}", brokenLink: "Broken link: {path}",
  tapError: "\"{label}\" breaks the page ({path})", menuDead: "The \"{label}\" menu doesn't open ({path})", buttonDead: "\"{label}\" does nothing ({path})",
  searchDead: "Search doesn't respond ({path})", overlap: "Text covered on phones ({path})", exposed: "A private file can be downloaded: {label}",
  noindex: "Tells Google not to show it", secretKey: "A secret key in the public code", openPage: "{path} visible without signing in",
  sourceMap: "Original source code can be downloaded: {label}", noHttps: "The http:// version doesn't redirect to https://",
  ogBroken: "The link-sharing image is broken", a11y: "Accessibility: {label}", placeholder: "Template leftovers: \"{label}\"",
  newScript: "Loads code from a new site: {label}", authBroken: "The sign-in or sign-up page lost its form ({path})", slowLcp: "Main content is slow to appear on 4G",
};

/** The problems in a crash test, one by one, each with a stable key. */
export function atoms(r: UrlCheckResult): Atom[] {
  const out = new Map<string, Atom>();
  const add = (kind: AtomKind, path: string | null, label: string | null = null, tap = false) => {
    const key = [kind, path ?? "", label ?? ""].join("|");
    if (!out.has(key)) out.set(key, { key, kind, path, label, tap });
  };
  const broken = new Set(r.brokenLinks.map((l) => l.path));
  for (const x of r.results) {
    if (broken.has(x.path) || x.blocked) continue;
    if (x.status === 0 || x.status >= 400) add("notLoaded", x.path);
    if (x.failedRequests.length) add("failedReq", x.path);
    if (x.overflow) add("overflow", x.path);
    if (x.brokenImages > 0) add("brokenImages", x.path);
    if (x.loadMs > 4000) add("slow", x.path);
    if (x.overlaps?.length) add("overlap", x.path);
    for (const e of x.errors) if (!NOISE.test(e)) add("error", null, e.slice(0, 160));
    for (const p of x.placeholders ?? []) add("placeholder", null, p);
    if (x.authForm === false) add("authBroken", x.path);
    for (const t of x.taps ?? []) {
      if (t.outcome === "error") add("tapError", x.path, t.label, true);
      else if (t.outcome === "nothing") add(t.kind === "menu" ? "menuDead" : t.kind === "search" ? "searchDead" : "buttonDead", x.path, t.label, true);
    }
  }
  for (const l of r.brokenLinks) add("brokenLink", l.path);
  const e = r.extra;
  for (const f of e?.security?.exposed ?? []) add("exposed", null, f);
  if (e?.attack?.secrets) add("secretKey", null);
  for (const o of e?.attack?.open ?? []) add("openPage", o.path);
  if (e?.share?.noindex) add("noindex", null);
  for (const f of e?.security?.sourceMaps ?? []) add("sourceMap", null, f);
  if (e?.security && e.security.httpRedirects === false) add("noHttps", null);
  if (e?.share?.ogImage && e.share.ogImageOk === false) add("ogBroken", null);
  for (const i of e?.a11y?.issues ?? []) add("a11y", null, i.help.slice(0, 120));
  for (const h of e?.thirdParty ?? []) add("newScript", null, h);
  if (e?.perf?.lcpMs && e.perf.lcpMs > 4000) add("slowLcp", null);
  return [...out.values()];
}

/** Did the new test look at that place again? If not, we can't say it was fixed. */
function lookedAgain(a: Atom, now: UrlCheckResult): boolean {
  const e = now.extra;
  if (a.kind === "brokenLink") return true;
  if (a.kind === "openPage") return !!e?.attack?.checked.includes(a.path ?? "");
  if (a.tap) return now.results.some((x) => x.path === a.path && (x.taps?.length ?? 0) > 0);
  if (a.path) return now.pages.includes(a.path) || now.results.some((x) => x.path === a.path);
  if (a.kind === "slowLcp") return !!e?.perf;
  if (a.kind === "noindex" || a.kind === "ogBroken") return !!e?.share;
  if (a.kind === "exposed" || a.kind === "sourceMap" || a.kind === "noHttps") return !!e?.security;
  if (a.kind === "secretKey") return !!e?.attack;
  if (a.kind === "a11y") return !!e?.a11y;
  if (a.kind === "newScript") return !!e?.thirdParty;
  if (a.kind === "placeholder") return now.results.length > 0;
  return true;
}

export function compareChecks(before: UrlCheckResult, now: UrlCheckResult): Comparison {
  const prev = atoms(before);
  const cur = atoms(now);
  const prevKeys = new Set(prev.map((a) => a.key));
  const curKeys = new Set(cur.map((a) => a.key));
  const gone = prev.filter((a) => !curKeys.has(a.key));
  return {
    fresh: cur.filter((a) => !prevKeys.has(a.key)),
    still: cur.filter((a) => prevKeys.has(a.key)),
    fixed: gone.filter((a) => lookedAgain(a, now)),
    unchecked: gone.filter((a) => !lookedAgain(a, now)),
  };
}

export const atomText = (a: Atom) => TEXT[a.kind].replace("{path}", a.path ?? "").replace("{label}", a.label ?? "");
