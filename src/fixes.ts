/**
 * "What to fix first": the measured results turned into concrete fixes, with where they
 * happen and a ready-to-paste prompt for an AI builder (Lovable, Bolt, Replit, Cursor…).
 * Pure functions: tested without a browser.
 */
import { DEVICES, type PageResult, type UrlCheckResult } from "./engine/url-check.ts";

export type Severity = "high" | "medium" | "low";
export type FixKind = "exposed" | "secretKey" | "openPage" | "notLoaded" | "tapError" | "pageError" | "deadButtons" | "menuDead" | "searchDead" | "overflow" | "overlap" | "small" | "tiny" | "slow" | "brokenLinks" | "brokenImages";
export type Area = "security" | "works" | "mobile" | "speed";
export type Fix = { kind: FixKind; key: string; severity: Severity; title: string; where: string; prompt: string };

export const AREA_NAMES: Record<Area, string> = { security: "Security from outside", works: "Buttons, pages and errors", mobile: "On a phone", speed: "Speed on 4G" };

const KINDS: Record<FixKind, { title: string; prompt: string }> = {
  secretKey: { title: "A secret key is in your public code", prompt: "My published site sends a secret key to every visitor's browser. Search the whole project for service_role, sb_secret_, sk_live_, sk-, sk-ant-, AKIA and private_key. Move every use of a secret key to server code (an API route or edge function) and read it from a server-only environment variable without a public prefix (no VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_). Then tell me which keys to rotate, because the old ones are already public." },
  openPage: { title: "{where} can be seen without signing in", prompt: "On my published app, {where} loads for a visitor who is not signed in. Protect it on the server: without a session, redirect to the login page, and make sure the data it loads is refused by the database or API too (not only hidden in the UI). Admin pages must also check the user's role on the server." },
  exposed: { title: "Private files can be downloaded: {detail}", prompt: "These files can be downloaded by anyone from the published site: {detail}. Remove them from the public build and make sure the server never serves them. Rotate any key that was inside." },
  notLoaded: { title: "{where} doesn't load", prompt: "The page {where} returns an error instead of loading. Find why and fix it so it loads for visitors." },
  tapError: { title: "Tapping \"{detail}\" breaks the page", prompt: "On {where}, tapping \"{detail}\" throws an error in the browser. Find the cause and fix it so the button works." },
  pageError: { title: "Error in the browser on {where}", prompt: "The browser shows this error on {where}: \"{detail}\". Find the cause and fix it." },
  deadButtons: { title: "Buttons that do nothing: {detail}", prompt: "These buttons do nothing when tapped: {detail}. Make each one do what it says, or remove it." },
  menuDead: { title: "The \"{detail}\" menu doesn't open", prompt: "On {where}, the \"{detail}\" menu doesn't open when clicked or tapped. Fix it so it opens and closes." },
  searchDead: { title: "Search doesn't respond", prompt: "On {where}, typing in the search box and pressing Enter does nothing. Make it show results." },
  overflow: { title: "{where} is wider than the phone screen", prompt: "On phones, {where} is wider than the screen and scrolls sideways ({detail}). Make it fit 360px wide without horizontal scroll." },
  overlap: { title: "Text covered on phones ({where})", prompt: "On phones, on {where}, some text is covered by other elements: {detail}. Fix the layout so nothing overlaps on screens 360–430px wide." },
  small: { title: "{n} buttons too small for a finger", prompt: "On phones, these buttons or links are smaller than a finger (under 44×44px): {detail}. Make every tappable element at least 44×44px with enough space between them." },
  tiny: { title: "Text too small to read on phones", prompt: "On phones there is text under 12px. Make body text at least 16px and secondary text at least 13px." },
  slow: { title: "Main content takes {detail} s to appear on 4G", prompt: "On a phone with 4G the main content takes {detail} seconds to appear. Reduce it: compress and resize images, lazy-load what's below the fold, and remove scripts the first screen doesn't need." },
  brokenLinks: { title: "Broken links: {detail}", prompt: "These links lead to pages that don't exist: {detail}. Fix them or remove them." },
  brokenImages: { title: "Broken images on {where}", prompt: "Some images on {where} don't load. Fix their paths or replace them." },
};

const AREA: Record<FixKind, Area> = {
  secretKey: "security", exposed: "security", openPage: "security",
  notLoaded: "works", tapError: "works", pageError: "works", deadButtons: "works", menuDead: "works", searchDead: "works", brokenLinks: "works", brokenImages: "works",
  overflow: "mobile", overlap: "mobile", small: "mobile", tiny: "mobile",
  slow: "speed",
};

const BIG = new Set(["ipad-mini", "tablet-android", "ipad-pro", "desktop", "wide"]);
const NAMES: Record<string, string> = Object.fromEntries(DEVICES.map((d) => [d.key, d.name]));
/** Browser notices a visitor never sees, and 401/403 requests (almost always "is there a session?"). */
export const NOISE = /%c|font-size:\s*0;?\s*color:\s*transparent|Content Security Policy directive .* is ignored|report-only|Download the React DevTools|\[Violation\]|favicon\.ico|DevTools failed to load|third-party cookie|Permissions-Policy header|preloaded using link preload but not used|status of 40[13]\b/i;
const RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2 };
const fill = (s: string, v: Record<string, string | number>) => s.replace(/\{(\w+)\}/g, (_, k) => String(v[k] ?? ""));

/** Everything worth fixing in a crash test, most serious first. */
export function fixesOf(r: UrlCheckResult): Fix[] {
  const out: Fix[] = [];
  const add = (kind: FixKind, severity: Severity, v: { where?: string; detail?: string; n?: number }) => {
    const vals = { where: v.where ?? "", detail: v.detail ?? "", n: v.n ?? 0 };
    out.push({ kind, key: `${kind}:${vals.where}:${vals.detail}`, severity, title: fill(KINDS[kind].title, vals), where: vals.where, prompt: fill(KINDS[kind].prompt, vals) });
  };
  const dev = (x: PageResult) => NAMES[x.device] ?? x.device;
  if (r.blocked) return [];
  const broken = new Set(r.brokenLinks.map((l) => l.path));
  const e = r.extra;

  if (e?.attack?.secrets) add("secretKey", "high", {});
  if (e?.security?.exposed.length) add("exposed", "high", { detail: e.security.exposed.join(", ") });
  // Clearly internal paths (admin, CRM…) open without a session are serious; ambiguous ones (/app, /account) are worth a look.
  for (const o of e?.attack?.open.slice(0, 2) ?? []) add("openPage", /^\/(admin|crm|dashboard|internal|staff|backoffice)(\/|$)/i.test(o.path) ? "high" : "medium", { where: o.path });
  const byPath = new Map<string, PageResult[]>();
  for (const x of r.results.filter((x) => !x.blocked)) byPath.set(x.path, [...(byPath.get(x.path) ?? []), x]);
  for (const [path, xs] of byPath) if (!broken.has(path) && xs.some((x) => x.status === 0 || x.status >= 400)) add("notLoaded", "high", { where: path });

  const taps = r.results.flatMap((x) => (x.taps ?? []).map((t) => ({ ...t, x })));
  for (const t of taps.filter((t) => t.outcome === "error").slice(0, 2)) add("tapError", "high", { where: `${t.x.path} · ${dev(t.x)}`, detail: t.label });
  for (const t of taps.filter((t) => t.outcome === "nothing" && t.kind === "menu").slice(0, 1)) add("menuDead", "high", { where: `${t.x.path} · ${dev(t.x)}`, detail: t.label });
  const dead = [...new Map(taps.filter((t) => t.outcome === "nothing" && t.kind === "button").map((t) => [t.label, t])).values()];
  if (dead.length) add("deadButtons", "medium", { detail: dead.slice(0, 4).map((t) => `"${t.label}" (${t.x.path})`).join(", ") });
  for (const t of taps.filter((t) => t.outcome === "nothing" && t.kind === "search").slice(0, 1)) add("searchDead", "medium", { where: t.x.path });

  // Real page errors: the most repeated one, once.
  const errs = new Map<string, Set<string>>();
  for (const x of r.results) if (!broken.has(x.path)) for (const m of x.errors) if (!NOISE.test(m)) errs.set(m, (errs.get(m) ?? new Set()).add(x.path));
  const top = [...errs].sort((a, b) => b[1].size - a[1].size)[0];
  if (top) add("pageError", "medium", { where: [...top[1]].slice(0, 3).join(", "), detail: top[0].slice(0, 120) });

  const phones = r.results.filter((x) => !BIG.has(x.device));
  const wide = phones.filter((x) => x.overflow);
  if (wide.length) add("overflow", "medium", { where: `${wide[0].path} · ${dev(wide[0])}`, detail: wide[0].overflow!.offenders.slice(0, 2).join(", ") || `${wide[0].overflow!.width}px` });
  const covered = phones.find((x) => x.overlaps?.length);
  if (covered) add("overlap", "medium", { where: `${covered.path} · ${dev(covered)}`, detail: covered.overlaps!.slice(0, 2).join(" · ") });
  const small = [...new Set(phones.flatMap((x) => x.smallTargets))];
  if (small.length) add("small", "medium", { n: small.length, detail: small.slice(0, 4).join(", ") });
  if (e?.perf?.lcpMs && e.perf.lcpMs > 4000) add("slow", "medium", { detail: (e.perf.lcpMs / 1000).toFixed(1) });
  if (r.brokenLinks.length) add("brokenLinks", "medium", { detail: r.brokenLinks.slice(0, 4).map((l) => l.path).join(", ") });
  const img = r.results.find((x) => x.brokenImages > 0);
  if (img) add("brokenImages", "medium", { where: img.path });
  if (Math.max(0, ...phones.map((x) => x.tinyText)) > 3) add("tiny", "low", {});
  return out.sort((a, b) => RANK[a.severity] - RANK[b.severity]);
}

export type Verdict = { level: "high" | "medium" | "ok"; high: number; total: number; areas: Record<Area, number> };

/** How many serious fixes and details, by area. */
export function verdictOf(fixes: Fix[]): Verdict {
  const areas: Record<Area, number> = { security: 0, works: 0, mobile: 0, speed: 0 };
  for (const f of fixes) areas[AREA[f.kind]]++;
  const high = fixes.filter((f) => f.severity === "high").length;
  return { level: high ? "high" : fixes.length ? "medium" : "ok", high, total: fixes.length, areas };
}
