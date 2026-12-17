/**
 * Crash test · extra measurements (all from outside, like any visitor):
 *  1. Phone speed: slow 4G and a 4× slower CPU (as Google measures it), LCP/CLS/FCP.
 *  2. How a shared link looks: title, description, image (Open Graph), favicon, language.
 *  3. Basic accessibility with axe-core (open standard, WCAG A/AA rules).
 *  4. Security from outside: HTTPS redirect, HSTS, files that shouldn't be public
 *     (.env, .git) and source maps. The contents of those files are never stored.
 * None of them submits forms or touches data.
 */
import { createRequire } from "node:module";
import type { Browser, BrowserContext } from "playwright";

const require = createRequire(import.meta.url);

export type Perf = { device: string; fcpMs: number | null; lcpMs: number | null; cls: number | null; transferKb: number | null };
export type Share = { title: string | null; description: string | null; ogTitle: string | null; ogDescription: string | null; ogImage: string | null; ogImageOk: boolean | null; twitterCard: string | null; favicon: boolean; lang: string | null; noindex: boolean };
export type A11yIssue = { id: string; impact: string | null; count: number; help: string; examples: string[] };
export type Security = { https: boolean; httpRedirects: boolean | null; hsts: boolean; exposed: string[]; sourceMaps: string[] };
/** "What an attacker sees" (passive): only what any visitor already downloads. A key's value is never stored. */
/** db: the PUBLIC Supabase connection the app already gives every visitor (url + anon key) and the tables it names. */
export type Attack = { secrets: number; stack: string[]; tables: number; open: { path: string; title: string }[]; checked: string[]; db?: { url: string; key: string; tables: string[] } };
export type UrlExtra = { perf?: Perf; share?: Share; a11y?: { path: string; issues: A11yIssue[] }; security?: Security; attack?: Attack; thirdParty?: string[] };

import { secretKinds } from "./secrets.ts";

const ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1 UserB";

/** 1. Speed on a phone with slow 4G (1.6 Mbps, 150 ms) and a 4× slower CPU. */
export async function measurePerf(browser: Browser, url: string): Promise<Perf | undefined> {
  const ctx = await browser.newContext({ viewport: { width: 393, height: 852 }, isMobile: true, hasTouch: true, userAgent: ua });
  try {
    const page = await ctx.newPage();
    await page.addInitScript(`(() => {
      window.__ub = { lcp: null, cls: 0 };
      try { new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__ub.lcp = e.renderTime || e.loadTime || e.startTime; }).observe({ type: "largest-contentful-paint", buffered: true }); } catch {}
      try { new PerformanceObserver((l) => { for (const e of l.getEntries()) if (!e.hadRecentInput) window.__ub.cls += e.value; }).observe({ type: "layout-shift", buffered: true }); } catch {}
    })()`);
    const cdp = await ctx.newCDPSession(page);
    await cdp.send("Network.enable");
    await cdp.send("Network.emulateNetworkConditions", { offline: false, latency: 150, downloadThroughput: (1.6 * 1024 * 1024) / 8, uploadThroughput: (750 * 1024) / 8 });
    await cdp.send("Emulation.setCPUThrottlingRate", { rate: 4 });
    await page.goto(url, { waitUntil: "load", timeout: 60_000 }).catch(() => null);
    await page.waitForTimeout(3_000);
    const r = (await page.evaluate(`(() => {
      const fcp = performance.getEntriesByName("first-contentful-paint")[0];
      const res = performance.getEntriesByType("resource").concat(performance.getEntriesByType("navigation"));
      const bytes = res.reduce((n, e) => n + (e.transferSize || 0), 0);
      return { fcp: fcp ? fcp.startTime : null, lcp: window.__ub ? window.__ub.lcp : null, cls: window.__ub ? window.__ub.cls : null, kb: bytes ? Math.round(bytes / 1024) : null };
    })()`)) as { fcp: number | null; lcp: number | null; cls: number | null; kb: number | null };
    return { device: "iphone-15", fcpMs: r.fcp === null ? null : Math.round(r.fcp), lcpMs: r.lcp === null ? null : Math.round(r.lcp), cls: r.cls === null ? null : Math.round(r.cls * 1000) / 1000, transferKb: r.kb };
  } catch {
    return undefined;
  } finally {
    await ctx.close().catch(() => {});
  }
}

/** 2. How the link looks when shared (WhatsApp, X, LinkedIn) and search engine basics. */
export async function measureShare(ctx: BrowserContext, url: string): Promise<Share | undefined> {
  const page = await ctx.newPage();
  try {
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 30_000 });
    const m = (await page.evaluate(`(() => {
      const meta = (sel) => { const e = document.querySelector(sel); return e ? (e.getAttribute("content") || "").trim() || null : null; };
      const icon = document.querySelector("link[rel~=icon], link[rel=apple-touch-icon]");
      return {
        title: (document.title || "").trim() || null,
        description: meta("meta[name=description]"),
        ogTitle: meta("meta[property='og:title']"), ogDescription: meta("meta[property='og:description']"), ogImage: meta("meta[property='og:image']"),
        twitterCard: meta("meta[name='twitter:card']"),
        icon: icon ? icon.getAttribute("href") : null,
        lang: document.documentElement.getAttribute("lang"),
        robots: meta("meta[name=robots]"),
      };
    })()`)) as { title: string | null; description: string | null; ogTitle: string | null; ogDescription: string | null; ogImage: string | null; twitterCard: string | null; icon: string | null; lang: string | null; robots: string | null };
    const ok = async (u: string | null) => {
      if (!u) return false;
      try {
        const r = await ctx.request.get(new URL(u, url).toString(), { timeout: 10_000, maxRedirects: 5 });
        return r.ok() && !(r.headers()["content-type"] ?? "").includes("text/html");
      } catch {
        return false;
      }
    };
    return {
      title: m.title, description: m.description, ogTitle: m.ogTitle, ogDescription: m.ogDescription, ogImage: m.ogImage,
      ogImageOk: m.ogImage ? await ok(m.ogImage) : null, twitterCard: m.twitterCard,
      favicon: (await ok(m.icon)) || (await ok("/favicon.ico")), lang: m.lang, noindex: /noindex/i.test(m.robots ?? ""),
    };
  } catch {
    return undefined;
  } finally {
    await page.close().catch(() => {});
  }
}

/** 3. Basic accessibility (axe-core, WCAG 2 A and AA rules), on the home page as seen on a phone. */
export async function measureA11y(browser: Browser, url: string): Promise<{ path: string; issues: A11yIssue[] } | undefined> {
  const ctx = await browser.newContext({ viewport: { width: 393, height: 852 }, isMobile: true, hasTouch: true, userAgent: ua });
  try {
    const page = await ctx.newPage();
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 30_000 });
    await page.waitForLoadState("networkidle", { timeout: 6_000 }).catch(() => {});
    await page.addScriptTag({ path: require.resolve("axe-core/axe.min.js") });
    const res = (await page.evaluate(`axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa"] }, resultTypes: ["violations"] })`)) as {
      violations: { id: string; impact: string | null; help: string; nodes: { target: string[] }[] }[];
    };
    const order = ["critical", "serious", "moderate", "minor"];
    const issues = res.violations
      .map((v) => ({ id: v.id, impact: v.impact, count: v.nodes.length, help: v.help, examples: v.nodes.slice(0, 2).map((n) => String(n.target[0] ?? "").slice(0, 60)) }))
      .sort((a, b) => order.indexOf(a.impact ?? "minor") - order.indexOf(b.impact ?? "minor") || b.count - a.count)
      .slice(0, 8);
    return { path: new URL(url).pathname || "/", issues };
  } catch {
    return undefined;
  } finally {
    await ctx.close().catch(() => {});
  }
}

/**
 * 4. Security from outside. For sensitive files it only checks whether they respond and look
 * like that file (so the home page many apps return for any path isn't mistaken for it);
 * their contents are never stored or shown.
 */
export async function measureSecurity(ctx: BrowserContext, base: URL, scripts: string[]): Promise<Security | undefined> {
  try {
    const get = (u: string, redirects = 5) => ctx.request.get(u, { timeout: 10_000, maxRedirects: redirects, failOnStatusCode: false });
    const home = await get(base.toString());
    const https = base.protocol === "https:";
    let httpRedirects: boolean | null = null;
    if (https) {
      const plain = new URL(base.toString());
      plain.protocol = "http:";
      const r = await get(plain.toString(), 0).catch(() => null);
      httpRedirects = r ? r.status() >= 300 && r.status() < 400 && /^https:/i.test(r.headers()["location"] ?? "") : null;
    }
    const hsts = !!home.headers()["strict-transport-security"];
    const probes: { path: string; looks: (body: string, type: string) => boolean }[] = [
      { path: "/.env", looks: (b, t) => !t.includes("html") && /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m.test(b) },
      { path: "/.env.local", looks: (b, t) => !t.includes("html") && /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m.test(b) },
      { path: "/.git/HEAD", looks: (b) => /^ref: refs\//.test(b.trim()) },
      { path: "/.git/config", looks: (b) => /\[core\]/.test(b) },
    ];
    const exposed: string[] = [];
    for (const p of probes) {
      const r = await get(new URL(p.path, base).toString()).catch(() => null);
      if (r && r.status() === 200 && p.looks((await r.text().catch(() => "")).slice(0, 2000), r.headers()["content-type"] ?? "")) exposed.push(p.path);
    }
    const sourceMaps: string[] = [];
    for (const src of scripts.slice(0, 4)) {
      const r = await get(`${src}.map`).catch(() => null);
      if (r && r.status() === 200 && /"sources"\s*:/.test((await r.text().catch(() => "")).slice(0, 4000))) sourceMaps.push(new URL(src).pathname);
    }
    return { https, httpRedirects, hsts, exposed, sourceMaps };
  } catch {
    return undefined;
  }
}

// ── "What an attacker sees" (pure functions, tested without a browser) ─────────────
const STACK: [string, RegExp][] = [
  ["Supabase", /supabase\.co\b|@supabase\/|supabase-js/],
  ["Firebase", /firebaseio\.com|firebaseapp\.com|firestore\.googleapis\.com/],
  ["Clerk", /clerk\.accounts\.dev|@clerk\/|clerk\.com\/v1/],
  ["Auth0", /\.auth0\.com/],
  ["Stripe", /js\.stripe\.com|\bpk_(live|test)_[A-Za-z0-9]{10,}/],
  ["Paddle", /cdn\.paddle\.com/],
  ["Lemon Squeezy", /lemonsqueezy\.com/],
];

/** Services the app uses and how many tables or collections its public code names. */
export function attackSurface(js: string): { stack: string[]; tables: number; db?: { url: string; key: string; tables: string[] } } {
  const stack = STACK.filter(([, re]) => re.test(js)).map(([n]) => n);
  const names = new Set<string>();
  // Supabase: .from("table") (not counting storage.from("bucket")).
  for (const m of js.matchAll(/(?<!storage)\.from\(\s*["'`]([A-Za-z_][\w]{1,62})["'`]\s*\)/g)) names.add(m[1]);
  // Firestore: collection(db, "name").
  for (const m of js.matchAll(/collection\(\s*[\w$.]+\s*,\s*["'`]([\w-]{1,62})["'`]/g)) names.add(m[1]);
  return { stack, tables: stack.includes("Supabase") || stack.includes("Firebase") ? names.size : 0, ...supabasePublic(js, names) };
}

/** The public Supabase connection (url + anon or "publishable" key): the one the browser already uses. */
function supabasePublic(js: string, names: Set<string>): { db?: { url: string; key: string; tables: string[] } } {
  const url = /https:\/\/([a-z0-9]{16,40})\.supabase\.co\b/.exec(js)?.[0];
  if (!url || !names.size) return {};
  let key = /\bsb_publishable_[A-Za-z0-9_-]{20,}/.exec(js)?.[0] ?? "";
  if (!key) {
    for (const m of js.matchAll(/eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}/g)) {
      try {
        if (JSON.parse(Buffer.from(m[1], "base64url").toString()).role === "anon") { key = m[0]; break; }
      } catch {
        // not a JWT
      }
    }
  }
  return key ? { db: { url, key, tables: [...names].slice(0, 30) } } : {};
}

/** Sign-in or sign-up pages: if they stop opening, nobody can use the app. */
export const AUTH_PATH = /^\/(log-?in|sign-?in|sign-?up|register|registro|registrarse|entrar|acceso|auth)(\/|$)/i;

const TEMPLATE_TITLE = /^(vite \+ react( \+ ts)?|vite app|react app|lovable( app| generated project)?|create next app|next\.js app|my (v0|bolt|google ai studio) app|untitled|document)$/i;
const TEMPLATE_TEXT: RegExp[] = [/lorem ipsum/i, /\[(your|tu|su|seu) [^\]\n]{2,30}\]/i, /\byour company name\b/i, /\b[\w.]+@example\.(com|org)\b/i, /\(555\) 555-\d{4}|\b555-01\d\d\b/];

/** Template leftovers the AI left behind: default title, "Lorem ipsum", "[Your Company]", links to example.com. */
export function placeholdersIn(v: { title: string; text: string; hrefs: string[] }): string[] {
  const out = new Set<string>();
  const title = v.title.trim();
  if (TEMPLATE_TITLE.test(title)) out.add(title.slice(0, 60));
  for (const re of TEMPLATE_TEXT) {
    const m = re.exec(v.text);
    if (m) out.add(m[0].slice(0, 60));
  }
  if (v.hrefs.some((h) => { try { return /(^|\.)example\.(com|org)$/i.test(new URL(h).hostname); } catch { return false; } })) out.add("example.com");
  return [...out].slice(0, 5);
}

/** Paths that are usually private: the site's own that look private, plus the usual ones (/admin, /dashboard, /crm…). Max 6. */
export const PRIVATE_PATH = /^\/(admin|dashboard|settings|account|billing|panel|crm|profile|internal|staff|backoffice|app)(\/|$)/i;
export function privateCandidates(links: string[]): string[] {
  const paths = links.map((l) => { try { return new URL(l, "https://x.invalid").pathname.replace(/\/$/, "") || "/"; } catch { return ""; } });
  return [...new Set([...paths.filter((p) => PRIVATE_PATH.test(p)), "/admin", "/dashboard", "/crm", "/app", "/account", "/settings"])].slice(0, 6);
}

/** Does the private page open signed out? "protected" if it sends you to sign in, "missing" if it doesn't exist. */
export function classifyPrivate(v: { status: number; asked: string; finalPath: string; hasPassword: boolean; text: string }): "open" | "protected" | "missing" | "unclear" {
  const t = v.text.toLowerCase();
  if (v.status === 404 || v.status >= 500 || v.status === 0) return "missing";
  if (v.status === 401 || v.status === 403) return "protected";
  const moved = v.finalPath.replace(/\/$/, "") !== v.asked.replace(/\/$/, "");
  if (moved && (v.finalPath === "/" || /log-?in|sign-?in|sign-?up|auth|register|entrar|acceso/i.test(v.finalPath))) return moved && v.finalPath === "/" ? "missing" : "protected";
  if (v.hasPassword) return "protected";
  if (/\b(404|not found|page not found|no encontrada|não encontrada|doesn't exist|does not exist)\b/.test(t)) return "missing";
  if (/(access denied|not authorized|unauthorized|forbidden|no autorizado|acceso denegado|sin permiso|you (must|need to) (be )?(log|sign))/.test(t)) return "protected";
  if (t.trim().length < 40) return "unclear";
  if (t.length < 500 && /(sign in|log in|iniciar sesión|inicia sesión|entrar)/.test(t)) return "protected";
  return "open";
}

/**
 * "What an attacker sees", without touching data: secret keys in the public JavaScript (only how
 * many), which services it uses, how many tables it names, and whether typical private pages open signed out.
 */
export async function measureAttack(ctx: BrowserContext, base: URL, scripts: string[], links: string[], until = Infinity): Promise<Attack | undefined> {
  try {
    const get = (u: string) => ctx.request.get(u, { timeout: 10_000, maxRedirects: 5, failOnStatusCode: false });
    const home = await get(base.toString()).then((r) => r.text()).catch(() => "");
    const queue = [...new Set(scripts)];
    const seen = new Set<string>();
    let js = home.slice(0, 500_000);
    let bytes = 0;
    while (queue.length && seen.size < 25 && bytes < 12_000_000) {
      const src = queue.shift()!;
      if (seen.has(src)) continue;
      seen.add(src);
      const body = await get(src).then((r) => (r.ok() ? r.text() : "")).catch(() => "");
      bytes += body.length;
      js += "\n" + body.slice(0, 4_000_000);
      // Chunks it loads later (Vite / Next): same domain and assets folder.
      for (const m of body.matchAll(/["'`(]((?:\.?\/)?(?:assets|_next\/static\/chunks)\/[\w./-]+?\.js)["'`)]/g)) {
        try {
          const u = new URL(m[1].replace(/^\.\//, "/"), m[1].startsWith("_next") || m[1].startsWith("assets") ? base.origin + "/" : src);
          if (u.host === base.host && !seen.has(u.toString())) queue.push(u.toString());
        } catch {
          // odd address: ignored
        }
      }
    }
    const secrets = secretKinds(js).length;
    const { stack, tables, db } = attackSurface(js);

    const checked: string[] = [];
    const open: Attack["open"] = [];
    for (const path of privateCandidates(links)) {
      if (Date.now() > until - 10_000) break;
      checked.push(path);
      const page = await ctx.newPage();
      try {
        const res = await page.goto(new URL(path, base).toString(), { waitUntil: "domcontentloaded", timeout: 15_000 }).catch(() => null);
        await page.waitForLoadState("networkidle", { timeout: 5_000 }).catch(() => {});
        await page.waitForTimeout(1500);
        const v = await page.evaluate(() => ({
          finalPath: location.pathname,
          hasPassword: !!document.querySelector('input[type="password"]'),
          text: (document.body?.innerText ?? "").slice(0, 3000),
          title: document.title,
        }));
        if (classifyPrivate({ status: res?.status() ?? 0, asked: path, ...v }) === "open") open.push({ path, title: v.title.slice(0, 80) });
      } catch {
        // if one path fails, carry on with the rest
      } finally {
        await page.close().catch(() => {});
      }
    }
    return { secrets, stack, tables, open, checked, ...(db ? { db } : {}) };
  } catch {
    return undefined;
  }
}
