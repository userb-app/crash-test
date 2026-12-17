/**
 * UserB crash test: opens a published web app on many screen sizes and looks at
 * what any visitor sees. Read-only: it never submits forms or sends data; it taps
 * interface buttons, menus and the search box, and follows links within the app.
 *
 * For each screen and page: whether it loads, how long it takes, page errors and
 * failed requests, anything wider than the screen (and what), tap targets too
 * small for a finger, tiny text, broken images and covered text. It also checks
 * internal links (404) and returns screenshots (JPEG).
 *
 * Designed to run with no secrets at all: a malicious site has nothing to steal.
 * Even so, only public addresses are visited (http/https, no private or local IPs).
 */
import { AUTH_PATH, measureA11y, measureAttack, measurePerf, measureSecurity, measureShare, placeholdersIn, type UrlExtra } from "./url-extra.ts";

/** The app's database as seen from the browser (Supabase / Firebase). */
const DB_HOST = /\.supabase\.co$|\.firebaseio\.com$|^firestore\.googleapis\.com$/;
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { chromium, type Browser, type Page } from "playwright";

/** core: besides the home page, every page is visited on these screens (the rest only get the home page). */
export const DEVICES = [
  { key: "iphone-se", name: "iPhone SE", width: 375, height: 667, mobile: true, core: false },
  { key: "iphone-15", name: "iPhone 15", width: 393, height: 852, mobile: true, core: true },
  { key: "iphone-pro-max", name: "iPhone 15 Pro Max", width: 430, height: 932, mobile: true, core: false },
  { key: "galaxy-s", name: "Samsung Galaxy S24", width: 360, height: 780, mobile: true, core: true },
  { key: "galaxy-ultra", name: "Samsung Galaxy S24 Ultra", width: 384, height: 824, mobile: true, core: false },
  { key: "android", name: "Google Pixel 8", width: 412, height: 915, mobile: true, core: false },
  { key: "ipad-mini", name: "iPad mini", width: 744, height: 1133, mobile: true, core: true },
  { key: "tablet-android", name: "Samsung Galaxy Tab", width: 800, height: 1280, mobile: true, core: false },
  { key: "ipad-pro", name: "iPad Pro", width: 1024, height: 1366, mobile: true, core: false },
  { key: "wide", name: "Large screen", width: 1920, height: 1080, mobile: false, core: false },
  { key: "desktop", name: "Desktop", width: 1366, height: 900, mobile: false, core: true },
] as const;
type Device = (typeof DEVICES)[number];

/** Buttons that are never tapped on a real app (they would send data, charge or delete). */
const DANGEROUS = /enviar|send|submit|comprar|buy|pagar|pay|checkout|suscrib|subscribe|contratar|reservar|eliminar|borrar|delete|remove|salir|cerrar sesi|log ?out|sign ?out|cancelar|confirmar|aceptar|publicar|guardar|save|registr|sign ?up|crear cuenta/i;
const MAX_TAPS = 5;

const MAX_PAGES = 8;
/** Maximum height of a full-page screenshot (so it doesn't get too heavy). */
const MAX_SHOT_HEIGHT = 3200;
const MAX_LINKS = 40;
const NAV_TIMEOUT = 25_000;
/**
 * Total time budget: past this point no more screens are opened and whatever was
 * measured is returned (so a slow app never loses the whole test).
 */
const DEFAULT_BUDGET_MS = Number(process.env.USERB_URL_BUDGET_MS ?? 8 * 60_000);
/** Screens opened in parallel (each in its own browser context). */
const PARALLEL = Number(process.env.USERB_URL_PARALLEL ?? 3);
const UNSAFE = /(log-?out|sign-?out|salir|cerrar-?sesion|delete|borrar|eliminar|unsubscribe|checkout|pagar|pay)/i;

export type Tap = { label: string; kind: "menu" | "button" | "search"; outcome: "ok" | "navigated" | "nothing" | "error"; detail: string };
export type PageResult = {
  taps?: Tap[];
  device: string;
  path: string;
  status: number;
  loadMs: number;
  errors: string[];
  failedRequests: string[];
  overflow: { width: number; offenders: string[] } | null;
  smallTargets: string[];
  tinyText: number;
  brokenImages: number;
  /** Phones only: text covered by another element (not a fixed bar). */
  overlaps?: string[];
  /** Template leftovers on the page ("Lorem ipsum", default title…). */
  placeholders?: string[];
  /** Sign-in / sign-up page: does it still have its form? */
  authForm?: boolean;
  shot: string | null;
  /** Screenshot removed on purpose (a private page that opens without signing in). */
  hiddenShot?: boolean;
  /** The page showed a bot-protection screen (Cloudflare, Vercel…): it couldn't really be measured. */
  blocked?: string;
};
export type UrlCheckResult = {
  url: string;
  finalUrl: string;
  title: string;
  pages: string[];
  results: PageResult[];
  brokenLinks: { path: string; status: number }[];
  durationMs: number;
  /** If the app was too slow for the time budget: how many screens were left unopened. */
  partial?: { skipped: number; planned: number };
  /** Phone speed, link previews, accessibility and outside security. */
  extra?: UrlExtra;
  /** The home page showed a bot-protection screen: the report can't say whether the app works. */
  blocked?: string;
};

const PRIVATE_V4 = [/^10\./, /^127\./, /^169\.254\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^0\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./];
export function isPrivateAddress(ip: string): boolean {
  if (isIP(ip) === 4) return PRIVATE_V4.some((r) => r.test(ip));
  const v = ip.toLowerCase();
  return v === "::1" || v === "::" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe80") || v.startsWith("::ffff:127.") || v.startsWith("::ffff:10.") || v.startsWith("::ffff:192.168.");
}

/** A public http(s) address, or the reason it can't be tested. */
export async function checkPublicUrl(raw: string): Promise<{ ok: true; url: URL } | { ok: false; reason: string }> {
  let url: URL;
  try {
    const t = raw.trim();
    if (/^[a-z][a-z0-9+.-]*:/i.test(t) && !/^https?:\/\//i.test(t)) return { ok: false, reason: "invalid" };
    url = new URL(/^https?:\/\//i.test(t) ? t : `https://${t}`);
  } catch {
    return { ok: false, reason: "invalid" };
  }
  if (!/^https?:$/.test(url.protocol) || url.username || url.password) return { ok: false, reason: "invalid" };
  // Local tests only (never in production): allows testing an app on this machine.
  if (process.env.USERB_URL_ALLOW_PRIVATE === "1") return { ok: true, url };
  if (url.port && !["80", "443"].includes(url.port)) return { ok: false, reason: "invalid" };
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") || !host.includes(".")) return { ok: false, reason: "private" };
  const ips = isIP(host) ? [host] : await lookup(host, { all: true }).then((a) => a.map((x) => x.address)).catch(() => []);
  if (!ips.length) return { ok: false, reason: "unreachable" };
  if (ips.some(isPrivateAddress)) return { ok: false, reason: "private" };
  return { ok: true, url };
}

/** What is measured inside the page (a string: no named functions, which the compiler would decorate). */
const MEASURE = `(() => {
  const vw = document.documentElement.clientWidth;
  const width = document.documentElement.scrollWidth;
  const label = (el) => {
    const t = (el.innerText || el.getAttribute("aria-label") || el.getAttribute("alt") || "").replace(/\\s+/g, " ").trim().slice(0, 40);
    return el.tagName.toLowerCase() + (t ? " «" + t + "»" : "");
  };
  const visible = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none"; };
  const offenders = [];
  if (width > vw + 2) {
    for (const el of Array.from(document.body.querySelectorAll("*"))) {
      const r = el.getBoundingClientRect();
      if (r.right > vw + 2 && r.width > 0 && visible(el) && !(el.parentElement && el.parentElement.getBoundingClientRect().right > vw + 2)) offenders.push(label(el));
      if (offenders.length >= 4) break;
    }
  }
  const small = [];
  // Buttons and links (text fields are tapped through their box, usually bigger than the field).
  for (const el of Array.from(document.querySelectorAll("a[href], button, [role=button], input[type=checkbox], input[type=radio]"))) {
    if (!visible(el)) continue;
    const r = el.getBoundingClientRect();
    if ((r.width < 32 || r.height < 32) && r.width * r.height > 0) small.push(label(el));
  }
  let tiny = 0;
  for (const el of Array.from(document.querySelectorAll("p, span, a, li, label, button, td"))) {
    if (!visible(el) || !(el.innerText || "").trim()) continue;
    if (parseFloat(getComputedStyle(el).fontSize) < 12) tiny++;
  }
  const broken = Array.from(document.images).filter((i) => i.complete && i.naturalWidth === 0 && visible(i)).length;
  // Text covered by an element that isn't a fixed bar (a counter over the text, a button over a
  // heading). Only what is in view, without scrolling.
  const overlaps = [];
  const seenO = new Set();
  const fixedOrSticky = (n) => { while (n && n !== document.body) { const p = getComputedStyle(n).position; if (p === "fixed" || p === "sticky") return true; n = n.parentElement; } return false; };
  // Nearly invisible (a carousel card waiting its turn, something fading out): it doesn't "look covered".
  const faint = (n) => { let o = 1; while (n && n !== document.body) { const c = getComputedStyle(n); if (c.visibility === "hidden") return true; o *= parseFloat(c.opacity); n = n.parentElement; } return o < 0.5; };
  // Clipped by a container (carousel with overflow hidden): the covered part isn't visible.
  const clipped = (n, x, y) => { let a = n.parentElement; while (a && a !== document.body) { const c = getComputedStyle(a); if (/(hidden|clip|auto|scroll)/.test(c.overflowX + c.overflowY)) { const b = a.getBoundingClientRect(); if (x < b.left || x > b.right || y < b.top || y > b.bottom) return true; } a = a.parentElement; } return false; };
  // Cards stacked on purpose (rotated, like a folder or a deck): that's design, not a bug.
  const rotated = (n, stop) => { while (n && n !== stop && n !== document.body) { const c = getComputedStyle(n); if (c.rotate && c.rotate !== "none" && parseFloat(c.rotate) !== 0) return true; const t = c.transform; if (t && t !== "none") { const m = t.match(/matrix(?:3d)?\\(([^)]+)\\)/); if (m) { const v = m[1].split(",").map(Number); if (Math.abs(v[1]) > 0.02) return true; } } n = n.parentElement; } return false; };
  const common = (a, b) => { let n = a; while (n && !n.contains(b)) n = n.parentElement; return n; };
  for (const el of Array.from(document.querySelectorAll("p, h1, h2, h3, h4, li, label, td, span, a, button"))) {
    if (overlaps.length >= 5) break;
    if (!visible(el) || el.children.length > 3) continue;
    const rr = el.getBoundingClientRect();
    // "Screen reader only" text (1×1 px, clipped): not visible, so it can't be covered.
    if (rr.width < 6 || rr.height < 6 || getComputedStyle(el).clip !== "auto" && getComputedStyle(el).position === "absolute") continue;
    const txt = (el.innerText || "").trim();
    if (txt.length < 3) continue;
    const r = el.getBoundingClientRect();
    if (r.top < 0 || r.bottom > innerHeight || r.left < 0 || r.right > vw || r.height > innerHeight / 2) continue;
    if (fixedOrSticky(el) || faint(el)) continue;
    for (const pt of [[r.left + r.width / 2, r.top + r.height / 2], [r.left + 6, r.top + r.height / 2], [r.right - 6, r.top + r.height / 2]]) {
      const top = document.elementFromPoint(pt[0], pt[1]);
      if (!top || top === el || el.contains(top) || top.contains(el) || fixedOrSticky(top)) continue;
      const hasContent = (top.innerText || "").trim().length > 0 || top.tagName === "IMG" || top.tagName === "BUTTON" || top.tagName === "svg";
      if (!hasContent || getComputedStyle(top).opacity === "0") continue;
      if (clipped(el, pt[0], pt[1]) || faint(top)) continue;
      const ca = common(el, top);
      if (rotated(el, ca) || rotated(top, ca)) continue;
      const k = label(top) + "|" + label(el);
      if (!seenO.has(k)) { seenO.add(k); overlaps.push(label(top) + " tapa " + label(el)); }
      break;
    }
  }
  // Menu links first (header and navigation): they're usually the important pages.
  const nav = Array.from(document.querySelectorAll("header a[href], nav a[href], [role=navigation] a[href]")).map((a) => a.getAttribute("href") || "");
  const links = nav.concat(Array.from(document.querySelectorAll("a[href]")).map((a) => a.getAttribute("href") || ""));
  const scripts = Array.from(document.querySelectorAll("script[src]")).map((e) => e.src).filter(Boolean).slice(0, 10);
  return { vw, width, offenders, small: small.slice(0, 6), smallCount: small.length, tiny, broken, links, title: document.title, overlaps, scripts };
})()`;

/** Marks the interface buttons that can be tapped safely (outside forms). */
const MARK_TAPS = `(() => {
  document.querySelectorAll("[data-userb-tap]").forEach((e) => e.removeAttribute("data-userb-tap"));
  const visible = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none"; };
  // A filter or tab that is ALREADY selected changes nothing when tapped: it isn't a broken button.
  const bg = (e) => getComputedStyle(e).backgroundColor + "|" + getComputedStyle(e).color;
  const isSelected = (el) => {
    if (["aria-pressed", "aria-selected", "aria-checked"].some((a) => el.getAttribute(a) === "true")) return true;
    const cur = el.getAttribute("aria-current");
    if (cur && cur !== "false") return true;
    if (/^(on|active|checked|selected)$/i.test(el.getAttribute("data-state") || "") || el.getAttribute("data-active") === "true" || el.getAttribute("data-selected") === "true") return true;
    if (/(^|[\s_-])(active|selected|is-active|current)($|[\s_-])/i.test(typeof el.className === "string" ? el.className : "")) return true;
    // Looks different from its siblings (e.g. black background, the others white), in a group of 3 or more alike.
    const sibs = el.parentElement ? Array.from(el.parentElement.children).filter((s) => s !== el && s.tagName === el.tagName && visible(s)) : [];
    if (sibs.length < 2) return false;
    const mine = bg(el);
    const others = sibs.map(bg);
    return others.every((o) => o !== mine) && others.filter((o) => o === others[0]).length >= Math.ceil(others.length * 0.75);
  };
  // Tab-like group: 2 to 6 sibling buttons of the same type and similar size. Named by their
  // labels (not position) so it stays the same after reloading the page.
  const groupOf = (el) => {
    const p = el.parentElement;
    if (!p) return null;
    const box = el.getBoundingClientRect();
    const sibs = Array.from(p.children).filter((s) => s.tagName === el.tagName && visible(s));
    if (sibs.length < 2 || sibs.length > 6) return null;
    const alike = sibs.every((s) => { const r = s.getBoundingClientRect(); return Math.abs(r.height - box.height) <= box.height * 0.4 && Math.abs(r.top - box.top) < box.height * 2 + 4; });
    if (!alike) return null;
    return sibs.map((s) => (s.getAttribute("aria-label") || s.innerText || "").replace(/\s+/g, " ").trim().slice(0, 30)).join("|");
  };
  const out = [];
  let i = 0;
  for (const el of Array.from(document.querySelectorAll("button, [role=button], [aria-expanded], [aria-haspopup], summary, [role=tab]"))) {
    if (!visible(el) || el.disabled || el.closest("form") || el.closest("a[href]") || el.getAttribute("type") === "submit") continue;
    const label = (el.getAttribute("aria-label") || el.innerText || el.getAttribute("title") || "").replace(/\\s+/g, " ").trim().slice(0, 50);
    const menu = /men[uú]|navegaci|navigation|hamburg|abrir|open/i.test(label) || el.hasAttribute("aria-controls") || el.getAttribute("aria-haspopup") === "true" || el.getAttribute("aria-haspopup") === "menu";
    el.setAttribute("data-userb-tap", String(++i));
    const group = groupOf(el);
    // Does it look different from ALL its siblings (background, color, weight or border)? That's how the open tab looks.
    const look = (e) => { const c = getComputedStyle(e); return [c.backgroundColor, c.color, c.fontWeight, c.borderBottomColor, c.borderBottomWidth].join("|"); };
    const distinct = !!group && Array.from(el.parentElement.children).filter((x) => x !== el && x.tagName === el.tagName && visible(x)).every((x) => look(x) !== look(el));
    out.push({ id: String(i), label: label || "(sin texto)", menu, selected: isSelected(el), group, distinct });
  }
  return out.sort((a, b) => (b.menu ? 1 : 0) - (a.menu ? 1 : 0)).slice(0, 40);
})()`;
/** Fingerprint of what is visible: if it changes on tap, the button did something. */
const SIGNATURE = `(() => {
  const vis = Array.from(document.querySelectorAll("body *")).filter((el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden"; }).length;
  const exp = Array.from(document.querySelectorAll("[aria-expanded],[aria-selected],[open]")).map((e) => (e.getAttribute("aria-expanded") || "") + (e.getAttribute("aria-selected") || "") + (e.hasAttribute("open") ? "o" : "")).join("");
  return location.pathname + location.search + location.hash + "|" + vis + "|" + document.body.innerText.length + "|" + exp + "|" + window.scrollY;
})()`;
const SEARCH = `(() => {
  const el = Array.from(document.querySelectorAll("input[type=search], [role=searchbox], input[name*=search i], input[name=q], input[name*=busca i], input[placeholder*=busca i], input[placeholder*=search i], input[aria-label*=busca i], input[aria-label*=search i]"))
    .find((e) => { const r = e.getBoundingClientRect(); const f = e.closest("form"); return r.width > 0 && r.height > 0 && !(f && (f.getAttribute("method") || "get").toLowerCase() === "post"); });
  if (!el) return null;
  el.setAttribute("data-userb-search", "1");
  return (el.getAttribute("aria-label") || el.getAttribute("placeholder") || "buscador").slice(0, 50);
})()`;

/**
 * Waits for visible elements to stop moving (entrance animations: fade in, slide).
 * Without this, screenshots are taken mid-animation: nearly transparent text or an
 * "empty screen" that isn't. Ignores endless animations (spinners, carousels) and
 * never waits more than `max` ms.
 */
const MOTION_SIGNATURE = `(() => {
  const vh = innerHeight; let out = "";
  const els = document.querySelectorAll("body *");
  for (let i = 0, n = 0; i < els.length && n < 1500; i++) {
    const e = els[i]; const r = e.getBoundingClientRect();
    if (r.bottom < 0 || r.top > vh || !r.width || !r.height) continue;
    if (e.getAnimations && e.getAnimations().some((a) => a.effect && a.effect.getTiming && a.effect.getTiming().iterations === Infinity)) continue;
    n++;
    const c = getComputedStyle(e);
    out += Math.round(parseFloat(c.opacity) * 20) + c.transform.slice(0, 40) + Math.round(r.top / 4) + "|";
  }
  let h = 0; for (let i = 0; i < out.length; i++) h = (h * 31 + out.charCodeAt(i)) | 0;
  return h;
})()`;

async function settle(page: Page, max: number): Promise<void> {
  const end = Date.now() + max;
  let last = await page.evaluate(MOTION_SIGNATURE).catch(() => null);
  let still = 0;
  while (Date.now() < end && still < 2) {
    await page.waitForTimeout(150);
    const now = await page.evaluate(MOTION_SIGNATURE).catch(() => null);
    still = now === last ? still + 1 : 0;
    last = now;
  }
}

/** Scrolls down one screen at a time (up to the max screenshot height), goes back up and waits for images. */
async function loadLazy(page: Page, step: number): Promise<void> {
  // Many apps use "scroll-behavior: smooth": without this the page keeps moving during the screenshot.
  await page.evaluate(`document.documentElement.style.scrollBehavior = "auto"; document.body.style.scrollBehavior = "auto";`).catch(() => {});
  await page.evaluate(`document.querySelectorAll('img[loading="lazy"]').forEach((i) => { i.loading = "eager"; })`).catch(() => {});
  const total = Math.min(Number(await page.evaluate("document.documentElement.scrollHeight").catch(() => 0)), MAX_SHOT_HEIGHT);
  for (let y = step; y < total; y += step) {
    await page.evaluate(`window.scrollTo({ top: ${y}, behavior: "instant" })`).catch(() => {});
    await page.waitForTimeout(200);
  }
  await page.evaluate(`window.scrollTo({ top: 0, behavior: "instant" })`).catch(() => {});
  await page.waitForFunction(() => Array.from(document.images).every((i) => i.complete), undefined, { timeout: 2_500 }).catch(() => {});
  await page.waitForTimeout(200);
  await settle(page, 3_000);
}

/**
 * Full-page screenshot stitched screen by screen, as someone scrolling sees it.
 * The browser's "fullPage" capture leaves blank the images an app only draws when
 * they're on screen. Fixed elements (header, chat, cookie banner) appear only on the
 * first screen, so they don't repeat mid-page.
 */
async function stitchedShot(browser: Browser, page: Page, device: Device, height: number): Promise<string | null> {
  try {
    const parts: { y: number; data: string }[] = [];
    for (let y = 0; y < height; y += device.height) {
      await page.evaluate(`window.scrollTo({ top: ${y}, behavior: "instant" })`);
      await page.waitForTimeout(y ? 250 : 50);
      const at = Number(await page.evaluate("Math.round(window.scrollY)"));
      if (y && at <= parts[parts.length - 1].y) break; // can't scroll further
      // Before each screen (not just once): some apps create their chat or header while scrolling.
      if (y) {
        const hide = `for (const e of document.querySelectorAll("body *")) { const p = getComputedStyle(e).position; if ((p === "fixed" || p === "sticky") && !e.hasAttribute("data-userb-fixed")) { e.setAttribute("data-userb-fixed", e.style.opacity || "-"); e.style.setProperty("opacity", "0", "important"); } }`;
        await page.evaluate(hide);
        await page.waitForTimeout(150);
        await page.evaluate(hide);
      }
      // Whatever appears on entering the screen (or scrolling back up) finishes animating before the shot.
      await settle(page, y ? 1_500 : 2_500);
      parts.push({ y: at, data: (await page.screenshot({ type: "png" })).toString("base64") });
    }
    await page.evaluate(`for (const e of document.querySelectorAll("[data-userb-fixed]")) { const v = e.getAttribute("data-userb-fixed"); e.style.removeProperty("opacity"); if (v !== "-") e.style.opacity = v; e.removeAttribute("data-userb-fixed"); } window.scrollTo({ top: 0, behavior: "instant" })`).catch(() => {});
    const h = Math.min(height, parts[parts.length - 1].y + device.height);
    // Stitched on a canvas, in a separate tab with no internet access.
    const canvas = await browser.newPage({ viewport: { width: device.width, height: 100 } });
    try {
      const out = (await canvas.evaluate(async ([parts, w, h]) => {
        const c = document.createElement("canvas");
        c.width = w; c.height = h;
        const ctx = c.getContext("2d")!;
        for (const p of parts) {
          const im = new Image();
          im.src = "data:image/png;base64," + p.data;
          await im.decode();
          ctx.drawImage(im, 0, p.y);
        }
        return c.toDataURL("image/jpeg", 0.55);
      }, [parts, device.width, h] as const)) as string;
      return out.replace(/^data:image\/jpeg;base64,/, "");
    } finally {
      await canvas.close().catch(() => {});
    }
  } catch {
    return (await page.screenshot({ type: "jpeg", quality: 55 }).catch(() => null))?.toString("base64") ?? null;
  }
}

/**
 * Taps interface buttons (menus, tabs, dropdowns) and tries the search box,
 * without submitting forms or pressing anything that sends data. Flags the ones
 * that do nothing or break the page.
 */
async function tapAround(page: Page, url: string, errors: string[]): Promise<Tap[]> {
  const taps: Tap[] = [];
  const reset = async () => {
    await page.goto(url, { timeout: NAV_TIMEOUT, waitUntil: "domcontentloaded" }).catch(() => null);
    await page.waitForLoadState("networkidle", { timeout: 3_000 }).catch(() => {});
  };
  let candidates = ((await page.evaluate(MARK_TAPS).catch(() => [])) as { id: string; label: string; menu: boolean; selected?: boolean; group?: string | null; distinct?: boolean }[]).filter((c) => !DANGEROUS.test(c.label));
  const groups = new Map(candidates.filter((c) => c.group).map((c) => [c.label, { group: c.group!, distinct: !!c.distinct }]));
  const seen = new Set<string>();
  candidates = candidates.filter((c) => (seen.has(c.label) ? false : (seen.add(c.label), true))).slice(0, MAX_TAPS);
  for (const c0 of candidates) {
    // Re-marked before every tap and found by label: after a reload (or if a cookie banner
    // appears) the numbering changes and another button would be tapped.
    type Mark = { id: string; label: string; menu: boolean; selected?: boolean };
    let fresh = ((await page.evaluate(MARK_TAPS).catch(() => [])) as Mark[]).find((m) => m.label === c0.label);
    if (!fresh) {
      await reset();
      fresh = ((await page.evaluate(MARK_TAPS).catch(() => [])) as Mark[]).find((m) => m.label === c0.label);
    }
    if (!fresh) continue;
    const c = { ...c0, id: fresh.id, selected: fresh.selected };
    const before = (await page.evaluate(SIGNATURE).catch(() => "")) as string;
    const errorsBefore = errors.length;
    const el = page.locator(`[data-userb-tap="${c.id}"]`).first();
    // A button that opens the file picker ("Upload document") doesn't change the page, but it works.
    const chooser = page.waitForEvent("filechooser", { timeout: 2_500 }).then(() => true, () => false);
    // If it can't be tapped normally (hidden, covered by something else), a visitor can't use it either: it isn't judged.
    const clicked = await el.click({ timeout: 3_000 }).then(() => true, () => false);
    if (!clicked) continue;
    await page.waitForTimeout(700);
    let openedPicker = await chooser;
    let after = (await page.evaluate(SIGNATURE).catch(() => "")) as string;
    // Slow pages: the app wasn't ready yet. Wait and tap once more before saying "does nothing".
    if (!openedPicker && after === before && !c.selected && errors.length === errorsBefore) {
      await page.waitForLoadState("load", { timeout: 4_000 }).catch(() => {});
      await page.waitForTimeout(1_200);
      after = (await page.evaluate(SIGNATURE).catch(() => "")) as string;
      if (after === before) {
        const again = page.waitForEvent("filechooser", { timeout: 2_000 }).then(() => true, () => false);
        await el.click({ timeout: 3_000 }).catch(() => {});
        await page.waitForTimeout(900);
        openedPicker = await again;
        after = (await page.evaluate(SIGNATURE).catch(() => "")) as string;
      }
    }
    const kind = c.menu ? "menu" : "button";
    if (errors.length > errorsBefore) taps.push({ label: c.label, kind, outcome: "error", detail: errors[errors.length - 1] });
    else if (openedPicker) taps.push({ label: c.label, kind, outcome: "ok", detail: "abre el selector de archivos" });
    else if (new URL(page.url()).pathname !== new URL(url).pathname) taps.push({ label: c.label, kind, outcome: "navigated", detail: new URL(page.url()).pathname });
    else if (after !== before) taps.push({ label: c.label, kind, outcome: "ok", detail: "" });
    else if (c.selected) taps.push({ label: c.label, kind, outcome: "ok", detail: "already selected" });
    else taps.push({ label: c.label, kind, outcome: "nothing", detail: "nothing changed on screen" });
    // If it opened something or navigated, go back to the page as it was.
    if (after !== before || new URL(page.url()).pathname !== new URL(url).pathname) {
      await reset();
      await page.evaluate(MARK_TAPS).catch(() => []);
    }
  }
  // The search box: typing and searching changes nothing in the app's data.
  const search = (await page.evaluate(SEARCH).catch(() => null)) as string | null;
  if (search) {
    const before = (await page.evaluate(SIGNATURE).catch(() => "")) as string;
    const errorsBefore = errors.length;
    const box = page.locator("[data-userb-search]").first();
    const ok = await box.fill("prueba", { timeout: 3_000 }).then(() => box.press("Enter").then(() => true), () => false);
    await page.waitForTimeout(1_500);
    await page.waitForLoadState("networkidle", { timeout: 5_000 }).catch(() => {});
    const after = (await page.evaluate(SIGNATURE).catch(() => "")) as string;
    taps.push({
      label: search, kind: "search",
      outcome: errors.length > errorsBefore ? "error" : !ok ? "nothing" : after !== before ? "ok" : "nothing",
      detail: errors.length > errorsBefore ? errors[errors.length - 1] : !ok ? "couldn't type" : after !== before ? "" : "searching changed nothing",
    });
  }
  return settleTabs(taps, groups);
}

/**
 * Tabs that were already open: in a group of sibling buttons (2 to 6, same size), if only one
 * "does nothing", looks different from all its siblings, and another one in the group does change
 * the screen, it was the selected tab (tapping it changes nothing because you're already there).
 * It isn't broken. A dead button that looks like its neighbours is still flagged.
 */
export function settleTabs(taps: Tap[], groups: Map<string, { group: string; distinct: boolean }>): Tap[] {
  const byGroup = new Map<string, Tap[]>();
  for (const t of taps) {
    const g = t.kind === "button" ? groups.get(t.label)?.group : undefined;
    if (g) byGroup.set(g, [...(byGroup.get(g) ?? []), t]);
  }
  const current = new Set<Tap>();
  for (const ts of byGroup.values()) {
    const dead = ts.filter((t) => t.outcome === "nothing");
    if (dead.length === 1 && groups.get(dead[0].label)?.distinct && ts.some((t) => t.outcome === "ok" || t.outcome === "navigated")) current.add(dead[0]);
  }
  return taps.map((t) => (current.has(t) ? { ...t, outcome: "ok" as const, detail: "already selected (open tab)" } : t));
}

/** Is it a bot-protection screen rather than the app? (Cloudflare, Vercel, generic "verifying you are human"). */
export function botWallKind(v: { title: string; frameUrls: string[]; headers: Record<string, string>; status: number; text: string }): string | null {
  const h = (k: string) => (v.headers[k] ?? "").toLowerCase();
  // A Turnstile widget inside a normal form also uses challenges.cloudflare.com: that isn't a bot wall.
  if (h("cf-mitigated") === "challenge") return "cloudflare";
  if (/vercel\.link\/security-checkpoint/.test(v.frameUrls.join(" ")) || /vercel security checkpoint/i.test(`${v.title} ${v.text}`)) return "vercel";
  if (/^(just a moment|attention required|security checkpoint)/i.test(v.title.trim()) || /verifying you are human|checking your browser before|enable javascript and cookies to continue/i.test(v.text.slice(0, 2000))) {
    return h("server").includes("cloudflare") || /cloudflare/i.test(v.text.slice(0, 3000)) ? "cloudflare" : "other";
  }
  return null;
}

async function visit(browser: Browser, base: URL, device: Device, path: string, shot: boolean, interact = false, storageState?: UrlCheckOptions["storageState"], headers?: Record<string, string>, bypass?: string): Promise<PageResult & { links: string[]; title: string; scripts: string[] }> {
  const context = await browser.newContext({
    ...(headers ? { extraHTTPHeaders: headers } : {}),
    ...(storageState ? { storageState } : {}),
    viewport: { width: device.width, height: device.height },
    isMobile: device.mobile && device.width < 800,
    hasTouch: device.mobile,
    deviceScaleFactor: 1,
    userAgent: device.mobile && device.width < 800
      ? "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1 UserB"
      : "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 UserB",
  });
  const page: Page = await context.newPage();
  const errors: string[] = [];
  const failed: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message.split("\n")[0].slice(0, 160)));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text().slice(0, 160)));
  page.on("response", (r) => {
    const u = new URL(r.url());
    if (r.status() < 400) return;
    if (u.host === base.host) failed.push(`${r.request().method()} ${u.pathname} → ${r.status()}`);
    // The app's database (Supabase / Firebase): it often fails after the AI changes a table or a permission.
    else if (DB_HOST.test(u.hostname)) failed.push(`${r.request().method()} ${u.hostname.endsWith(".supabase.co") ? "Supabase" : "Firebase"} ${u.pathname} → ${r.status()}`);
  });
  // Only the app itself and its public resources; nothing local or private.
  await page.route("**/*", (route) => {
    const u = new URL(route.request().url());
    const h = u.hostname;
    if (process.env.USERB_URL_ALLOW_PRIVATE !== "1" && (!/^https?:$/.test(u.protocol) || h === "localhost" || (isIP(h) && isPrivateAddress(h)))) return route.abort();
    // Protected Vercel preview: the bypass key goes ONLY to the app (never to fonts, analytics or other sites).
    if (bypass && u.host === base.host) return route.continue({ headers: { ...route.request().headers(), "x-vercel-protection-bypass": bypass } });
    return route.continue();
  });
  const t0 = Date.now();
  try {
    const res = await page.goto(new URL(path, base).toString(), { timeout: NAV_TIMEOUT, waitUntil: "domcontentloaded" });
    const loadMs = Date.now() - t0;
    await page.waitForLoadState("networkidle", { timeout: 6_000 }).catch(() => {});
    // Lazy-loaded images: scroll the page so they appear before measuring and capturing.
    if (shot) await loadLazy(page, device.height);
    const wall = botWallKind({
      title: await page.title().catch(() => ""),
      frameUrls: page.frames().map((f) => f.url()),
      headers: res?.headers() ?? {},
      status: res?.status() ?? 0,
      text: await page.evaluate(() => document.body?.innerText ?? "").catch(() => ""),
    });
    if (wall) {
      return { device: device.key, path, status: res?.status() ?? 0, loadMs, errors: [], failedRequests: [], overflow: null, smallTargets: [], tinyText: 0, brokenImages: 0, shot: null, blocked: wall, links: [], title: "", scripts: [] };
    }
    const m = (await page.evaluate(MEASURE)) as { vw: number; width: number; offenders: string[]; small: string[]; smallCount: number; tiny: number; broken: number; links: string[]; title: string; overlaps: string[]; scripts: string[] };
    // Full page (up to a max height): the bottom is visible too (footer, forms).
    const fullHeight = shot ? Number(await page.evaluate("document.documentElement.scrollHeight").catch(() => device.height)) : 0;
    const img = shot ? await stitchedShot(browser, page, device, Math.max(device.height, Math.min(fullHeight, MAX_SHOT_HEIGHT))) : null;
    const pageErrors = [...errors];
    const extraText = (await page.evaluate(() => ({
      text: (document.body?.innerText ?? "").slice(0, 20_000),
      hrefs: [...document.querySelectorAll("a[href]")].map((a) => (a as HTMLAnchorElement).href).slice(0, 300),
      form: !!document.querySelector('input[type="password"], input[type="email"]'),
    })).catch(() => ({ text: "", hrefs: [] as string[], form: false }))) as { text: string; hrefs: string[]; form: boolean };
    const placeholders = placeholdersIn({ title: m.title, text: extraText.text, hrefs: extraText.hrefs });
    const taps = interact && res && res.status() < 400 ? await tapAround(page, new URL(path, base).toString(), errors) : undefined;
    return {
      ...(taps ? { taps } : {}),
      device: device.key, path, status: res?.status() ?? 0, loadMs,
      errors: [...new Set(pageErrors)].slice(0, 5), failedRequests: [...new Set(failed)].slice(0, 5),
      overflow: m.width > m.vw + 2 ? { width: m.width, offenders: m.offenders } : null,
      smallTargets: device.mobile ? m.small : [], tinyText: m.tiny, brokenImages: m.broken, shot: img,
      ...(device.mobile && device.width < 500 && m.overlaps.length ? { overlaps: m.overlaps } : {}),
      ...(placeholders.length ? { placeholders } : {}),
      ...(AUTH_PATH.test(path) ? { authForm: extraText.form } : {}),
      links: m.links, title: m.title, scripts: m.scripts,
    };
  } catch (e) {
    return { device: device.key, path, status: 0, loadMs: Date.now() - t0, errors: [`Did not load: ${(e as Error).message.split("\n")[0].slice(0, 120)}`], failedRequests: [], overflow: null, smallTargets: [], tinyText: 0, brokenImages: 0, shot: null, links: [], title: "", scripts: [] };
  } finally {
    await context.close().catch(() => {});
  }
}

/**
 * Options: the same test can run with a test account's session (storageState), its own
 * time budget, without tapping buttons, or with extra headers (e.g. a preview bypass).
 */
export type UrlCheckOptions = { storageState?: Exclude<Parameters<Browser["newContext"]>[0], undefined>["storageState"]; budgetMs?: number; noTaps?: boolean; browser?: Browser; skipExtra?: boolean; headers?: Record<string, string>; bypass?: string };

export async function runUrlCheck(raw: string, log: (s: string) => void = () => {}, opts: UrlCheckOptions = {}): Promise<UrlCheckResult> {
  const BUDGET_MS = opts.budgetMs ?? DEFAULT_BUDGET_MS;
  const started = Date.now();
  const checked = await checkPublicUrl(raw);
  if (!checked.ok) throw new Error(`Invalid URL: ${checked.reason}`);
  const base = checked.url;
  // USERB_URL_PROXY: only for running behind an HTTP proxy (e.g. a corporate network).
  const browser = opts.browser ?? (await chromium.launch({ args: ["--no-sandbox"], ...(process.env.USERB_URL_PROXY ? { proxy: { server: process.env.USERB_URL_PROXY } } : {}) }));
  try {
    // 1. The home page on desktop: the pages to visit come from there.
    const desktop = DEVICES.find((d) => d.key === "desktop")!;
    const first = await visit(browser, base, desktop, base.pathname || "/", true, !opts.noTaps, opts.storageState, opts.headers, opts.bypass);
    // Bot wall on the home page: there's nothing real to measure. Say so, without inventing problems.
    if (first.blocked) {
      const { links: _l, title: _t, scripts: _s, ...only } = first;
      return { url: base.toString(), finalUrl: base.toString(), title: "", pages: [base.pathname || "/"], results: [only], brokenLinks: [], durationMs: Date.now() - started, blocked: first.blocked };
    }
    const sameApp = (href: string): string | null => {
      try {
        const u = new URL(href, base);
        if (u.host !== base.host || UNSAFE.test(u.pathname) || /\.(pdf|zip|png|jpe?g|svg|webp|mp4)$/i.test(u.pathname)) return null;
        return u.pathname.replace(/\/$/, "") || "/";
      } catch {
        return null;
      }
    };
    const home = base.pathname.replace(/\/$/, "") || "/";
    const internal = [...new Set(first.links.map(sameApp).filter((p): p is string => !!p))];
    // Sign-in and sign-up first: if they break, nobody can use the app.
    const byAuth = [...internal].sort((a, b) => Number(AUTH_PATH.test(b)) - Number(AUTH_PATH.test(a)));
    const pages = [home, ...byAuth.filter((p) => p !== home)].slice(0, MAX_PAGES);
    log(`pages: ${pages.join(", ")}\n`);

    // 2. Every page on every screen. First the home page on all screens; then the other pages on
    // the core ones (iPhone, Galaxy, iPad mini, desktop). Several in parallel, with a total time
    // budget: if the app is slow, what was tested is returned instead of losing everything.
    const jobs: { device: Device; path: string; order: number }[] = [];
    let order = 0;
    for (const device of DEVICES) if (device.key !== "desktop") jobs.push({ device, path: home, order: order++ });
    for (const path of pages.filter((p) => p !== home)) for (const device of DEVICES.filter((d) => d.core)) jobs.push({ device, path, order: order++ });
    const done: { order: number; r: PageResult }[] = [];
    let skipped = 0;
    let next = 0;
    const worker = async () => {
      while (next < jobs.length) {
        const job = jobs[next++];
        const left = BUDGET_MS - (Date.now() - started);
        if (left < 45_000) {
          skipped++;
          continue;
        }
        // Screenshots: the home page on all screens; every page on iPhone and desktop.
        // Buttons and search: on iPhone and desktop, if there's time left to tap them.
        const key = job.device.key;
        const r = await visit(browser, base, job.device, job.path, job.path === home || key === "iphone-15" || key === "desktop", (key === "iphone-15" || key === "desktop") && left > 150_000 && !opts.noTaps, opts.storageState, opts.headers, opts.bypass);
        const { links: _l, title: _t, scripts: _s, ...rest } = r;
        done.push({ order: job.order, r: rest });
      }
    };
    await Promise.all(Array.from({ length: Math.max(1, PARALLEL) }, worker));
    if (skipped) log(`tiempo agotado: ${skipped} de ${jobs.length} pantallas sin abrir\n`);
    const results: PageResult[] = [{ ...first, links: undefined, title: undefined, scripts: undefined } as unknown as PageResult, ...done.sort((a, b) => a.order - b.order).map((d) => d.r)];

    // 3. Broken internal links.
    const linkPaths = [...new Set(results.length ? internal : [])].slice(0, MAX_LINKS);
    const ctx = await browser.newContext();
    const brokenLinks: { path: string; status: number }[] = [];
    for (const p of linkPaths) {
      if (Date.now() - started > BUDGET_MS + 60_000) break;
      const s = await ctx.request.get(new URL(p, base).toString(), { timeout: 15_000, maxRedirects: 5 }).then((r) => r.status(), () => 0);
      if (s === 404 || s >= 500) brokenLinks.push({ path: p, status: s });
    }
    // 4. Extra measurements, if time allows (each is independent: if one fails, the others go on).
    const extra: UrlExtra = {};
    const leftMs = () => BUDGET_MS + 60_000 - (Date.now() - started);
    // Can be skipped with a session: the extras are measured separately, signed out.
    if (!opts.skipExtra) {
      // Code the app loads from other sites (if a change adds one, it's reported).
      extra.thirdParty = [...new Set(first.scripts.map((u) => { try { return new URL(u).hostname; } catch { return ""; } }).filter((h) => h && h !== base.hostname))].sort().slice(0, 30);
      if (leftMs() > 40_000) extra.perf = await measurePerf(browser, base.toString());
      if (leftMs() > 20_000) extra.share = await measureShare(ctx, base.toString());
      if (leftMs() > 30_000) extra.a11y = await measureA11y(browser, base.toString());
      if (leftMs() > 15_000) {
        const scripts = first.scripts.filter((u) => { try { return new URL(u).host === base.host; } catch { return false; } });
        extra.security = await measureSecurity(ctx, base, scripts);
      }
      if (leftMs() > 25_000) extra.attack = await measureAttack(ctx, base, first.scripts.filter((u) => { try { return new URL(u).host === base.host; } catch { return false; } }), internal, started + BUDGET_MS + 60_000);
    }
    // A private page that opens signed out may show real people's data: no screenshots are kept
    // for it (reports can be shared). Only the fact that it opens is reported.
    const hidden = new Set(extra.attack?.open.map((o) => o.path) ?? []);
    if (hidden.size) for (const r of results) if (hidden.has(r.path)) { r.shot = null; r.hiddenShot = true; }
    await ctx.close();
    return {
      ...(first.blocked ? { blocked: first.blocked } : {}),
      ...(Object.keys(extra).length ? { extra } : {}),
      url: base.toString(), finalUrl: base.toString(), title: first.title, pages, results, brokenLinks, durationMs: Date.now() - started,
      ...(skipped ? { partial: { skipped, planned: jobs.length + 1 } } : {}),
    };
  } finally {
    if (!opts.browser) await browser.close().catch(() => {});
  }
}
