/** The crash report in Markdown: verdict, areas, what to fix first (with prompts) and what changed. */
import type { UrlCheckResult } from "./engine/url-check.ts";
import { AREA_NAMES, type Area, type Fix, type Verdict } from "./fixes.ts";
import { atoms, atomText, type Comparison } from "./compare.ts";

const dents = (n: number) => (n === 1 ? "1 DENT" : `${n} DENTS`);

export function renderMarkdown(r: UrlCheckResult, fixes: Fix[], v: Verdict, cmp?: Comparison | null, opts: { prompts?: boolean } = {}): string {
  const host = new URL(r.url).host;
  const screens = new Set(r.results.map((x) => x.device)).size;
  const taps = r.results.reduce((n, x) => n + (x.taps?.length ?? 0), 0);
  const L: string[] = [`# Crash report: ${host}`, ""];
  if (r.blocked) {
    L.push(`**Couldn't test it:** ${host} showed a bot-protection screen (${r.blocked}) to the test browser, so it never saw the real app. Allow it in your firewall or test a preview address.`);
    return L.join("\n") + "\n";
  }
  const head = v.level === "high" ? `Not ready yet: ${v.high} important ${v.high === 1 ? "fix" : "fixes"} before launch` : v.level === "medium" ? `Looks solid: ${v.total} ${v.total === 1 ? "detail" : "details"} left to polish` : "Nothing to fix in what a visitor sees";
  L.push(`**${v.total ? dents(v.total) : "HELD"}** · ${head}`, "");
  L.push(`${r.pages.length} pages · ${screens} screens · ${taps} buttons hit · ${(r.durationMs / 1000).toFixed(0)} s${r.partial ? ` · partial: ${r.partial.planned - r.partial.skipped} of ${r.partial.planned} screens (the app was slow)` : ""}`, "");
  L.push("| Area | Result |", "|---|---|");
  for (const k of Object.keys(AREA_NAMES) as Area[]) L.push(`| ${AREA_NAMES[k]} | ${v.areas[k] ? dents(v.areas[k]) : "HELD"} |`);
  if (cmp) {
    L.push("", "## Since the last run");
    if (cmp.fresh.length) L.push("", `**New problems (${cmp.fresh.length}):**`, ...cmp.fresh.map((a) => `- ${atomText(a)}`));
    else L.push("", "Nothing new broke.");
    if (cmp.fixed.length) L.push("", `**Fixed (${cmp.fixed.length}):**`, ...cmp.fixed.map((a) => `- ${atomText(a)}`));
    if (cmp.still.length) L.push("", `Still pending: ${cmp.still.length}.`);
  }
  if (fixes.length) {
    L.push("", "## What to fix first");
    fixes.forEach((f, i) => {
      L.push("", `${i + 1}. **[${f.severity.toUpperCase()}] ${f.title}**${f.where ? ` (${f.where})` : ""}`);
      if (opts.prompts !== false) L.push("", "   Prompt for your AI builder:", "", "   ```", `   ${f.prompt}`, "   ```");
    });
  }
  const all = atoms(r);
  if (all.length) L.push("", `## Everything we hit (${all.length})`, "", ...all.map((a) => `- ${atomText(a)}`));
  L.push("", "---", "This test covers what a visitor sees without signing in. Whether one user can see another's data needs a test with signed-in accounts.", "", "Made with [UserB crash-test](https://github.com/userb-app/crash-test) · Run it on every publish with [UserB Watch](https://userb.app)");
  return L.join("\n") + "\n";
}
