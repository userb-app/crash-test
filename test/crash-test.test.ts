import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { crashTest, fixesOf, verdictOf, compareChecks, renderMarkdown } from "../src/index.ts";
import { startSite } from "./fixture-site.ts";

process.env.USERB_URL_ALLOW_PRIVATE = "1";

test("crash test of a shop with planted problems (read-only)", { timeout: 600_000 }, async () => {
  const site = await startSite(4517);
  try {
    const first = await crashTest("http://localhost:4517/", { budgetMs: 300_000 });
    const kinds = first.fixes.map((f) => f.kind);
    assert.ok(kinds.includes("secretKey"), "a secret key in the public code");
    assert.ok(kinds.includes("exposed"), ".env and .git can be downloaded");
    assert.ok(first.fixes.some((f) => f.kind === "openPage" && f.where === "/admin" && f.severity === "high"), "/admin opens without signing in");
    assert.ok(first.fixes.some((f) => f.kind === "tapError" && /Open chat/.test(f.title)), "the button that breaks the page");
    assert.ok(first.fixes.some((f) => f.kind === "deadButtons" && /See deals/.test(f.title)), "the button that does nothing");
    assert.ok(!first.fixes.some((f) => /Write text/.test(f.title)), "the tab that is already open isn't flagged");
    assert.ok(kinds.includes("overflow") && kinds.includes("brokenLinks"), "too wide on phones and the broken link");
    assert.equal(site.posts(), 0, "it never sends a POST");
    assert.equal(first.verdict.level, "high");
    assert.match(first.markdown, /# Crash report: localhost:4517/);
    assert.match(first.markdown, /Prompt for your AI builder/);
    assert.ok(!first.markdown.includes("sk_live_aaaa") && !JSON.stringify(first.result).includes("sk_live_aaaa"), "the secret value is never shown or stored");

    // After fixing the key and the dead button, the comparison says so.
    site.setFixed(true);
    const second = await crashTest("http://localhost:4517/", { budgetMs: 300_000, previous: first.result });
    const fixedText = second.comparison!.fixed.map((a) => a.kind);
    assert.ok(fixedText.includes("secretKey") && fixedText.includes("buttonDead"), `fixed: ${fixedText.join(", ")}`);
    assert.match(second.markdown, /## Since the last run/);
  } finally {
    site.server.close();
  }
});

test("CLI: report, JSON, screenshots and exit code for CI", { timeout: 600_000 }, async () => {
  const site = await startSite(4518);
  const dir = mkdtempSync(join(tmpdir(), "crash-test-"));
  try {
    const run = () => new Promise<{ code: number; out: string }>((ok) => {
      execFile(process.execPath, ["--import", "tsx", "src/cli.ts", "http://localhost:4518/", "--allow-local", "--quiet", "--json", join(dir, "r.json"), "--screenshots", join(dir, "shots"), "--budget", "300"],
        { cwd: join(import.meta.dirname, ".."), maxBuffer: 10_000_000 }, (err, stdout) => ok({ code: (err as { code?: number } | null)?.code ?? 0, out: stdout }));
    });
    const { code, out } = await run();
    assert.equal(code, 1, "serious problems → exit code 1 (fails the CI step)");
    assert.match(out, /# Crash report/);
    const json = JSON.parse(readFileSync(join(dir, "r.json"), "utf8"));
    assert.ok(json.results.length > 5 && json.results.every((r: { shot?: unknown }) => r.shot === undefined), "JSON without the image data");
    assert.ok(readdirSync(join(dir, "shots")).some((f) => f.endsWith(".jpg")), "screenshots saved as JPEG");
  } finally {
    site.server.close();
  }
});

test("pure functions: no fixes → HELD; markdown without prompts", () => {
  const r = { url: "https://ok.example/", finalUrl: "https://ok.example/", title: "", pages: ["/"], results: [], brokenLinks: [], durationMs: 1000 } as never;
  const fixes = fixesOf(r);
  const v = verdictOf(fixes);
  assert.equal(v.level, "ok");
  const md = renderMarkdown(r, fixes, v, compareChecks(r, r), { prompts: false });
  assert.match(md, /\*\*HELD\*\*/);
  assert.match(md, /Nothing new broke/);
});
