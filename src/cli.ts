#!/usr/bin/env node
/** crash-test <url> — opens your app on 11 screens, taps every button and tells you what to fix. */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { runUrlCheck, type UrlCheckResult } from "./engine/url-check.ts";
import { fixesOf, verdictOf } from "./fixes.ts";
import { compareChecks } from "./compare.ts";
import { renderMarkdown } from "./report.ts";

const HELP = `Usage: crash-test <url> [options]

Opens a published web app on 11 phone, tablet and desktop screens, taps every
button, menu and search box, checks what anyone can see from outside, and prints
what to fix first with a prompt for your AI builder. Read-only: it never submits
forms, sends POST requests or signs in.

Options:
  --md <file>           Write the Markdown report to a file (default: print it)
  --json <file>         Write the full result as JSON (use it later with --compare)
  --compare <file>      Compare with a previous --json result: what broke, what got fixed
  --fail-on <level>     Exit with code 1 on: high (default), medium, new (needs --compare), none
  --screenshots <dir>   Save the screenshots (JPEG) to a folder
  --no-prompts          Leave the fix prompts out of the report
  --no-taps             Don't tap buttons (only look)
  --vercel-bypass <key> Test a protected Vercel preview (the key is sent only to your app)
  --allow-local         Allow localhost and private addresses (your own dev server)
  --budget <seconds>    Total time budget (default 600)
  --quiet               No progress output
  -h, --help            Show this help

Only test apps you own or have permission to test.`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    md: { type: "string" }, json: { type: "string" }, compare: { type: "string" }, "fail-on": { type: "string", default: "high" },
    screenshots: { type: "string" }, "vercel-bypass": { type: "string" }, "no-prompts": { type: "boolean" }, "no-taps": { type: "boolean" }, "allow-local": { type: "boolean" },
    budget: { type: "string" }, quiet: { type: "boolean" }, help: { type: "boolean", short: "h" },
  },
});

const url = positionals[0];
if (values.help || !url) {
  console.log(HELP);
  process.exit(values.help ? 0 : 2);
}
const failOn = String(values["fail-on"]);
if (!["high", "medium", "new", "none"].includes(failOn) || (failOn === "new" && !values.compare)) {
  console.error(failOn === "new" ? "--fail-on new needs --compare <previous.json>" : `Unknown --fail-on: ${failOn}`);
  process.exit(2);
}
if (values["allow-local"]) process.env.USERB_URL_ALLOW_PRIVATE = "1";
const bypassEnv = process.env.VERCEL_AUTOMATION_BYPASS_SECRET;
if (!values["vercel-bypass"] && bypassEnv) values["vercel-bypass"] = bypassEnv;
const log = values.quiet ? () => {} : (s: string) => process.stderr.write(s);

try {
  const previous = values.compare ? (JSON.parse(readFileSync(values.compare, "utf8")) as UrlCheckResult) : null;
  log(`Crash-testing ${url} (about 2–5 minutes)…\n`);
  const result = await runUrlCheck(url, log, { noTaps: !!values["no-taps"], ...(values["vercel-bypass"] ? { bypass: values["vercel-bypass"] } : {}), ...(values.budget ? { budgetMs: Number(values.budget) * 1000 } : {}) });
  // Screenshots go to files (if asked) and never into the JSON or the report.
  let saved = 0;
  if (values.screenshots) mkdirSync(values.screenshots, { recursive: true });
  for (const x of result.results) {
    if (x.shot && values.screenshots) {
      writeFileSync(join(values.screenshots, `${(x.path.replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "") || "home")}__${x.device}.jpg`), Buffer.from(x.shot, "base64"));
      saved++;
    }
    delete (x as { shot?: string | null }).shot;
  }
  const fixes = fixesOf(result);
  const verdict = verdictOf(fixes);
  const cmp = previous ? compareChecks(previous, result) : null;
  const md = renderMarkdown(result, fixes, verdict, cmp, { prompts: !values["no-prompts"] });
  if (values.md) writeFileSync(values.md, md);
  else process.stdout.write(md);
  if (values.json) writeFileSync(values.json, JSON.stringify(result, null, 2));
  if (saved) log(`${saved} screenshots saved to ${values.screenshots}\n`);
  // One short line at the end, only for people at a terminal (not in CI, not with --quiet).
  if (!process.env.CI) log("\n⭐ Found it useful? A star helps others find it: https://github.com/userb-app/crash-test\n");
  const fail = failOn === "high" ? verdict.high > 0 : failOn === "medium" ? fixes.some((f) => f.severity !== "low") : failOn === "new" ? !!cmp?.fresh.length : false;
  process.exit(fail ? 1 : 0);
} catch (e) {
  const msg = (e as Error).message;
  if (/Executable doesn't exist|browserType\.launch/i.test(msg)) console.error("Chromium isn't installed. Run: npx playwright install chromium");
  else console.error(`crash-test failed: ${msg}`);
  process.exit(2);
}
