/** @userb/crash-test: crash-test a web app built with AI, from your machine or your CI. */
import { runUrlCheck, DEVICES, type UrlCheckResult, type UrlCheckOptions } from "./engine/url-check.ts";
import { fixesOf, verdictOf, type Fix, type Verdict } from "./fixes.ts";
import { compareChecks, type Comparison } from "./compare.ts";
import { renderMarkdown } from "./report.ts";

export { runUrlCheck, DEVICES, fixesOf, verdictOf, compareChecks, renderMarkdown };
export type { UrlCheckResult, UrlCheckOptions, Fix, Verdict, Comparison };
export { atoms, atomText } from "./compare.ts";

export type CrashTest = { result: UrlCheckResult; fixes: Fix[]; verdict: Verdict; comparison: Comparison | null; markdown: string };

/** Runs a crash test and returns the raw result, the fixes, the verdict and a Markdown report. */
export async function crashTest(url: string, opts: UrlCheckOptions & { previous?: UrlCheckResult | null; log?: (s: string) => void } = {}): Promise<CrashTest> {
  const { previous, log, ...rest } = opts;
  const result = await runUrlCheck(url, log, rest);
  const fixes = fixesOf(result);
  const verdict = verdictOf(fixes);
  const comparison = previous ? compareChecks(previous, result) : null;
  return { result, fixes, verdict, comparison, markdown: renderMarkdown(result, fixes, verdict, comparison) };
}
