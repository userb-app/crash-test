# UserB crash-test

![UserB crash-test: free, from your terminal, Claude, GitHub or userb.app](https://raw.githubusercontent.com/userb-app/crash-test/main/docs/demo.gif)

**Crash-test a web app built with AI before your users do.** It opens your app on 11 real phone, tablet and desktop screens, taps every button, menu and search box, checks what anyone can see from outside, and tells you what to fix first, with a prompt you can paste straight into your AI builder (Lovable, Bolt, Replit, Cursor, v0…).

```bash
npx playwright install chromium   # once
npx @userb/crash-test https://my-app.lovable.app
```

```
# Crash report: my-app.lovable.app
**5 DENTS** · Not ready yet: 2 important fixes before launch

| Area | Result |
|---|---|
| Security from outside | 2 DENTS |
| Buttons, pages and errors | 1 DENT |
| On a phone | 2 DENTS |
| Speed on 4G | HELD |

## What to fix first
1. **[HIGH] A secret key is in your public code**
   Prompt for your AI builder: My published site sends a secret key to every visitor's browser…
```

## What it hits

| | |
|---|---|
| **11 screens** | iPhone SE to large desktop, including Galaxy, Pixel and iPads |
| **Every button** | Menus, tabs, dropdowns and the search box are tapped. Flags buttons that do nothing and buttons that break the page |
| **Pages and links** | Pages that don't load, browser errors, failed data requests (Supabase, Firebase), broken links and images |
| **Phones** | Content wider than the screen, text covered by other elements, buttons too small for a finger, tiny text |
| **Security from outside** | Secret keys in the browser code (Stripe, Supabase service_role, OpenAI, AWS…), private pages that open without signing in (`/admin`, `/dashboard`…), downloadable `.env` / `.git`, source maps, HTTPS |
| **Speed and sharing** | Largest content paint on slow 4G, link preview (Open Graph), basic accessibility with axe-core |

**Read-only.** It never submits forms, never sends POST requests, never signs in and never taps buttons like *Pay*, *Delete* or *Send*. Secret keys it finds are never shown or stored: only their kind is reported. **Only test apps you own or have permission to test.**

## Options

```
crash-test <url> [options]

  --md <file>           Write the Markdown report to a file (default: print it)
  --json <file>         Write the full result as JSON (use it later with --compare)
  --compare <file>      Compare with a previous --json result: what broke, what got fixed
  --fail-on <level>     Exit with code 1 on: high (default), medium, new (needs --compare), none
  --screenshots <dir>   Save the screenshots (JPEG) to a folder
  --no-prompts          Leave the fix prompts out of the report
  --no-taps             Don't tap buttons (only look)
  --vercel-bypass <key> Test a protected Vercel preview (the key is sent only to your app;
                        also read from VERCEL_AUTOMATION_BYPASS_SECRET)
  --allow-local         Allow localhost and private addresses (your own dev server)
  --budget <seconds>    Total time budget (default 600)
  --quiet               No progress output
```

Test your local dev server: `npx @userb/crash-test http://localhost:3000 --allow-local`

## From Claude (no install)

UserB is also a connector in the Claude directory: [UserB Crash Lab](https://claude.ai/directory/connectors/userb-crash-lab). Add it in Claude (Settings → Connectors), or use the server URL `https://userb.app/api/mcp` in any MCP client, then ask:

> Crash-test https://my-app.lovable.app and tell me what to fix first.

Claude starts the test (`crash_test`), checks back for the report (`get_report`, about 2–5 minutes) and walks you through each problem with the fix prompt. It runs the same engine as this package, on our servers, so you don't need Node or Chromium.

## In CI: on every Vercel preview

```yaml
# .github/workflows/crash-test.yml
name: Crash test
on: deployment_status
jobs:
  crash-test:
    if: github.event.deployment_status.state == 'success'
    runs-on: ubuntu-latest
    steps:
      - uses: userb-app/crash-test@v0.1.1
        with:
          url: ${{ github.event.deployment_status.target_url }}
          fail-on: high
```

The report shows up in the job summary. Protected previews: add `vercel-bypass: ${{ secrets.VERCEL_AUTOMATION_BYPASS_SECRET }}` (Vercel → Settings → Deployment Protection → Protection Bypass for Automation). The key is sent only to your app, never to fonts, analytics or other sites.

## As a library

```ts
import { crashTest } from "@userb/crash-test";

const { fixes, verdict, markdown } = await crashTest("https://my-app.com");
```

## How it works

Playwright opens the home page on desktop, collects the app's pages from its menus and links (sign-in and sign-up first), then visits each page on every screen in parallel, with a total time budget so a slow app still gets a partial report. Taps happen only outside forms, and a button only counts as "does nothing" if nothing on screen changes after two tries. A tab that is already open (it looks different from its siblings and another tab in the group works) isn't flagged.

Troubleshooting: if the report says a bot-protection screen (Cloudflare, Vercel) blocked it, allow it in your firewall or test a preview address. If Chromium is missing, run `npx playwright install chromium`.

## Hosted version

[userb.app](https://userb.app) runs this same engine for free, adds an AI visual review and screenshots of every screen, and **UserB Watch** re-runs it on every publish and emails you only what broke. The test with two signed-in accounts (can one user see another's data?) is part of the hosted service.

## License

[AGPL-3.0](LICENSE). You can use, study, change and run it freely, including at work. If you offer it to others as a service, you must share your full source code under the same license. Contributions require signing the [CLA](CLA.md) (see [CONTRIBUTING](CONTRIBUTING.md)).

Made by [UserB](https://userb.app).
