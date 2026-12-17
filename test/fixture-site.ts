/** A tiny shop with planted problems, served locally for the tests. */
import { createServer, type Server } from "node:http";

const PAGE = (body: string) => `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Test shop</title></head><body style="font-family:sans-serif;margin:16px">${body}</body></html>`;

export function startSite(port: number, opts: { fixed?: boolean } = {}): Promise<{ server: Server; posts: () => number; setFixed: (v: boolean) => void }> {
  let posted = 0;
  let fixed = !!opts.fixed;
  const server = createServer((req, res) => {
    if (req.method === "POST") posted++;
    if (req.url === "/.env") return res.end("SUPABASE_SERVICE_ROLE_KEY=test-secret\n");
    if (req.url === "/.git/HEAD") return res.end("ref: refs/heads/main\n");
    if (req.url === "/app.js") return res.end(`console.log('app');const db=createClient("https://demo.supabase.co","anon");db.from("invoices").select();${fixed ? "" : `const k="sk_live_${"a".repeat(24)}";`}`);
    if (req.url === "/admin") return res.end(PAGE(`<h1>Admin panel</h1><p>Registered users: 120 · Orders today: 8 · Revenue this month: US$1,240 · Latest customers</p>`));
    if (req.url === "/") return res.end(PAGE(`<script src="/app.js"></script><button aria-label="Open menu" aria-expanded="false" onclick="const m=document.getElementById('m');m.hidden=!m.hidden;this.setAttribute('aria-expanded',String(!m.hidden))">☰</button><nav id="m" hidden><a href="/pricing">Pricing</a></nav>${fixed ? `<button onclick="document.body.append('Deals open')">See deals</button>` : `<button>See deals</button>`}<button onclick="throw new Error('Chat broke')">Open chat</button><form method="post" action="/contact"><input name="email"><button type="submit">Send</button></form><h1>Test shop</h1><p>Welcome.</p><div style="width:900px;background:#eee">Deals banner that is far too wide</div><a href="/pricing">Pricing</a> · <a href="/missing">Help</a> · <a href="/admin">Admin</a><p style="font-size:9px">Tiny print</p>`));
    if (req.url === "/pricing") return res.end(PAGE(`<h1>Pricing</h1><div id="mode"><button style="background:#fff;font-weight:700;border-bottom:2px solid #111">Write text</button><button style="background:#eee;font-weight:400;border-bottom:2px solid #eee" onclick="document.getElementById('box').textContent='Drop your file here'">Upload file</button></div><p id="box">Paste your text here</p><a href="/">Home</a>`));
    res.statusCode = 404;
    res.end("not found");
  });
  return new Promise((ok) => server.listen(port, () => ok({ server, posts: () => posted, setFixed: (v) => { fixed = v; } })));
}
