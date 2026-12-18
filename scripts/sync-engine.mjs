// Copies the crash-test engine from the UserB monorepo (where it's developed) into src/engine.
// In the public repository the engine already lives in src/engine, so this does nothing.
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(here, "..", "..", "packages", "runner", "src");
if (existsSync(join(src, "url-check.ts"))) {
  mkdirSync(join(here, "src", "engine"), { recursive: true });
  for (const f of ["url-check.ts", "url-extra.ts", "secrets.ts"]) copyFileSync(join(src, f), join(here, "src", "engine", f));
}
