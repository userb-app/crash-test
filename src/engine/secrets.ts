/**
 * Secret keys that should never reach the browser. Detection only: the value is never
 * stored or shown, just which kind of key it looks like.
 */
export type SecretKind = "stripe" | "supabase_secret" | "openai" | "anthropic" | "aws" | "github" | "slack" | "sendgrid" | "google_service" | "supabase_service_role";

export const SECRET_NAMES: Record<SecretKind, string> = {
  stripe: "Stripe secret key",
  supabase_secret: "Supabase secret key",
  openai: "OpenAI key",
  anthropic: "Anthropic key",
  aws: "AWS key",
  github: "GitHub token",
  slack: "Slack token",
  sendgrid: "SendGrid key",
  google_service: "Google service account key",
  supabase_service_role: "Supabase service_role key",
};

const PATTERNS: { kind: SecretKind; re: RegExp }[] = [
  { kind: "stripe", re: /\b(sk|rk)_live_[A-Za-z0-9]{20,}/ },
  // New Supabase format (the "publishable" sb_publishable_… key is public and doesn't count).
  { kind: "supabase_secret", re: /\bsb_secret_[A-Za-z0-9_-]{20,}/ },
  { kind: "openai", re: /\bsk-(proj-)?[A-Za-z0-9_-]{32,}/ },
  { kind: "anthropic", re: /\bsk-ant-[A-Za-z0-9_-]{32,}/ },
  { kind: "aws", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { kind: "github", re: /\bgh[pousr]_[A-Za-z0-9]{36,}/ },
  { kind: "slack", re: /\bxox[baprs]-[A-Za-z0-9-]{20,}/ },
  { kind: "sendgrid", re: /\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/ },
  { kind: "google_service", re: /"private_key"\s*:\s*"-----BEGIN/ },
];

/** Which kinds of secret keys appear in this JavaScript (never the values). */
export function secretKinds(js: string): SecretKind[] {
  const found = PATTERNS.filter((p) => p.re.test(js)).map((p) => p.kind);
  // Supabase: the "service_role" key bypasses every database rule. Recognized by its payload.
  for (const m of js.matchAll(/eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}/g)) {
    try {
      if (JSON.parse(Buffer.from(m[1], "base64url").toString()).role === "service_role") {
        found.push("supabase_service_role");
        break;
      }
    } catch {
      // Not a JWT.
    }
  }
  return [...new Set(found)];
}
