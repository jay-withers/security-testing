/**
 * Sending never throws. An absent DIGEST-EMAIL-TO means skip, and both secrets
 * come from Key Vault at run time: a personal address in a public repo is permanent.
 */
export const RESEND_ENDPOINT = "https://api.resend.com/emails";
export const TIMEOUT_SECONDS = 20;
// Cloudflare in front of Resend rejects a client's default User-Agent with a 403.
export const USER_AGENT = "sectest-digest (+https://github.com/jay-withers/security-testing)";

export interface MailResult {
  status: "sent" | "skipped" | "failed";
  provider_id: string | null;
  error: string | null;
}

function mailResult(
  status: MailResult["status"],
  fields: Partial<Omit<MailResult, "status">> = {},
): MailResult {
  return { status, provider_id: null, error: null, ...fields };
}

export interface SecretStore {
  getSecret(name: string): Promise<{ value?: string }>;
}

export type Secret = (name: string) => Promise<string | null>;

/** The environment wins, which lets this run locally with no vault. */
export async function getSecret(
  name: string,
  vault: (uri: string) => SecretStore,
  env: NodeJS.ProcessEnv = process.env,
): Promise<string | null> {
  const fromEnv = env[name.replaceAll("-", "_")];
  if (fromEnv) return fromEnv;
  const uri = env.KEY_VAULT_URI;
  if (!uri) return null;
  try {
    return (await vault(uri).getSecret(name)).value || null;
  } catch (error) {
    if ((error as { statusCode?: number }).statusCode === 404) return null;
    throw error;
  }
}

export type Post = (
  url: string,
  body: Record<string, unknown>,
  headers: Record<string, string>,
) => Promise<unknown>;

export const post: Post = async (url, body, headers) => {
  const response = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(TIMEOUT_SECONDS * 1000),
  });
  if (!response.ok) {
    // The status line alone says nothing; the body never echoes the key, so it is safe to log.
    const detail = (await response.text().catch(() => "")).slice(0, 500);
    throw new Error(`HTTP ${response.status}: ${detail || response.statusText}`);
  }
  const text = await response.text();
  return text ? JSON.parse(text) : {};
};

function describe(error: unknown): string {
  return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
}

export async function send(
  subject: string,
  html: string,
  text: string,
  sender: string,
  secret: Secret,
  postFn: Post = post,
): Promise<MailResult> {
  let body: unknown;
  try {
    const recipient = await secret("DIGEST-EMAIL-TO");
    if (!recipient) return mailResult("skipped");
    const recipients = recipient
      .split(",")
      .map((a) => a.trim())
      .filter(Boolean);
    const apiKey = await secret("RESEND-API-KEY");
    if (!apiKey) {
      return mailResult("failed", {
        error: "DIGEST-EMAIL-TO is set but RESEND-API-KEY is not",
      });
    }
    body = await postFn(
      RESEND_ENDPOINT,
      // Resend takes a list even for one recipient.
      { from: sender, to: recipients, subject, html, text },
      {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
      },
    );
  } catch (error) {
    return mailResult("failed", { error: describe(error) });
  }
  const id = body !== null && typeof body === "object" ? (body as { id?: unknown }).id : undefined;
  return mailResult("sent", {
    provider_id: typeof id === "string" ? id : null,
  });
}
