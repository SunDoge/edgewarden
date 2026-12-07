import type { Context } from "hono";
import type { HonoEnv } from "../env";

type HonoContext = Context<HonoEnv>;

export type IpRateLimitScope =
  | "account-deletion"
  | "auth-request"
  | "auth-request-realtime"
  | "account-email"
  | "account-sessions"
  | "identity"
  | "password-hint"
  | "register"
  | "send"
  | "two-factor";

/** IP-level rate limit — for login and other sensitive endpoints */
export async function checkIpRateLimit(
  c: HonoContext,
  scope: IpRateLimitScope,
): Promise<boolean> {
  const ip =
    c.req.header("CF-Connecting-IP") ??
    c.req.header("X-Forwarded-For")?.split(",")[0]?.trim() ??
    "unknown";
  // One shared binding is sufficient, but each security flow needs an
  // independent key so login/2FA traffic cannot exhaust registration quota.
  const { success } = await c.env.RL_IP.limit({ key: `${scope}:${ip}` });
  return success;
}

/** Account-level rate limit — keyed on email, survives IP rotation */
export async function checkAccountRateLimit(
  c: HonoContext,
  email: string,
  scope?: "account-deletion" | "account-sessions" | "password-hint",
): Promise<boolean> {
  const account = email.toLowerCase();
  const { success } = await c.env.RL_ACCOUNT.limit({
    key: scope ? `${scope}:${account}` : account,
  });
  return success;
}
