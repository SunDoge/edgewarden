import type { Context } from "hono";
import { type Selectable, sql } from "kysely";
import type { HonoEnv } from "../env";
import type { Users } from "../types/db";
import { now } from "../utils/time";
import { verifyPassword } from "./auth";
import { keyedCredentialHash } from "./credential-protection";

const MAX_ATTEMPTS = 5;

export function accountActionProof(
  secret: string,
  user: Selectable<Users>,
  code: string,
) {
  return keyedCredentialHash(secret, [
    "account-action-otp",
    user.id,
    user.email,
    user.security_stamp,
    code,
  ]);
}

export async function consumeAccountActionCode(
  c: Context<HonoEnv>,
  code: string,
) {
  const user = c.get("user");
  const proof = await accountActionProof(c.env.JWT_SECRET, user, code);
  const timestamp = now();
  // One conditional write shares the attempt and replay limits across all
  // protected endpoints, including the standalone verify-otp route.
  const verified = await sql<{ valid: number }>`
    UPDATE account_action_otps
    SET attempts = CASE WHEN proof = ${proof} THEN ${MAX_ATTEMPTS} ELSE attempts + 1 END
    WHERE user_id = ${user.id}
      AND security_stamp = ${user.security_stamp}
      AND expires_at > ${timestamp}
      AND attempts < ${MAX_ATTEMPTS}
      AND EXISTS (
        SELECT 1 FROM users
        WHERE id = ${user.id} AND email = ${user.email} AND security_stamp = ${user.security_stamp}
          AND status = 'active' AND deletion_requested_at IS NULL
      )
    RETURNING proof = ${proof} AS valid
  `.execute(c.get("db"));
  return Boolean(verified.rows[0]?.valid);
}

export async function verifyAccountActionSecret(
  c: Context<HonoEnv>,
  verification: { masterPasswordHash?: string; otp?: string },
) {
  const user = c.get("user");
  if (verification.masterPasswordHash)
    return verifyPassword(
      verification.masterPasswordHash,
      user.master_password_hash,
      user.email,
    );
  return verification.otp
    ? consumeAccountActionCode(c, verification.otp)
    : false;
}
