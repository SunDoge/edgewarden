import { type Kysely, type Selectable, sql } from "kysely";
import type { DB, Users } from "../types/db";
import { now } from "../utils/time";
import { generateSixDigitCode } from "../utils/otp-code";
import { type SessionIdentity, sessionIdentityQuery } from "./auth";
import { keyedCredentialHash } from "./credential-protection";

type EmailPurpose = "verify" | "change";
type EmailAccount = Pick<Selectable<Users>, "id" | "email" | "security_stamp">;
const MAX_ATTEMPTS = 5;
const RESEND_INTERVAL_SECONDS = 60;

export function accountEmailProof(
  secret: string,
  user: EmailAccount,
  purpose: EmailPurpose,
  recipient: string,
  token: string,
) {
  return keyedCredentialHash(secret, [
    "account-email",
    user.id,
    user.security_stamp,
    purpose,
    recipient,
    token,
  ]);
}

function generateEmailToken(purpose: EmailPurpose) {
  if (purpose === "verify") {
    return Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
  }
  return generateSixDigitCode();
}

export async function createAccountEmailChallenge(
  db: Kysely<DB>,
  secret: string,
  user: EmailAccount,
  session: SessionIdentity,
  purpose: EmailPurpose,
  recipient: string,
): Promise<string | null> {
  const timestamp = now();
  const token = generateEmailToken(purpose);
  const proof = await accountEmailProof(
    secret,
    user,
    purpose,
    recipient,
    token,
  );
  const expiresAt = timestamp + (purpose === "verify" ? 3600 : 900);
  const activeSession = sessionIdentityQuery(db, session).select("id");
  const result = await sql<{ user_id: string }>`
    INSERT INTO account_email_challenges
      (user_id, purpose, recipient, security_stamp, proof, expires_at, resend_at, attempts)
    SELECT id, ${purpose}, ${recipient}, security_stamp, ${proof}, ${expiresAt},
           ${timestamp + RESEND_INTERVAL_SECONDS}, 0
    FROM users
    WHERE id = ${user.id} AND email = ${user.email} AND EXISTS ${activeSession}
      AND (${purpose} <> 'verify' OR email_verified = 0)
    ON CONFLICT(user_id, purpose) DO UPDATE SET
      recipient = excluded.recipient,
      security_stamp = excluded.security_stamp,
      proof = excluded.proof,
      expires_at = excluded.expires_at,
      resend_at = excluded.resend_at,
      attempts = 0
    WHERE account_email_challenges.resend_at <= ${timestamp}
       OR account_email_challenges.security_stamp <> excluded.security_stamp
    RETURNING user_id
  `.execute(db);
  return result.rows.length ? token : null;
}

export function currentAccountEmailChallenge(
  db: Kysely<DB>,
  user: EmailAccount,
  purpose: EmailPurpose,
  recipient: string,
  timestamp: number,
) {
  return db
    .selectFrom("account_email_challenges")
    .select("proof")
    .where("user_id", "=", user.id)
    .where("purpose", "=", purpose)
    .where("recipient", "=", recipient)
    .where("security_stamp", "=", user.security_stamp)
    .where("expires_at", ">", timestamp)
    .where("attempts", "<", MAX_ATTEMPTS);
}

export async function recordFailedEmailChallenge(
  db: Kysely<DB>,
  user: EmailAccount,
  session: SessionIdentity,
  purpose: EmailPurpose,
  recipient: string,
  proof: string,
  timestamp: number,
) {
  const activeSession = sessionIdentityQuery(db, session).select("id");
  await db
    .updateTable("account_email_challenges")
    .set((eb) => ({ attempts: eb("attempts", "+", 1) }))
    .where("user_id", "=", user.id)
    .where("purpose", "=", purpose)
    .where("recipient", "=", recipient)
    .where("security_stamp", "=", user.security_stamp)
    .where("expires_at", ">", timestamp)
    .where("attempts", "<", MAX_ATTEMPTS)
    .where("proof", "!=", proof)
    .where(({ exists }) => exists(activeSession))
    .execute();
}
