import { type Expression, type Kysely, type Selectable, sql } from "kysely";
import { isDemoRuntime } from "../demo/policy";
import type { DB, LoginEmailCodes, Users } from "../types/db";
import { generateSixDigitCode } from "../utils/otp-code";
import { now } from "../utils/time";
import type { WorkerBindings } from "../worker-bindings";
import { keyedCredentialHash } from "./credential-protection";
import {
  loadStoredEmailSettings,
  resolveEmailSettings,
  scheduleTransactionalEmail,
} from "./email";

export type LoginEmailPurpose = LoginEmailCodes["purpose"];
type Account = Pick<Selectable<Users>, "id" | "email" | "security_stamp">;
export interface LoginEmailChallenge {
  purpose: LoginEmailPurpose;
  scope: string;
  recipient: string;
}

export async function newDeviceVerificationEnabled(
  db: Kysely<DB>,
  env: WorkerBindings,
) {
  return (
    !isDemoRuntime(env) &&
    (await loadStoredEmailSettings(db, env.DATA_ENCRYPTION_SECRET))
      .newDeviceVerification
  );
}

export function loginEmailCodeProof(
  secret: string,
  account: Account,
  challenge: LoginEmailChallenge,
  code: string,
) {
  return keyedCredentialHash(secret, [
    "login-email",
    account.id,
    account.security_stamp,
    challenge.purpose,
    challenge.scope,
    challenge.recipient,
    code,
  ]);
}

async function issueCode(
  db: Kysely<DB>,
  secret: string,
  account: Account,
  challenge: LoginEmailChallenge,
) {
  const { purpose, scope, recipient } = challenge;
  const code = generateSixDigitCode();
  const timestamp = now();
  const proof = await loginEmailCodeProof(secret, account, challenge, code);
  const inserted = await sql<{ user_id: string }>`
    INSERT INTO login_email_codes
      (user_id, purpose, scope, recipient, security_stamp, proof, expires_at, resend_at, attempts)
    SELECT id, ${purpose}, ${scope}, ${recipient}, security_stamp, ${proof}, ${timestamp + 300}, ${timestamp + 60}, 0
    FROM users
    WHERE id = ${account.id} AND email = ${account.email}
      AND security_stamp = ${account.security_stamp}
      AND status = 'active' AND deletion_requested_at IS NULL
      AND (${purpose} <> 'email-login' OR two_factor_email = ${recipient})
      AND (${purpose} <> 'new-device' OR (
        email = ${recipient} AND verify_devices = 1 AND (
          SELECT COUNT(*) FROM login_email_codes AS recent
          WHERE recent.user_id = users.id AND recent.purpose = 'new-device'
            AND recent.security_stamp = users.security_stamp AND recent.resend_at > ${timestamp}
        ) < 3
      ))
    ON CONFLICT(user_id, purpose, scope) DO UPDATE SET
      recipient = excluded.recipient, security_stamp = excluded.security_stamp,
      proof = excluded.proof, expires_at = excluded.expires_at, resend_at = excluded.resend_at, attempts = 0
    WHERE login_email_codes.resend_at <= ${timestamp}
       OR login_email_codes.security_stamp <> excluded.security_stamp
    RETURNING user_id
  `.execute(db);
  return inserted.rows.length ? code : null;
}

const subject: Record<LoginEmailPurpose, string> = {
  enroll: "Your Edgewarden two-step setup code",
  "email-login": "Your Edgewarden two-step sign-in code",
  "new-device": "Your Edgewarden new device verification code",
};

export async function queueLoginEmailCode(
  ctx: { waitUntil(promise: Promise<unknown>): void },
  db: Kysely<DB>,
  env: WorkerBindings,
  account: Account,
  challenge: LoginEmailChallenge,
) {
  if (
    isDemoRuntime(env) ||
    !(await resolveEmailSettings(db, env)).activeProvider
  )
    return false;
  const code = await issueCode(db, env.JWT_SECRET, account, challenge);
  if (!code) {
    // A retry for the same challenge can reuse a pending code. A different
    // device or enrollment address may still be subject to the cooldown.
    const pending = await db
      .selectFrom("login_email_codes")
      .select("scope")
      .where(loginEmailCodeMatch(account, challenge, now()))
      .executeTakeFirst();
    return Boolean(pending);
  }
  scheduleTransactionalEmail(ctx, env, () => ({
    to: challenge.recipient,
    subject: subject[challenge.purpose],
    text: `Your verification code is ${code}. It expires in 5 minutes. If you did not request this code, ignore this email.`,
    html: `<p>Your verification code is <strong>${code}</strong>. It expires in 5 minutes.</p><p>If you did not request this code, ignore this email.</p>`,
    tag: challenge.purpose,
  }));
  return true;
}

const MAX_ATTEMPTS = 5;

export function loginEmailCodeMatch(
  account: Account,
  challenge: LoginEmailChallenge,
  timestamp: number,
) {
  return sql<boolean>`
    user_id = ${account.id} AND purpose = ${challenge.purpose}
    AND scope = ${challenge.scope} AND recipient = ${challenge.recipient}
    AND security_stamp = ${account.security_stamp}
    AND expires_at > ${timestamp} AND attempts < ${MAX_ATTEMPTS}
  `;
}

export async function recordInvalidLoginEmailCode(
  db: Kysely<DB>,
  account: Account,
  challenge: LoginEmailChallenge,
  proof: string,
  timestamp: number,
  requires?: Expression<boolean>,
) {
  const attempt = db
    .updateTable("login_email_codes")
    .set((eb) => ({ attempts: eb("attempts", "+", 1) }))
    .where(loginEmailCodeMatch(account, challenge, timestamp))
    .where("proof", "!=", proof);
  await (requires ? attempt.where(requires) : attempt).execute();
}

export async function consumeLoginEmailCode(
  db: Kysely<DB>,
  secret: string,
  account: Account,
  challenge: LoginEmailChallenge,
  code: string,
) {
  const timestamp = now();
  const proof = await loginEmailCodeProof(secret, account, challenge, code);
  const result = await db
    .deleteFrom("login_email_codes")
    .where(loginEmailCodeMatch(account, challenge, timestamp))
    .where("proof", "=", proof)
    .executeTakeFirst();
  if (result.numDeletedRows === 1n) return true;
  await recordInvalidLoginEmailCode(db, account, challenge, proof, timestamp);
  return false;
}
