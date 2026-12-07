import { type Kysely, type Selectable, sql } from "kysely";
import type { DB, Sends } from "../../types/db";
import type { WorkerBindings } from "../../worker-bindings";
import { isDemoRuntime } from "../../demo/policy";
import { encodeBase64Url } from "../../utils/base64-url";
import { now } from "../../utils/time";
import { resolveEmailSettings, type TransactionalEmail } from "../email";
import { getSendById } from "../db/sends";
import { isSendAvailable, parseSendEmails } from "./presentation";

const CODE_LIFETIME_SECONDS = 300;
const RESEND_INTERVAL_SECONDS = 60;
const MAX_ATTEMPTS = 5;

type Send = Selectable<Sends>;

export async function sendEmailVerificationEnabled(
  db: Kysely<DB>,
  env: WorkerBindings,
) {
  return (
    !isDemoRuntime(env) &&
    Boolean((await resolveEmailSettings(db, env)).activeProvider)
  );
}

async function signFields(secret: string, fields: unknown[]): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(JSON.stringify(fields)),
  );
  return encodeBase64Url(new Uint8Array(signature));
}

export function sendAccessPolicy(send: Send, secret: string): Promise<string> {
  return signFields(secret, [
    "send-access-policy",
    send.id,
    send.auth_type,
    send.emails,
    send.password_hash,
  ]);
}

export async function matchesSendAccessPolicy(
  send: Send,
  secret: string,
  policy: string | undefined,
): Promise<boolean> {
  // Older bearer tokens do not carry a policy and cannot authorize email Sends.
  if (policy === undefined) return send.auth_type !== 0;
  return policy === (await sendAccessPolicy(send, secret));
}

export function isAllowedSendRecipient(send: Send, email: string): boolean {
  return (
    send.auth_type === 0 &&
    (parseSendEmails(send.emails)?.some(
      (value) => value.toLowerCase() === email,
    ) ??
      false)
  );
}

function generateCode(): string {
  const random = new Uint32Array(1);
  do {
    crypto.getRandomValues(random);
  } while (random[0] >= 4_294_000_000);
  return (random[0] % 1_000_000).toString().padStart(6, "0");
}

function codeProof(
  secret: string,
  policy: string,
  email: string,
  code: string,
) {
  return signFields(secret, ["send-recipient-code", policy, email, code]);
}

export async function prepareSendRecipientEmail(
  db: Kysely<DB>,
  sendId: string,
  email: string,
  secret: string,
): Promise<TransactionalEmail | null> {
  const send = await getSendById(db, sendId);
  if (!send || !isSendAvailable(send) || !isAllowedSendRecipient(send, email))
    return null;

  const code = generateCode();
  const policy = await sendAccessPolicy(send, secret);
  const timestamp = now();
  const data = {
    proof: await codeProof(secret, policy, email, code),
    expires_at: timestamp + CODE_LIFETIME_SECONDS,
    resend_at: timestamp + RESEND_INTERVAL_SECONDS,
    attempts: 0,
    used: 0,
  };
  const saved = await db
    .insertInto("send_recipient_codes")
    .values({ send_id: send.id, recipient: email, ...data })
    .onConflict((conflict) =>
      conflict
        .columns(["send_id", "recipient"])
        .doUpdateSet(data)
        .where("send_recipient_codes.resend_at", "<=", timestamp),
    )
    .returning("send_id")
    .executeTakeFirst();
  if (!saved) return null;
  const instruction = "Enter this code on the Send page within 5 minutes.";
  return {
    to: email,
    subject: "Your Edgewarden Send verification code",
    text: `${instruction}\n\n${code}`,
    html: `<p>${instruction}</p><p><strong>${code}</strong></p>`,
    tag: "send-recipient-code",
  };
}

export async function verifySendRecipientCode(
  db: Kysely<DB>,
  sendId: string,
  email: string,
  code: string,
  policy: string,
  secret: string,
): Promise<boolean> {
  if (!/^\d{6}$/.test(code)) return false;
  const proof = await codeProof(secret, policy, email, code);
  const result = await db
    .updateTable("send_recipient_codes")
    .set((eb) => ({
      attempts: eb("attempts", "+", 1),
      used: sql<number>`CASE WHEN proof = ${proof} THEN 1 ELSE 0 END`,
    }))
    .where("send_id", "=", sendId)
    .where("recipient", "=", email)
    .where("expires_at", ">", now())
    .where("used", "=", 0)
    .where("attempts", "<", MAX_ATTEMPTS)
    .returning("used")
    .executeTakeFirst();
  return result?.used === 1;
}
