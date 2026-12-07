import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import * as v from "valibot";
import { factory } from "../http/factory";
import {
  accountActionProof,
  consumeAccountActionCode,
} from "../services/account-action-verification";
import {
  resolveEmailSettings,
  sendTransactionalEmail,
} from "../services/email";
import { generateSixDigitCode } from "../utils/otp-code";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

const CODE_LIFETIME = 5 * 60;
const RESEND_DELAY = 60;
const otp = v.pipe(v.string(), v.regex(/^\d{6}$/));

export const requestAccountActionOtp = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const user = c.get("user");
  const settings = await resolveEmailSettings(db, c.env);
  if (!settings.activeProvider) {
    return errorResponse("Email verification is unavailable on this server");
  }

  const code = generateSixDigitCode();
  const proof = await accountActionProof(c.env.JWT_SECRET, user, code);
  const timestamp = now();
  const issued = await sql<{ user_id: string }>`
    INSERT INTO account_action_otps
      (user_id, security_stamp, proof, expires_at, resend_at, attempts)
    SELECT id, security_stamp, ${proof}, ${timestamp + CODE_LIFETIME}, ${timestamp + RESEND_DELAY}, 0
    FROM users
    WHERE id = ${user.id} AND email = ${user.email} AND security_stamp = ${user.security_stamp}
      AND status = 'active' AND deletion_requested_at IS NULL
    ON CONFLICT(user_id) DO UPDATE SET
      security_stamp = excluded.security_stamp,
      proof = excluded.proof,
      expires_at = excluded.expires_at,
      resend_at = excluded.resend_at,
      attempts = 0
    WHERE account_action_otps.resend_at <= ${timestamp}
      OR account_action_otps.security_stamp <> excluded.security_stamp
    RETURNING user_id
  `.execute(db);
  if (!issued.rows.length) {
    return errorResponse(
      "Wait before requesting another verification code",
      429,
    );
  }

  try {
    await sendTransactionalEmail(c.env, settings, {
      to: user.email,
      subject: "Your Edgewarden account verification code",
      text: `Your verification code is ${code}. It expires in 5 minutes. If you did not request this code, ignore this email.`,
      html: `<p>Your verification code is <strong>${code}</strong>. It expires in 5 minutes.</p><p>If you did not request this code, ignore this email.</p>`,
      tag: "account-action-otp",
    });
  } catch {
    await db
      .deleteFrom("account_action_otps")
      .where("user_id", "=", user.id)
      .where("proof", "=", proof)
      .where("resend_at", "=", timestamp + RESEND_DELAY)
      .execute();
    console.error(
      JSON.stringify({
        event: "email.failed",
        provider: settings.activeProvider,
        tag: "account-action-otp",
      }),
    );
    return errorResponse("Unable to send an account verification code", 502);
  }
  return c.body(null, 200);
});

export const verifyAccountActionOtp = factory.createHandlers(
  vValidator("json", v.union([v.object({ OTP: otp }), v.object({ otp })])),
  async (c) => {
    const body = c.req.valid("json");
    return (await consumeAccountActionCode(
      c,
      "OTP" in body ? body.OTP : body.otp,
    ))
      ? c.body(null, 200)
      : errorResponse("Invalid token");
  },
);
