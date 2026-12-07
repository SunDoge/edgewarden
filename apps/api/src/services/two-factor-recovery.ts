import type { Context } from "hono";
import { sql } from "kysely";
import type { HonoEnv } from "../env";
import { now } from "../utils/time";
import { serializeYubikeyConfig } from "../utils/yubico";
import { notifyRevokedAccountSessions } from "./account-logout";
import { auditEventInsertQuery, auditRequestMetadata } from "./audit";
import { unconsumedApprovedLoginRequestQuery } from "./db/auth-requests";
import {
  conditionalDeviceTrustTokenDeletionQuery,
  conditionalPendingAuthRequestDeletionQuery,
  conditionalRefreshTokenDeletionQuery,
  conditionalTwoFactorCredentialDeletionQuery,
  conditionalUserRevisionQuery,
} from "./db/batch";
import { scheduleTransactionalEmail } from "./email";

export function matchesTwoFactorRecoveryCode(supplied: string, stored: string) {
  const normalize = (value: string) =>
    value.replace(/[\s-]/g, "").toUpperCase();
  const left = normalize(supplied);
  const right = normalize(stored);
  let difference = left.length ^ right.length;
  for (let i = 0; i < right.length; i++)
    difference |= (left.charCodeAt(i) || 0) ^ right.charCodeAt(i);
  return difference === 0;
}

export async function completeTwoFactorRecovery(
  c: Context<HonoEnv>,
  user: {
    id: string;
    email: string;
    security_stamp: string;
    totp_recovery_code: string | null;
  },
  authRequestId?: string,
) {
  if (!user.totp_recovery_code) return null;
  const db = c.get("db");
  const timestamp = now();
  const stamp = crypto.randomUUID();
  const canRecover = authRequestId
    ? sql<boolean>`EXISTS ${unconsumedApprovedLoginRequestQuery(
        db,
        user.id,
        authRequestId,
        timestamp,
      ).select("id")}`
    : sql<boolean>`true`;
  const [updated] = await c.get("dbDialect").batch([
    db
      .updateTable("users")
      .set({
        totp_secret: null,
        two_factor_email: null,
        totp_recovery_code: null,
        yubikey_config: serializeYubikeyConfig({ keys: [], nfc: false }),
        security_stamp: stamp,
        updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
      })
      .where("id", "=", user.id)
      .where("security_stamp", "=", user.security_stamp)
      .where("totp_recovery_code", "=", user.totp_recovery_code)
      .where("status", "=", "active")
      .where("deletion_requested_at", "is", null)
      .where(canRecover),
    conditionalRefreshTokenDeletionQuery(db, user.id, stamp),
    conditionalDeviceTrustTokenDeletionQuery(db, user.id, stamp),
    conditionalPendingAuthRequestDeletionQuery(db, user.id, stamp),
    conditionalTwoFactorCredentialDeletionQuery(db, user.id, stamp),
    conditionalUserRevisionQuery(db, user.id, stamp, timestamp),
    auditEventInsertQuery(
      db,
      {
        actorUserId: user.id,
        action: "account.two_factor.recovered",
        category: "auth",
        level: "warning",
        targetType: "user",
        targetId: user.id,
        metadata: { ...auditRequestMetadata(c.req.raw), email: user.email },
      },
      sql<boolean>`EXISTS (
        SELECT 1 FROM users WHERE id = ${user.id} AND security_stamp = ${stamp}
      )`,
      timestamp,
    ),
  ]);
  if (updated.numAffectedRows !== 1n) return null;
  notifyRevokedAccountSessions(c, user.id, user.security_stamp);
  const summary =
    "Two-step login was turned off using your Edgewarden recovery code.";
  const nextStep =
    "If you did not do this, open your Edgewarden vault directly. Change your master password and set up two-step login again.";
  scheduleTransactionalEmail(c.executionCtx, c.env, () => ({
    to: user.email,
    subject: "Two-step login was turned off",
    text: `${summary}\n\n${nextStep}`,
    html: `<p>${summary}</p><p>${nextStep}</p>`,
    tag: "two-factor-recovered",
  }));
  return stamp;
}
