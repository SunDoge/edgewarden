import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import { factory } from "../http/factory";
import {
  checkAccountRateLimit,
  checkIpRateLimit,
} from "../middleware/rate-limit";
import { redactedValidationHook } from "../middleware/validation";
import { VerifyPasswordSchema } from "../schemas/accounts";
import { notifyRevokedAccountSessions } from "../services/account-logout";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { verifyPassword } from "../services/auth";
import {
  conditionalDeviceTrustTokenDeletionQuery,
  conditionalPendingAuthRequestDeletionQuery,
  conditionalRefreshTokenDeletionQuery,
} from "../services/db/batch";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

export const deauthorizeSessions = factory.createHandlers(
  vValidator("json", VerifyPasswordSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    if (
      !(await checkIpRateLimit(c, "account-sessions")) ||
      !(await checkAccountRateLimit(c, user.email, "account-sessions"))
    )
      return errorResponse("Too many requests. Try again later.", 429);
    if (
      !(await verifyPassword(
        c.req.valid("json").masterPasswordHash,
        user.master_password_hash,
        user.email,
      ))
    )
      return errorResponse("Invalid password.", 400);

    const db = c.get("db");
    const timestamp = now();
    const stamp = crypto.randomUUID();
    const committed = sql<boolean>`EXISTS (
      SELECT 1 FROM users WHERE id = ${user.id} AND security_stamp = ${stamp}
    )`;
    const [changed] = await c.get("dbDialect").batch([
      db
        .updateTable("users")
        .set({ security_stamp: stamp, updated_at: timestamp })
        .where("id", "=", user.id)
        .where("security_stamp", "=", user.security_stamp)
        .where("status", "=", "active")
        .where("deletion_requested_at", "is", null),
      conditionalRefreshTokenDeletionQuery(db, user.id, stamp),
      conditionalDeviceTrustTokenDeletionQuery(db, user.id, stamp),
      conditionalPendingAuthRequestDeletionQuery(db, user.id, stamp),
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: "account.sessions.deauthorize",
          category: "auth",
          level: "warning",
          targetType: "user",
          targetId: user.id,
          metadata: auditRequestMetadata(c.req.raw),
        },
        committed,
        timestamp,
      ),
    ]);
    if (changed.numAffectedRows !== 1n)
      return errorResponse("Account security changed by another request", 409);

    notifyRevokedAccountSessions(c, user.id, user.security_stamp);
    return c.body(null, 200);
  },
);
