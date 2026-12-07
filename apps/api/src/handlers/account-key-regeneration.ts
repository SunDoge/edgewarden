import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import * as v from "valibot";
import { factory } from "../http/factory";
import { redactedValidationHook } from "../middleware/validation";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { invalidateUserCache } from "../services/auth";
import { conditionalUserRevisionQuery } from "../services/db/batch";
import { scheduleTransactionalEmail } from "../services/email";
import { emergencyAccessEmail } from "../services/emergency-access-email";
import {
  logPushRelayFailure,
  publishPushVaultChange,
} from "../services/push-relay";
import { publishAccountSettingsChange } from "../services/realtime";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

const RegenerationSchema = v.object({
  userPublicKey: v.pipe(
    v.string(),
    v.maxLength(32_768),
    v.regex(/^[A-Za-z0-9+/]+={0,2}$/),
  ),
  userKeyEncryptedUserPrivateKey: v.pipe(
    v.string(),
    v.maxLength(32_768),
    v.regex(/^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/),
  ),
});

export const regenerateAccountKeyPair = factory.createHandlers(
  vValidator("json", RegenerationSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    const { userPublicKey, userKeyEncryptedUserPrivateKey } =
      c.req.valid("json");
    if (
      user.security_state !== null ||
      user.security_version !== null ||
      user.signature_algorithm !== null
    )
      return errorResponse(
        "Key pair regeneration is only available for V1 accounts.",
        400,
      );
    if (
      user.public_key === userPublicKey &&
      user.private_key === userKeyEncryptedUserPrivateKey
    )
      return c.body(null, 204);

    const db = c.get("db");
    const timestamp = now();
    const rotationId = crypto.randomUUID();
    const isSoleOwner = sql<boolean>`EXISTS (
      SELECT 1 FROM org_members owned
      WHERE owned.user_id = ${user.id}
        AND owned.role = 'owner' AND owned.status = 'confirmed'
        AND NOT EXISTS (
          SELECT 1 FROM org_members other
          JOIN users account ON account.id = other.user_id
          WHERE other.org_id = owned.org_id AND other.user_id <> ${user.id}
            AND other.role = 'owner' AND other.status = 'confirmed'
            AND account.status = 'active' AND account.deletion_requested_at IS NULL
        )
    )`;
    const committed = sql<boolean>`EXISTS (
      SELECT 1 FROM users WHERE id = ${user.id} AND account_key_rotation_id = ${rotationId}
    )`;
    const [updated, pendingGrants] = await c.get("dbDialect").batch([
      db
        .updateTable("users")
        .set({
          public_key: userPublicKey,
          private_key: userKeyEncryptedUserPrivateKey,
          account_key_rotation_id: rotationId,
          updated_at: timestamp,
        })
        .where("id", "=", user.id)
        .where("status", "=", "active")
        .where("deletion_requested_at", "is", null)
        .where("security_stamp", "=", user.security_stamp)
        .where("account_key_rotation_id", "is", user.account_key_rotation_id)
        .where("public_key", "is", user.public_key)
        .where("private_key", "is", user.private_key)
        .where("security_state", "is", null)
        .where("security_version", "is", null)
        .where("signature_algorithm", "is", null)
        .where("verifying_key", "is", null)
        .where("signed_public_key", "is", null)
        .where("wrapped_signing_key", "is", null)
        .where(sql<boolean>`NOT ${isSoleOwner}`),
      db
        .updateTable("emergency_access")
        .set({
          status: 1,
          key_encrypted: null,
          recovery_initiated_at: null,
          updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
        })
        .where("grantee_id", "=", user.id)
        .where("status", ">=", 2)
        .where(committed)
        .returning("grantor_id"),
      db
        .updateTable("org_members")
        .set({
          status: "accepted",
          key: null,
          updated_at: timestamp,
          mutation_token: rotationId,
        })
        .where("user_id", "=", user.id)
        .where("status", "=", "confirmed")
        .where(committed),
      db
        .deleteFrom("org_members")
        .where("user_id", "=", user.id)
        .where("status", "=", "revoked")
        .where(committed),
      conditionalUserRevisionQuery(
        db,
        user.id,
        user.security_stamp,
        timestamp,
        rotationId,
      ),
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: "account.asymmetric_keys.regenerated",
          category: "auth",
          level: "warning",
          targetType: "user",
          targetId: user.id,
          metadata: auditRequestMetadata(c.req.raw),
        },
        committed,
        timestamp,
      ),
    ] as const);
    if (updated.numAffectedRows !== 1n) {
      const owner = await db
        .selectNoFrom(isSoleOwner.as("blocked"))
        .executeTakeFirstOrThrow();
      return errorResponse(
        owner.blocked
          ? "Add another organization owner, transfer ownership, or delete the organization before regenerating this key pair."
          : "Account keys changed. Sync and try again.",
        409,
      );
    }

    invalidateUserCache(user.id);
    c.executionCtx.waitUntil(
      Promise.all([
        publishAccountSettingsChange(c.env, user.id, timestamp),
        publishPushVaultChange(c.env, user.id, null, null, timestamp, {
          syncSettings: true,
        }).catch((error) =>
          logPushRelayFailure("push.key-regeneration.failed", error),
        ),
      ]),
    );
    const requestUrl = c.req.url;
    for (const grant of pendingGrants.rows) {
      scheduleTransactionalEmail(
        c.executionCtx,
        c.env,
        async (settings, mailDb) => {
          const grantor = await mailDb
            .selectFrom("users")
            .select("email")
            .where("id", "=", grant.grantor_id)
            .where("status", "=", "active")
            .where("deletion_requested_at", "is", null)
            .executeTakeFirst();
          if (!grantor) return null;
          return emergencyAccessEmail({
            event: "accepted",
            to: grantor.email,
            actorName: user.name,
            actorEmail: user.email,
            requestUrl,
            privacyMode: settings.privacyMode,
          });
        },
      );
    }
    return c.body(null, 204);
  },
);
