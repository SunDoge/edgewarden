import { type Kysely, sql } from "kysely";
import { createDatabase } from "../middleware/db";
import type { DB } from "../types/db";
import { now } from "../utils/time";
import {
  requireFreshDataOperationLease,
  withDataOperationLease,
} from "./backup/operation-lease";
import { type BlobGcResult, drainBlobGcQueue } from "./blob-gc";
import { createBlobStore } from "./blob-store";
import { AUTH_REQUEST_TTL_SECONDS } from "./db/auth-requests";
import { deletedEmergencyAccessQueries } from "./db/batch/emergency-access";
import { D1Dialect } from "./db/d1-dialect";
import {
  approveDueEmergencyAccess,
  notifyEmergencyAccessTimeouts,
  remindDueEmergencyAccess,
} from "./emergency-access-recovery";

const LOGIN_ATTEMPT_RETENTION_SECONDS = 24 * 60 * 60;
// Keep expired device challenges briefly so the resend endpoint can still find the device.
const LOGIN_EMAIL_CODE_RETENTION_SECONDS = 24 * 60 * 60;
const EXPIRATIONS_PER_RUN = 250;

export interface MaintenanceResult {
  refreshTokens: number;
  deviceTrustTokens: number;
  webauthnChallenges: number;
  attachmentDownloadTokens: number;
  attachmentUploads: number;
  authRequests: number;
  loginAttempts: number;
  loginEmailCodes: number;
  accountActionOtps: number;
  expiredInvites: number;
  emergencyAccessApprovals: number;
  emergencyAccessReminders: number;
  /** @deprecated Published vault records are retained and this is always zero. */
  purgedAttachments: 0;
  /** @deprecated Published vault records are retained and this is always zero. */
  purgedCiphers: 0;
  /** @deprecated Published vault records are retained and this is always zero. */
  purgedSends: 0;
  /** @deprecated Published vault records are retained and this is always zero. */
  purgedOrganizations: 0;
  /** @deprecated Published vault records are retained and this is always zero. */
  purgedUsers: 0;
  blobGc: BlobGcResult;
}

function affectedRows(result: {
  numDeletedRows?: bigint;
  numUpdatedRows?: bigint;
}) {
  return Number(result.numDeletedRows ?? result.numUpdatedRows ?? 0n);
}

async function advanceExpirationRevisions(
  db: Kysely<DB>,
  dialect: D1Dialect,
  timestamp: number,
) {
  const expiredTrash = db
    .selectFrom("ciphers")
    .select(["id", "user_id", "org_id"])
    .whereRef("purge_after", ">", "deleted_at")
    .where("purge_after", "<=", timestamp)
    .where("purge_token", "is", null)
    .orderBy("purge_after")
    .orderBy("id")
    .limit(EXPIRATIONS_PER_RUN);
  const deletedSends = db
    .selectFrom("sends")
    .select(["id", "user_id"])
    .where("deletion_date", "<=", timestamp)
    .where("deletion_synced_at", "is", null)
    .where("purge_token", "is", null)
    .orderBy("deletion_date")
    .orderBy("id")
    .limit(EXPIRATIONS_PER_RUN);

  // Advance every affected account once, then finalize the same bounded set.
  // Record completion without removing either kind of retained ciphertext.
  await dialect.batch([
    sql`
      WITH expired_trash AS ${expiredTrash}, deleted_sends AS ${deletedSends}, audience AS (
        SELECT user_id FROM expired_trash WHERE user_id IS NOT NULL
        UNION
        SELECT user_id FROM deleted_sends WHERE user_id IS NOT NULL
        UNION
        SELECT member.user_id
        FROM expired_trash cipher
        JOIN organizations org ON org.id = cipher.org_id
        JOIN org_members member ON member.org_id = org.id
        WHERE org.deletion_requested_at IS NULL
          AND member.status = 'confirmed'
          AND (member.access_all = 1 OR EXISTS (
            SELECT 1
            FROM cipher_collections link
            JOIN collection_members grant ON grant.collection_id = link.collection_id
            WHERE link.cipher_id = cipher.id AND grant.org_member_id = member.id
          ))
      )
      INSERT INTO user_revisions (user_id, revision_date)
      SELECT user.id, ${timestamp}
      FROM audience JOIN users user ON user.id = audience.user_id
      WHERE user.status = 'active' AND user.deletion_requested_at IS NULL
      ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
        user_revisions.revision_date + 1,
        excluded.revision_date
      )
    `.compile(db),
    db
      .updateTable("ciphers")
      .set(({ ref }) => ({
        purge_after: ref("deleted_at"),
        mutation_token: crypto.randomUUID(),
      }))
      .where("id", "in", expiredTrash.clearSelect().select("id")),
    db
      .updateTable("sends")
      .set({ deletion_synced_at: timestamp })
      .where("id", "in", deletedSends.clearSelect().select("id")),
  ]);
}

export async function runMaintenance(
  db: Kysely<DB>,
  env: CloudflareBindings,
  timestamp = now(),
  checkpoint?: () => Promise<void>,
): Promise<MaintenanceResult> {
  const blobStore = createBlobStore(env);
  if (!blobStore) throw new Error("Attachment storage is not configured");
  const refreshTokens = affectedRows(
    await db
      .deleteFrom("refresh_tokens")
      .where("expires_at", "<=", timestamp)
      .executeTakeFirst(),
  );
  const deviceTrustTokens = affectedRows(
    await db
      .deleteFrom("device_trust_tokens")
      .where("expires_at", "<=", timestamp)
      .executeTakeFirst(),
  );
  const expiredWebauthnChallenges = affectedRows(
    await db
      .deleteFrom("webauthn_challenges")
      .where("expires_at", "<=", timestamp)
      .executeTakeFirst(),
  );
  const usedWebauthnChallenges = affectedRows(
    await db
      .deleteFrom("webauthn_challenges")
      .where("used_at", "is not", null)
      .executeTakeFirst(),
  );
  const webauthnChallenges = expiredWebauthnChallenges + usedWebauthnChallenges;
  const attachmentDownloadTokens = affectedRows(
    await db
      .deleteFrom("attachment_download_tokens")
      .where("expires_at", "<=", timestamp)
      .executeTakeFirst(),
  );
  const attachmentUploads = affectedRows(
    await db
      .deleteFrom("attachment_uploads")
      .where("expires_at", "<=", timestamp)
      .executeTakeFirst(),
  );
  const authRequests = affectedRows(
    await db
      .deleteFrom("auth_requests")
      .where("creation_date", "<", timestamp - AUTH_REQUEST_TTL_SECONDS)
      .executeTakeFirst(),
  );
  const loginAttempts = affectedRows(
    await db
      .deleteFrom("login_attempts")
      .where("updated_at", "<=", timestamp - LOGIN_ATTEMPT_RETENTION_SECONDS)
      .executeTakeFirst(),
  );
  const loginEmailCodes = affectedRows(
    await db
      .deleteFrom("login_email_codes")
      .where("expires_at", "<=", timestamp - LOGIN_EMAIL_CODE_RETENTION_SECONDS)
      .executeTakeFirst(),
  );
  const accountActionOtps = affectedRows(
    await db
      .deleteFrom("account_action_otps")
      .where("expires_at", "<=", timestamp)
      .executeTakeFirst(),
  );
  const expiredInvites = affectedRows(
    await db
      .updateTable("invites")
      .set({ status: "expired", updated_at: timestamp })
      .where("status", "=", "active")
      .where("expires_at", "<=", timestamp)
      .executeTakeFirst(),
  );
  await checkpoint?.();
  const dialect = new D1Dialect(env.DB);
  await advanceExpirationRevisions(db, dialect, timestamp);
  const deletedAccounts = db
    .selectFrom("users")
    .select("id")
    .where("deletion_requested_at", "is not", null);
  await dialect.batch(
    deletedEmergencyAccessQueries(db, deletedAccounts, timestamp),
  );
  const approved = await approveDueEmergencyAccess(db, dialect, { timestamp });
  await notifyEmergencyAccessTimeouts(env, approved);
  const emergencyAccessReminders = await remindDueEmergencyAccess(
    db,
    env,
    timestamp,
  );
  // Vault records and their published blobs are deliberately retained after
  // logical deletion. This keeps the encrypted source material available for
  // audit and disaster recovery. The blob GC queue only contains unpublished,
  // replaced, or failed-restore objects that are not referenced by vault rows.
  const blobGc = await drainBlobGcQueue(db, blobStore, timestamp);
  return {
    refreshTokens,
    deviceTrustTokens,
    webauthnChallenges,
    attachmentDownloadTokens,
    attachmentUploads,
    authRequests,
    loginAttempts,
    loginEmailCodes,
    accountActionOtps,
    expiredInvites,
    emergencyAccessApprovals: approved.length,
    emergencyAccessReminders,
    purgedAttachments: 0,
    purgedCiphers: 0,
    purgedSends: 0,
    purgedOrganizations: 0,
    purgedUsers: 0,
    blobGc,
  };
}

export async function runScheduledMaintenance(
  env: CloudflareBindings,
): Promise<MaintenanceResult> {
  return withDataOperationLease(
    env.DB,
    "maintenance.scheduled",
    async (lease) => {
      const { db } = await createDatabase(env.DB);
      try {
        return await runMaintenance(db, env, now(), () =>
          requireFreshDataOperationLease(env.DB, lease),
        );
      } finally {
        await db.destroy();
      }
    },
  );
}
