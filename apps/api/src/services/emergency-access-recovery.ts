import { type Kysely, sql } from "kysely";
import { createDatabase } from "../middleware/db";
import type { DB } from "../types/db";
import { now } from "../utils/time";
import type { D1Dialect } from "./db/d1-dialect";
import { emergencyAccessEmail } from "./emergency-access-email";
import {
  resolveEmailSettings,
  type RuntimeEmailSettings,
  sendTransactionalEmail,
} from "./email";

export const EmergencyAccessStatus = {
  Invited: 0,
  Accepted: 1,
  Confirmed: 2,
  Initiated: 3,
  Approved: 4,
} as const;

const dueBatchSize = 24;
const day = 86400;
const deadline = sql<number>`recovery_initiated_at + wait_time_days * 86400`;
type RecoveryParties = { grantor_id: string; grantee_id: string };

export async function approveDueEmergencyAccess(
  db: Kysely<DB>,
  dialect: D1Dialect,
  options: { timestamp?: number; userId?: string; accessId?: string } = {},
) {
  const timestamp = options.timestamp ?? now();
  let due = db
    .selectFrom("emergency_access")
    .where("status", "=", EmergencyAccessStatus.Initiated)
    .where(deadline, "<=", timestamp)
    .where("key_encrypted", "is not", null);
  const { userId, accessId } = options;
  if (userId) {
    due = due.where((eb) =>
      eb.or([eb("grantor_id", "=", userId), eb("grantee_id", "=", userId)]),
    );
  }
  if (accessId) due = due.where("id", "=", accessId);
  const selected = due
    .select(["id", "grantor_id", "grantee_id"])
    .orderBy(deadline)
    .orderBy("id")
    .limit(dueBatchSize);
  // Advance both accounts and approve the same bounded set in a single D1
  // transaction, even when a page request and the scheduled job overlap.
  const [, approved] = await dialect.batch([
    sql`
      WITH due AS ${selected}
      INSERT INTO user_revisions (user_id, revision_date)
      SELECT grantor_id, ${timestamp} FROM due
      UNION
      SELECT grantee_id, ${timestamp} FROM due WHERE true
      ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
        user_revisions.revision_date + 1, excluded.revision_date
      )
    `.compile(db),
    db
      .updateTable("emergency_access")
      .set({
        status: EmergencyAccessStatus.Approved,
        updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
      })
      .where("id", "in", db.selectFrom(selected.as("due")).select("due.id"))
      .returning(["grantor_id", "grantee_id"]),
  ]);
  return approved.rows;
}

export async function notifyEmergencyAccessTimeouts(
  env: CloudflareBindings,
  approved: RecoveryParties[],
  requestUrl?: string,
) {
  if (!approved.length) return;
  const { db } = await createDatabase(env.DB);
  try {
    const settings = await resolveEmailSettings(db, env);
    if (!settings.activeProvider) return;
    await notifyRecoveryParties(
      db,
      env,
      settings,
      approved,
      "timed-out",
      requestUrl,
    );
  } catch {
    console.error(
      JSON.stringify({ event: "emergency_access.timeout_notification.failed" }),
    );
  } finally {
    await db.destroy();
  }
}

export async function remindDueEmergencyAccess(
  db: Kysely<DB>,
  env: CloudflareBindings,
  timestamp = now(),
): Promise<number> {
  const settings = await resolveEmailSettings(db, env);
  if (!settings.activeProvider) return 0;
  const due = db
    .selectFrom("emergency_access")
    .select("id")
    .where("status", "=", EmergencyAccessStatus.Initiated)
    .where(deadline, ">", timestamp)
    .where(deadline, "<=", timestamp + day)
    .where(
      sql<number>`COALESCE(recovery_reminded_at, recovery_initiated_at)`,
      "<=",
      timestamp - day,
    )
    .orderBy(deadline)
    .orderBy("id")
    .limit(dueBatchSize);
  // Claim the reminder without changing the grant's status or revision.
  const claimed = await db
    .updateTable("emergency_access")
    .set({ recovery_reminded_at: timestamp })
    .where("id", "in", due)
    .returning(["grantor_id", "grantee_id"])
    .execute();
  if (claimed.length) {
    try {
      await notifyRecoveryParties(db, env, settings, claimed, "reminder");
    } catch {
      console.error(
        JSON.stringify({
          event: "emergency_access.reminder_notification.failed",
        }),
      );
    }
  }
  return claimed.length;
}

async function notifyRecoveryParties(
  db: Kysely<DB>,
  env: CloudflareBindings,
  settings: RuntimeEmailSettings,
  recoveries: RecoveryParties[],
  grantorEvent: "timed-out" | "reminder",
  requestUrl?: string,
) {
  const ids = new Set(
    recoveries.flatMap(({ grantor_id, grantee_id }) => [
      grantor_id,
      grantee_id,
    ]),
  );
  const accounts = await db
    .selectFrom("users")
    .select(["id", "email", "name"])
    .where("id", "in", [...ids])
    .where("status", "=", "active")
    .where("deletion_requested_at", "is", null)
    .execute();
  const users = new Map(accounts.map((account) => [account.id, account]));
  for (const { grantor_id, grantee_id } of recoveries) {
    const grantor = users.get(grantor_id);
    const grantee = users.get(grantee_id);
    if (!grantor || !grantee) continue;
    const messages = [
      emergencyAccessEmail({
        event: grantorEvent,
        to: grantor.email,
        actorEmail: grantee.email,
        actorName: grantee.name,
        privacyMode: settings.privacyMode,
        requestUrl,
      }),
    ];
    if (grantorEvent === "timed-out") {
      messages.push(
        emergencyAccessEmail({
          event: "auto-approved",
          to: grantee.email,
          actorEmail: grantor.email,
          actorName: grantor.name,
          privacyMode: settings.privacyMode,
          requestUrl,
        }),
      );
    }
    for (const message of messages) {
      try {
        await sendTransactionalEmail(env, settings, message);
      } catch {
        console.error(
          JSON.stringify({ event: "email.failed", tag: message.tag }),
        );
      }
    }
  }
}
