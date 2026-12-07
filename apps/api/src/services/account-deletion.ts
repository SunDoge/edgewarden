import type { D1Dialect } from "./db/d1-dialect";
import { type Kysely, sql } from "kysely";
import type { DB } from "../types/db";
import { now } from "../utils/time";
import { type AuditEventInput, auditEventInsertQuery } from "./audit";
import { deletedEmergencyAccessQueries } from "./db/batch/emergency-access";

export interface AccountDeletionResult {
  ciphers: number;
  sends: number;
  pushRegistrationIds: (string | null)[];
  previousSecurityStamp: string | null;
}

export const lastOrganizationOwnerMessage =
  "Add another organization owner, transfer ownership, or delete the organization before deleting this account.";

type AccountDeletionAuthorization = {
  email: string;
  securityStamp: string;
};

export async function deleteAccountData(
  db: Kysely<DB>,
  dialect: D1Dialect,
  userId: string,
  auditEvent?: AuditEventInput,
  authorization?: AccountDeletionAuthorization,
): Promise<AccountDeletionResult | null> {
  const timestamp = now();
  const deletionToken = crypto.randomUUID();
  const archivedIdentity = {
    deleted_email: sql<string>`email`,
    master_password_salt: sql<string>`COALESCE(master_password_salt, email)`,
    email: `deleted-${deletionToken}@deleted.invalid`,
  };
  const ownsDeletion = db
    .selectFrom("users")
    .select("id")
    .where("id", "=", userId)
    .where("security_stamp", "=", deletionToken)
    .where("deletion_requested_at", "=", timestamp);
  const claim = db
    .updateTable("users")
    .set({
      status: "banned",
      // Keep the encrypted records and original KDF identity, but release the
      // unique login address so a replacement account gets a fresh user id.
      ...archivedIdentity,
      deletion_requested_at: timestamp,
      security_stamp: deletionToken,
      updated_at: timestamp,
    })
    .where("id", "=", userId)
    .where("deletion_requested_at", "is", null)
    .where(({ not, exists, selectFrom }) =>
      not(
        exists(
          selectFrom("org_members as owned")
            .innerJoin("organizations as org", "org.id", "owned.org_id")
            .select("owned.id")
            .where("owned.user_id", "=", userId)
            .where("owned.role", "=", "owner")
            .where("owned.status", "=", "confirmed")
            .where("org.deletion_requested_at", "is", null)
            .where(({ not, exists, selectFrom }) =>
              not(
                exists(
                  selectFrom("org_members as other")
                    .innerJoin(
                      "users as account",
                      "account.id",
                      "other.user_id",
                    )
                    .select("other.id")
                    .whereRef("other.org_id", "=", "owned.org_id")
                    .where("other.user_id", "!=", userId)
                    .where("other.role", "=", "owner")
                    .where("other.status", "=", "confirmed")
                    .where("account.status", "=", "active")
                    .where("account.deletion_requested_at", "is", null),
                ),
              ),
            ),
        ),
      ),
    );
  const deleteDevices = db
    .deleteFrom("devices")
    .where("user_id", "=", userId)
    .returning("push_uuid");
  const [
    previous,
    deletedUser,
    deletedCiphers,
    deletedSends,
    ,
    ,
    deletedDevices,
  ] = await dialect.batch([
    db.selectFrom("users").select("security_stamp").where("id", "=", userId),
    authorization
      ? claim
          .where("email", "=", authorization.email)
          .where("security_stamp", "=", authorization.securityStamp)
          .where("status", "=", "active")
      : claim,
    db
      .updateTable("ciphers")
      .set({
        deleted_at: timestamp,
        purge_after: timestamp,
        updated_at: timestamp,
      })
      .where("user_id", "=", userId)
      .where(({ exists }) => exists(ownsDeletion)),
    db
      .updateTable("sends")
      .set({
        deletion_date: timestamp,
        deletion_synced_at: timestamp,
        updated_at: timestamp,
      })
      .where("user_id", "=", userId)
      .where(({ exists }) => exists(ownsDeletion)),
    db
      .deleteFrom("refresh_tokens")
      .where("user_id", "=", userId)
      .where(({ exists }) => exists(ownsDeletion)),
    db
      .deleteFrom("org_members")
      .where("user_id", "=", userId)
      .where(({ exists }) => exists(ownsDeletion)),
    deleteDevices.where(({ exists }) => exists(ownsDeletion)),
    ...deletedEmergencyAccessQueries(db, ownsDeletion, timestamp, true),
    ...(auditEvent
      ? [
          auditEventInsertQuery(
            db,
            auditEvent,
            sql<boolean>`EXISTS (
					SELECT 1 FROM users
					WHERE id = ${userId}
					  AND security_stamp = ${deletionToken}
					  AND deletion_requested_at = ${timestamp}
				)`,
            timestamp,
          ),
        ]
      : []),
  ]);
  if (deletedUser.numAffectedRows !== 1n) {
    if (authorization) return null;
    // A retained tombstone is already deleted, not an organization owner.
    // This also makes concurrent/retried administrative deletion idempotent.
    const deleted = await db
      .selectFrom("users")
      .select(["id", "deleted_email"])
      .where("id", "=", userId)
      .where("deletion_requested_at", "is not", null)
      .executeTakeFirst();
    if (deleted && deleted.deleted_email === null) {
      // The previous Worker can still delete an account between migration and
      // upload. Reconcile that tombstone without repeating the deletion event.
      await db
        .updateTable("users")
        .set(archivedIdentity)
        .where("id", "=", userId)
        .where("deletion_requested_at", "is not", null)
        .where("deleted_email", "is", null)
        .execute();
    }
    if (!deleted) return null;
    const staleDevices = await deleteDevices.execute();
    return {
      ciphers: 0,
      sends: 0,
      pushRegistrationIds: staleDevices.map(({ push_uuid }) => push_uuid),
      previousSecurityStamp: null,
    };
  }
  return {
    ciphers: Number(deletedCiphers.numAffectedRows ?? 0n),
    sends: Number(deletedSends.numAffectedRows ?? 0n),
    pushRegistrationIds: deletedDevices.rows.map(({ push_uuid }) => push_uuid),
    previousSecurityStamp: previous.rows[0]?.security_stamp ?? null,
  };
}
