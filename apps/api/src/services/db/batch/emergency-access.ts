import {
  type Expression,
  type Kysely,
  type SelectQueryBuilder,
  sql,
} from "kysely";
import type { DB } from "../../../types/db";

export function emergencyGrantRevisions(
  db: Kysely<DB>,
  participants: Expression<{ grantor_id: string; grantee_id: string }>,
  timestamp: number,
) {
  return sql`
    WITH affected AS ${participants}
    INSERT INTO user_revisions (user_id, revision_date)
    SELECT grantor_id, ${timestamp} FROM affected
    UNION
    SELECT grantee_id, ${timestamp} FROM affected WHERE true
    ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
      user_revisions.revision_date + 1, excluded.revision_date
    )
  `.compile(db);
}

export function deletedEmergencyAccessQueries(
  db: Kysely<DB>,
  deletedAccounts: SelectQueryBuilder<DB, "users", { id: string }>,
  timestamp: number,
  deletingNow = false,
) {
  const deletedIdentities = deletedAccounts
    .select(["deleted_email", "deletion_requested_at"])
    .as("deleted");
  const grants = db
    .selectFrom("emergency_access")
    .where((eb) =>
      eb.or([
        eb("grantor_id", "in", deletedAccounts),
        eb("grantee_id", "in", deletedAccounts),
      ]),
    );
  const invitations = db
    .selectFrom("emergency_access_invitations")
    .where((eb) =>
      eb.or([
        eb("grantor_id", "in", deletedAccounts),
        eb("recipient_id", "in", deletedAccounts),
        eb.and([
          eb("recipient_id", "is", null),
          eb.exists(
            eb
              .selectFrom(deletedIdentities)
              .select("deleted.id")
              .whereRef(
                "deleted.deleted_email",
                "=",
                "emergency_access_invitations.email",
              )
              // Legacy tombstones cannot order deletion and a fresh invite
              // created in the same second. Those invitations may still be valid.
              .whereRef(
                "deleted.deletion_requested_at",
                deletingNow ? ">=" : ">",
                "emergency_access_invitations.created_at",
              ),
          ),
        ]),
      ]),
    );
  return [
    emergencyGrantRevisions(
      db,
      grants
        .select(["grantor_id", "grantee_id"])
        .union(
          invitations.select([
            "grantor_id",
            sql<string>`COALESCE(recipient_id, grantor_id)`.as("grantee_id"),
          ]),
        ),
      timestamp,
    ),
    db.deleteFrom("emergency_access").where("id", "in", grants.select("id")),
    db
      .deleteFrom("emergency_access_invitations")
      .where("id", "in", invitations.select("id")),
  ] as const;
}
