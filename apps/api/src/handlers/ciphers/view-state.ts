import type { Context } from "hono";
import { sql } from "kysely";
import type { HonoEnv } from "../../env";
import { sessionIdentityQuery } from "../../services/auth";
import { visibleOrganizationCipherViewBulkUpsertQuery } from "../../services/ciphers/access";
import { isRevisionGuardFailure } from "../../services/db/batch";
import { textColumnInJson } from "../../services/db/json-array";

type CipherViewChange =
  | { folderId: string | null; archivedAt?: never }
  | { archivedAt: number | null; folderId?: never };

type CipherViewUpdate =
  | { status: "updated"; ids: string[] }
  | { status: "missing-folder" | "invalid-session" };

export async function updateCipherViews(
  c: Context<HonoEnv>,
  ids: string[],
  change: CipherViewChange,
  timestamp: number,
): Promise<CipherViewUpdate> {
  const userId = c.get("user").id;
  const db = c.get("db");
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const destination = change.folderId
    ? db
        .selectFrom("folders")
        .select("id")
        .where("id", "=", change.folderId)
        .where("user_id", "=", userId)
    : null;
  const destinationExists = destination
    ? sql<boolean>`EXISTS ${destination}`
    : sql<boolean>`true`;
  const mutationToken = crypto.randomUUID();
  const personal = db
    .updateTable("ciphers")
    .set({ mutation_token: mutationToken })
    .where(textColumnInJson("id", ids))
    .where("user_id", "=", userId);
  const personalUpdate =
    change.folderId !== undefined
      ? personal
          .set({ folder_id: change.folderId })
          .where(destinationExists)
          .where("purge_token", "is", null)
          .where(({ eb, or }) =>
            or([
              eb("purge_after", "is", null),
              eb("purge_after", ">", timestamp),
            ]),
          )
          .where(sql<boolean>`folder_id IS NOT ${change.folderId}`)
      : personal
          .where("deleted_at", "is", null)
          .set({
            archived_at: change.archivedAt,
            updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
          })
          .where(
            "archived_at",
            change.archivedAt === null ? "is not" : "is",
            null,
          );

  const result = await c
    .get("dbDialect")
    .batch([
      personalUpdate.returning("id"),
      visibleOrganizationCipherViewBulkUpsertQuery(db, {
        userId,
        cipherIds: ids,
        updatedAt: timestamp,
        destinationExists,
        ...change,
      }),
      // changes() reports the organization-view upsert immediately above.
      sql`
      INSERT INTO user_revisions (user_id, revision_date)
      SELECT ${userId}, CASE WHEN EXISTS ${session} THEN ${timestamp} ELSE NULL END
      WHERE changes() > 0 OR EXISTS (
        SELECT 1 FROM ciphers
        WHERE user_id = ${userId} AND mutation_token = ${mutationToken}
      )
      ON CONFLICT(user_id) DO UPDATE SET
        revision_date = MAX(user_revisions.revision_date + 1, excluded.revision_date)
      `.compile(db),
      ...(destination ? [destination] : []),
    ])
    .catch((error: unknown) => {
      if (isRevisionGuardFailure(error)) return null;
      throw error;
    });
  if (!result) return { status: "invalid-session" };
  const [personalChanges, organizationChanges, , checkedFolder] = result;
  if (destination && !checkedFolder?.rows.length)
    return { status: "missing-folder" };
  return {
    status: "updated",
    ids: [...personalChanges.rows, ...organizationChanges.rows].map(
      ({ id }) => id,
    ),
  };
}
