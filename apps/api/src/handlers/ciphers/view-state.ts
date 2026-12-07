import type { Context } from "hono";
import { sql } from "kysely";
import type { HonoEnv } from "../../env";
import { visibleOrganizationCipherViewBulkUpsertQuery } from "../../services/ciphers/access";
import { textColumnInJson } from "../../services/db/json-array";

type CipherViewChange =
  | { folderId: string | null; archivedAt?: never }
  | { archivedAt: number | null; folderId?: never };

export async function updateCipherViews(
  c: Context<HonoEnv>,
  ids: string[],
  change: CipherViewChange,
  timestamp: number,
) {
  const userId = c.get("user").id;
  const db = c.get("db");
  const mutationToken = crypto.randomUUID();
  const personal = db
    .updateTable("ciphers")
    .set({ mutation_token: mutationToken })
    .where(textColumnInJson("id", ids))
    .where("user_id", "=", userId)
    .where("deleted_at", "is", null);
  const personalUpdate =
    change.folderId !== undefined
      ? personal
          .set({ folder_id: change.folderId })
          .where(sql<boolean>`folder_id IS NOT ${change.folderId}`)
      : personal
          .set({
            archived_at: change.archivedAt,
            updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
          })
          .where(
            "archived_at",
            change.archivedAt === null ? "is not" : "is",
            null,
          );

  const [personalChanges, organizationChanges] = await c
    .get("dbDialect")
    .batch([
      personalUpdate.returning("id"),
      visibleOrganizationCipherViewBulkUpsertQuery(db, {
        userId,
        cipherIds: ids,
        updatedAt: timestamp,
        ...change,
      }),
      // changes() reports the organization-view upsert immediately above.
      sql`
      INSERT INTO user_revisions (user_id, revision_date)
      SELECT ${userId}, ${timestamp}
      WHERE changes() > 0 OR EXISTS (
        SELECT 1 FROM ciphers
        WHERE user_id = ${userId} AND mutation_token = ${mutationToken}
      )
      ON CONFLICT(user_id) DO UPDATE SET
        revision_date = MAX(user_revisions.revision_date + 1, excluded.revision_date)
    `.compile(db),
    ]);
  return [...personalChanges.rows, ...organizationChanges.rows].map(
    ({ id }) => id,
  );
}
