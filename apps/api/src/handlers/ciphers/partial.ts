import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import { factory } from "../../http/factory";
import { CipherPartialSchema } from "../../schemas/ciphers";
import { sessionIdentityQuery } from "../../services/auth";
import { visibleOrganizationCipherMembership } from "../../services/ciphers/access";
import { isRevisionGuardFailure } from "../../services/db/batch";
import { errorResponse } from "../../utils/response";
import { now } from "../../utils/time";
import { loadCipherResponse } from "./response";

export const updateCipherPartial = factory.createHandlers(
  vValidator("json", CipherPartialSchema),
  async (c) => {
    const body = c.req.valid("json");
    const cipher = c.get("cipher");
    const db = c.get("db");
    const user = c.get("user");
    const folderId = body.folderId ?? null;
    const folder = folderId
      ? db
          .selectFrom("folders")
          .select("id")
          .where("id", "=", folderId)
          .where("user_id", "=", user.id)
      : null;
    if (folder && !(await folder.executeTakeFirst()))
      return errorResponse("Folder not found", 400);

    const timestamp = now();
    const settings = { folder_id: folderId, favorite: body.favorite ? 1 : 0 };
    const folderAvailable = folder
      ? sql<boolean>`EXISTS ${folder}`
      : sql<boolean>`true`;
    const recoverable = sql<boolean>`(purge_after IS NULL OR purge_after > ${timestamp})`;
    // A read-only member can change their folder and favorite. The upsert
    // checks access again and leaves any concurrent archive change intact.
    const mutation = cipher.org_id
      ? db
          .insertInto("cipher_user_settings")
          .columns([
            "cipher_id",
            "user_id",
            "folder_id",
            "favorite",
            "updated_at",
          ])
          .expression(
            db
              .selectFrom("ciphers")
              .select("id")
              .select([
                sql<string>`${user.id}`.as("user_id"),
                sql<string | null>`${folderId}`.as("folder_id"),
                sql<number>`${settings.favorite}`.as("favorite"),
                sql<number>`${timestamp}`.as("updated_at"),
              ])
              .where("id", "=", cipher.id)
              .where("org_id", "=", cipher.org_id)
              .where(recoverable)
              .where(folderAvailable)
              .where(
                sql<boolean>`EXISTS ${visibleOrganizationCipherMembership(
                  db,
                  user,
                  cipher.org_id,
                  cipher.id,
                ).select("member.id")}`,
              ),
          )
          .onConflict((conflict) =>
            conflict.columns(["cipher_id", "user_id"]).doUpdateSet({
              ...settings,
              updated_at: timestamp,
            }),
          )
      : db
          .updateTable("ciphers")
          .set({ ...settings, mutation_token: crypto.randomUUID() })
          .where("id", "=", cipher.id)
          .where("user_id", "=", user.id)
          .where("org_id", "is", null)
          .where(recoverable)
          .where(folderAvailable)
          .where(sql<boolean>`mutation_token IS ${cipher.mutation_token}`);
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    try {
      const [updated] = await c.get("dbDialect").batch([
        mutation,
        // A partial update advances only the caller's sync revision.
        // changes() refers to the preceding view write in this batch.
        sql`
          INSERT INTO user_revisions (user_id, revision_date)
          SELECT ${user.id}, CASE WHEN EXISTS ${session} THEN ${timestamp} ELSE NULL END
          WHERE changes() > 0
          ON CONFLICT(user_id) DO UPDATE SET
            revision_date = MAX(user_revisions.revision_date + 1, excluded.revision_date)
        `.compile(db),
      ]);
      if (updated.numAffectedRows !== 1n)
        return errorResponse("Cipher changed during partial update", 409);
    } catch (error) {
      if (isRevisionGuardFailure(error))
        return errorResponse("Invalid or expired session", 401);
      throw error;
    }

    const response = await loadCipherResponse(c, cipher.id);
    return response
      ? c.json(response)
      : errorResponse("Cipher changed while updating", 409);
  },
);
