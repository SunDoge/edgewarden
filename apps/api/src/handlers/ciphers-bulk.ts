import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import { LIMITS } from "../config";
import { factory } from "../http/factory";
import { BulkIdsSchema, MoveCiphersSchema } from "../schemas/ciphers";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { sessionIdentityQuery } from "../services/auth";
import { writableOrganizationCipherMembership } from "../services/ciphers/access";
import { textColumnInJson } from "../services/db/json-array";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";
import { loadCipherResponses } from "./ciphers/response";
import { updateCipherViews } from "./ciphers/view-state";

function bulkCipherLifecycle(operation: "trash" | "restore" | "delete") {
  return factory.createHandlers(
    vValidator("json", BulkIdsSchema),
    async (c) => {
      const { ids } = c.req.valid("json");
      const user = c.get("user");
      const db = c.get("db");
      const timestamp = now();
      const mutationToken = crypto.randomUUID();
      const restoring = operation === "restore";
      const session = sessionIdentityQuery(db, c.get("payload")).select("id");
      const membership = writableOrganizationCipherMembership(
        db,
        user,
        sql<string>`ciphers.org_id`,
        sql<string>`ciphers.id`,
      );
      const committed = db
        .selectFrom("ciphers")
        .select(["id", "user_id", "org_id"])
        .where(textColumnInJson("id", ids))
        .where("mutation_token", "=", mutationToken);
      const [changed, , , checkedSession] = await c.get("dbDialect").batch([
        db
          .updateTable("ciphers")
          .set({
            deleted_at: restoring ? null : timestamp,
            purge_after: restoring
              ? null
              : operation === "trash"
                ? timestamp + LIMITS.cipher.trashRetentionSeconds
                : timestamp,
            updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
            mutation_token: mutationToken,
          })
          .where(textColumnInJson("id", ids))
          .where(({ exists }) => exists(session))
          .where((eb) =>
            eb.or([eb("user_id", "=", user.id), eb.exists(membership)]),
          )
          .where((eb) =>
            eb.or([
              eb("purge_after", "is", null),
              eb("purge_after", ">", timestamp),
            ]),
          )
          .$if(operation === "trash", (query) =>
            query.where("deleted_at", "is", null),
          )
          .$if(restoring, (query) =>
            query
              .where("deleted_at", "is not", null)
              .where("purge_token", "is", null),
          )
          .returning(["id", "org_id"]),
        sql`
          INSERT INTO user_revisions (user_id, revision_date)
          SELECT changed.user_id, ${timestamp}
          FROM ${committed.as("changed")}
          WHERE changed.user_id IS NOT NULL
          UNION
          SELECT member.user_id, ${timestamp}
          FROM org_members member
          INNER JOIN ${committed.as("changed")} ON changed.org_id = member.org_id
          WHERE member.status = 'confirmed' AND member.user_id IS NOT NULL
          ON CONFLICT(user_id) DO UPDATE SET
            revision_date = MAX(user_revisions.revision_date + 1, excluded.revision_date)
        `.compile(db),
        auditEventInsertQuery(
          db,
          {
            actorUserId: user.id,
            action: restoring
              ? "cipher.restore.bulk"
              : operation === "trash"
                ? "cipher.delete.bulk"
                : "cipher.delete.permanent.bulk",
            category: "vault",
            level: operation === "delete" ? "warning" : "info",
            targetType: "cipher",
            metadata: auditRequestMetadata(c.req.raw),
          },
          sql<boolean>`EXISTS ${committed}`,
          timestamp,
        ),
        session,
      ]);
      if (!checkedSession.rows.length)
        return errorResponse("Invalid or expired session", 401);
      const organizations = new Set(
        changed.rows.flatMap(({ org_id }) => (org_id ? [org_id] : [])),
      );
      if (organizations.size)
        c.set("organizationVaultMutationIds", [...organizations]);
      if (!restoring) return c.body(null, 200);
      return c.json({
        data: await loadCipherResponses(
          c,
          changed.rows.map(({ id }) => id),
          "cipherMini",
        ),
        object: "list",
        continuationToken: null,
      });
    },
  );
}

export const deleteCiphers = bulkCipherLifecycle("trash");
export const hardDeleteCiphers = bulkCipherLifecycle("delete");
export const restoreCiphers = bulkCipherLifecycle("restore");

export const moveCiphers = factory.createHandlers(
  vValidator("json", MoveCiphersSchema),
  async (c) => {
    const { ids, folderId } = c.req.valid("json");
    const result = await updateCipherViews(c, ids, { folderId }, now());
    if (result.status === "missing-folder")
      return errorResponse("Folder not found", 404);
    if (result.status === "invalid-session")
      return errorResponse("Invalid or expired session", 401);
    return new Response(null, { status: 200 });
  },
);

function bulkArchiveOperation(archive: boolean) {
  return factory.createHandlers(
    vValidator("json", BulkIdsSchema),
    async (c) => {
      const { ids } = c.req.valid("json");
      const timestamp = now();
      const changed = await updateCipherViews(
        c,
        ids,
        {
          archivedAt: archive ? timestamp : null,
        },
        timestamp,
      );
      if (changed.status !== "updated")
        return errorResponse("Invalid or expired session", 401);
      return c.json({
        object: "list",
        continuationToken: null,
        data: await loadCipherResponses(c, changed.ids),
      });
    },
  );
}

export const archiveCiphers = bulkArchiveOperation(true);
export const unarchiveCiphers = bulkArchiveOperation(false);
