import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import { LIMITS } from "../config";
import { factory } from "../http/factory";
import {
  BulkIdsSchema,
  MoveCiphersSchema,
  RestoreCiphersSchema,
} from "../schemas/ciphers";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { sessionIdentityQuery } from "../services/auth";
import { writableOrganizationCipherMembership } from "../services/ciphers/access";
import { textColumnInJson } from "../services/db/json-array";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";
import { loadCipherResponses } from "./ciphers/response";
import { updateCipherViews } from "./ciphers/view-state";

function bulkCipherLifecycle(operation: "trash" | "restore" | "delete") {
  const restoring = operation === "restore";
  return factory.createHandlers(
    vValidator("json", restoring ? RestoreCiphersSchema : BulkIdsSchema),
    async (c) => {
      const { ids } = c.req.valid("json");
      const user = c.get("user");
      const db = c.get("db");
      const timestamp = now();
      const mutationToken = crypto.randomUUID();
      const session = sessionIdentityQuery(db, c.get("payload")).select("id");
      const membership = writableOrganizationCipherMembership(
        db,
        user,
        sql<string>`ciphers.org_id`,
        sql<string>`ciphers.id`,
      );
      const selectedIds = textColumnInJson("id", ids);
      const writable = sql<boolean>`(ciphers.user_id = ${user.id} OR EXISTS ${membership})`;
      const recoverable = sql<boolean>`(purge_after IS NULL OR purge_after > ${timestamp})`;
      const committed = db
        .selectFrom("ciphers")
        .select(["id", "user_id", "org_id"])
        .where(selectedIds)
        .where("mutation_token", "=", mutationToken);
      // Read the writable selection after the update, including prior restores.
      const restoredItems = db
        .selectFrom("ciphers")
        .select("id")
        .where(selectedIds)
        .where(writable)
        .where(recoverable)
        .where("deleted_at", "is", null)
        .where("purge_token", "is", null);
      const dialect = c.get("dbDialect");
      const [changed, , , checkedSession, restored] = await dialect.batch([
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
          .where(selectedIds)
          .where(({ exists }) => exists(session))
          .where(writable)
          .where(recoverable)
          .$if(operation === "trash", (query) =>
            query.where("deleted_at", "is", null),
          )
          .$if(restoring, (query) =>
            query
              .where("deleted_at", "is not", null)
              .where("purge_token", "is", null),
          )
          .returning("org_id"),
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
        ...(restoring && ids.length ? [restoredItems] : []),
      ]);
      if (!checkedSession.rows.length)
        return errorResponse("Invalid or expired session", 401);
      const organizations = new Set(
        changed.rows.flatMap(({ org_id }) => (org_id ? [org_id] : [])),
      );
      if (organizations.size)
        c.set("organizationVaultMutationIds", [...organizations]);
      if (!restoring) return c.body(null, 200);
      const responses = await loadCipherResponses(
        c,
        restored?.rows.map(({ id }) => id) ?? [],
        "cipherMini",
      );
      return c.json({
        // A collection grant may change between the write and presentation.
        data: responses.filter(({ edit }) => edit),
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
      if (!changed.ids.length)
        return errorResponse(
          archive ? "No items were archived" : "No items were unarchived",
          400,
        );
      return c.json({
        object: "list",
        continuationToken: null,
        data: await loadCipherResponses(c, changed.ids, "cipher", {
          includeTrash: true,
        }),
      });
    },
  );
}

export const archiveCiphers = bulkArchiveOperation(true);
export const unarchiveCiphers = bulkArchiveOperation(false);
