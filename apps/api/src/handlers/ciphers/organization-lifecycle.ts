import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import * as v from "valibot";
import { LIMITS } from "../../config";
import { factory } from "../../http/factory";
import {
  auditEventInsertQuery,
  auditRequestMetadata,
} from "../../services/audit";
import { sessionIdentityQuery } from "../../services/auth";
import {
  bulkCipherMutationClaimQuery,
  conditionalCipherRevisionQuery,
  organizationCipherMembership,
} from "../../services/ciphers/access";
import { cipherToResponse } from "../../services/ciphers/presentation";
import { textColumnInJson } from "../../services/db/json-array";
import { errorResponse } from "../../utils/response";
import { now } from "../../utils/time";

function organizationCipherLifecycle(
  operation: "trash" | "restore" | "delete",
) {
  const restoring = operation === "restore";
  return factory.createHandlers(
    vValidator(
      "json",
      v.object({
        organizationId: v.pipe(v.string(), v.uuid()),
        ids: v.pipe(
          v.array(v.pipe(v.string(), v.uuid())),
          v.minLength(restoring ? 0 : 1),
        ),
      }),
    ),
    async (c) => {
      const { organizationId, ids } = c.req.valid("json");
      const uniqueIds = [...new Set(ids)];
      const db = c.get("db");
      const user = c.get("user");
      const timestamp = now();
      const session = sessionIdentityQuery(db, c.get("payload")).select("id");
      const dialect = c.get("dbDialect");
      const membership = organizationCipherMembership(
        db,
        user,
        organizationId,
        true,
      ).select("member.id");
      const [admin, selected, checkedSession] = await dialect.batch([
        membership,
        db
          .selectFrom("ciphers")
          .select(["id", "deleted_at", "mutation_token"])
          .where("org_id", "=", organizationId)
          .where(textColumnInJson("id", uniqueIds))
          .where(({ exists }) => exists(membership))
          .$if(restoring, (query) => query.where("purge_token", "is", null))
          .where((eb) =>
            eb.or([
              eb("purge_after", "is", null),
              eb("purge_after", ">", timestamp),
            ]),
          ),
        session,
      ]);
      if (!checkedSession.rows.length)
        return errorResponse("Invalid or expired session", 401);
      if (!admin.rows.length || selected.rows.length !== uniqueIds.length)
        return errorResponse("Organization or cipher not found", 404);

      // The organization restore endpoint applies to the whole selected set,
      // including items another device has already restored.
      const candidates =
        operation === "trash"
          ? selected.rows.filter((cipher) => cipher.deleted_at === null)
          : selected.rows;
      const first = candidates[0];
      if (!first) {
        return restoring
          ? c.json({ data: [], object: "list", continuationToken: null })
          : c.body(null, 200);
      }

      const mutationToken = crypto.randomUUID();
      const committed = db
        .selectFrom("ciphers")
        .select("id")
        .where("org_id", "=", organizationId)
        .where("mutation_token", "=", mutationToken);
      const [claimed, changed, attachments, , , active] = await dialect.batch([
        bulkCipherMutationClaimQuery(db, candidates, mutationToken, {
          organizationId,
        })
          .where(({ exists }) => exists(membership))
          .where(({ exists }) => exists(session))
          .$if(restoring, (query) => query.where("purge_token", "is", null)),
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
          })
          .where("org_id", "=", organizationId)
          .where("mutation_token", "=", mutationToken)
          .returningAll(),
        db
          .selectFrom("attachments")
          .selectAll()
          .where("deleted_at", "is", null)
          .where("cipher_id", "in", committed)
          .where(sql<boolean>`${restoring}`),
        conditionalCipherRevisionQuery(db, first.id, mutationToken, timestamp),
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
            targetType: "organization",
            targetId: organizationId,
            metadata: {
              ...auditRequestMetadata(c.req.raw),
              count: candidates.length,
            },
          },
          sql<boolean>`EXISTS ${committed}`,
          timestamp,
        ),
        session,
      ]);
      if (!active.rows.length)
        return errorResponse("Invalid or expired session", 401);
      if (claimed.numAffectedRows !== BigInt(candidates.length))
        return errorResponse("Cipher or organization access changed", 409);
      c.set("organizationVaultMutation", organizationId);
      if (!restoring) return c.body(null, 200);
      const attachmentsByCipher = Map.groupBy(
        attachments.rows,
        (row) => row.cipher_id,
      );
      return c.json({
        data: changed.rows.map((cipher) =>
          cipherToResponse(
            { ...cipher, folder_id: null, favorite: 0, archived_at: null },
            attachmentsByCipher.get(cipher.id),
            [],
            undefined,
            "cipherMini",
          ),
        ),
        object: "list",
        continuationToken: null,
      });
    },
  );
}

export const trashOrganizationCiphers = organizationCipherLifecycle("trash");
export const restoreOrganizationCiphers =
  organizationCipherLifecycle("restore");
export const deleteOrganizationCiphers = organizationCipherLifecycle("delete");
