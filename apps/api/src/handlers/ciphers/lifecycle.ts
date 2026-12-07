import { sql } from "kysely";
import { LIMITS } from "../../config";
import { factory } from "../../http/factory";
import {
  auditEventInsertQuery,
  auditRequestMetadata,
} from "../../services/audit";
import { sessionIdentityQuery } from "../../services/auth";
import {
  cipherWriteGuard,
  conditionalCipherRevisionQuery,
} from "../../services/ciphers/access";
import { errorResponse } from "../../utils/response";
import { now } from "../../utils/time";
import { loadCipherResponse } from "./response";
import { updateCipherViews } from "./view-state";

// Delete and restore operations use compare-and-swap guards to reject concurrent changes.
// PUT /api/ciphers/:id/delete
export const deleteCipher = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const cipher = c.get("cipher");
  if (cipher.deleted_at !== null) return new Response(null, { status: 200 });
  const deletionTimestamp = now();
  const revisionTimestamp = Math.max(deletionTimestamp, cipher.updated_at + 1);
  const mutationToken = crypto.randomUUID();
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const [deleted, , , checkedSession] = await c.get("dbDialect").batch([
    db
      .updateTable("ciphers")
      .set({
        deleted_at: deletionTimestamp,
        purge_after: deletionTimestamp + LIMITS.cipher.trashRetentionSeconds,
        updated_at: revisionTimestamp,
        mutation_token: mutationToken,
      })
      .where("id", "=", cipher.id)
      .where("deleted_at", "is", null)
      .where(({ exists }) => exists(session))
      .where(
        c.get("organizationCipherAdminGuard") ??
          cipherWriteGuard(db, c.get("user"), cipher),
      )
      .where(sql<boolean>`mutation_token IS ${cipher.mutation_token}`),
    conditionalCipherRevisionQuery(
      db,
      cipher.id,
      mutationToken,
      revisionTimestamp,
    ),
    auditEventInsertQuery(
      db,
      {
        actorUserId: c.get("user").id,
        action: "cipher.delete",
        category: "vault",
        targetType: "cipher",
        targetId: cipher.id,
        metadata: auditRequestMetadata(c.req.raw),
      },
      sql<boolean>`EXISTS (
				SELECT 1 FROM ciphers
				WHERE id = ${cipher.id} AND mutation_token = ${mutationToken}
			)`,
      deletionTimestamp,
    ),
    session,
  ]);
  if (!checkedSession.rows.length)
    return errorResponse("Invalid or expired session", 401);
  if (deleted.numAffectedRows !== 1n)
    return errorResponse("Cipher changed during deletion", 409);
  return new Response(null, { status: 200 });
});

// PUT /api/ciphers/:id/delete (soft delete)
export const putDeleteCipher = deleteCipher;

// DELETE /api/ciphers/:id (hard delete)
export const hardDeleteCipher = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const cipher = c.get("cipher");
  const cipherId = cipher.id;
  const deletionTimestamp = now();
  const revisionTimestamp = Math.max(deletionTimestamp, cipher.updated_at + 1);
  const mutationToken = crypto.randomUUID();
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const [deleted, , , checkedSession] = await c.get("dbDialect").batch([
    db
      .updateTable("ciphers")
      .set({
        deleted_at: deletionTimestamp,
        purge_after: deletionTimestamp,
        updated_at: revisionTimestamp,
        mutation_token: mutationToken,
      })
      .where("id", "=", cipherId)
      .where(({ exists }) => exists(session))
      .where(
        c.get("organizationCipherAdminGuard") ??
          cipherWriteGuard(db, c.get("user"), cipher),
      )
      .where(sql<boolean>`mutation_token IS ${cipher.mutation_token}`),
    conditionalCipherRevisionQuery(
      db,
      cipherId,
      mutationToken,
      revisionTimestamp,
    ),
    auditEventInsertQuery(
      db,
      {
        actorUserId: c.get("user").id,
        action: "cipher.delete.permanent",
        category: "vault",
        level: "warning",
        targetType: "cipher",
        targetId: cipherId,
        metadata: auditRequestMetadata(c.req.raw),
      },
      sql<boolean>`EXISTS (
				SELECT 1 FROM ciphers
				WHERE id = ${cipherId} AND mutation_token = ${mutationToken}
			)`,
      deletionTimestamp,
    ),
    session,
  ]);
  if (!checkedSession.rows.length)
    return errorResponse("Invalid or expired session", 401);
  if (deleted.numAffectedRows !== 1n)
    return errorResponse("Cipher changed during permanent deletion", 409);
  return new Response(null, { status: 200 });
});

// PUT /api/ciphers/:id/restore
export const restoreCipher = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const existing = c.get("cipher");
  const id = existing.id;
  const timestamp = now();
  const ts = Math.max(timestamp, existing.updated_at + 1);
  const mutationToken = crypto.randomUUID();
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const canWrite =
    c.get("organizationCipherAdminGuard") ??
    cipherWriteGuard(db, c.get("user"), existing);
  const [restored, , alreadyRestored, active] = await c.get("dbDialect").batch([
    db
      .updateTable("ciphers")
      .set({
        deleted_at: null,
        purge_after: null,
        updated_at: ts,
        mutation_token: mutationToken,
      })
      .where("id", "=", id)
      .where("deleted_at", "is not", null)
      .where("purge_token", "is", null)
      .where(({ eb, or }) =>
        or([eb("purge_after", "is", null), eb("purge_after", ">", timestamp)]),
      )
      .where(({ exists }) => exists(session))
      .where(canWrite)
      .where(sql<boolean>`mutation_token IS ${existing.mutation_token}`),
    conditionalCipherRevisionQuery(db, id, mutationToken, ts),
    db
      .selectFrom("ciphers")
      .select("id")
      .where("id", "=", id)
      .where("deleted_at", "is", null)
      .where("user_id", "is", existing.user_id)
      .where("org_id", "is", existing.org_id)
      .where(canWrite),
    session,
  ]);
  if (!active.rows.length)
    return errorResponse("Invalid or expired session", 401);
  if (restored.numAffectedRows !== 1n && !alreadyRestored.rows.length)
    return errorResponse("Cipher changed during restore", 409);
  const response = await loadCipherResponse(c, id);
  return response && response.deletedDate === null
    ? c.json(response)
    : errorResponse("Cipher changed after restore", 409);
});

function cipherArchiveOperation(archive: boolean) {
  return factory.createHandlers(async (c) => {
    const cipher = c.get("cipher");
    const timestamp = now();
    const changed = await updateCipherViews(
      c,
      [cipher.id],
      { archivedAt: archive ? timestamp : null },
      timestamp,
    );
    if (changed.status !== "updated")
      return errorResponse("Invalid or expired session", 401);
    if (!changed.ids.length)
      return errorResponse(
        archive ? "The item was not archived" : "The item was not unarchived",
        400,
      );
    const response = await loadCipherResponse(c, cipher.id);
    if (!response || (response.archivedDate !== null) !== archive)
      return errorResponse("Cipher changed while updating archive state", 409);
    return c.json({ ...response, object: "cipher" as const });
  });
}

export const archiveCipher = cipherArchiveOperation(true);
export const unarchiveCipher = cipherArchiveOperation(false);
