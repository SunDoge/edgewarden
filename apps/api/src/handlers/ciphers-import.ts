import { vValidator } from "@hono/valibot-validator";
import { type Insertable, sql } from "kysely";
import { LIMITS } from "../config";
import { factory } from "../http/factory";
import { redactedValidationHook } from "../middleware/validation";
import { CipherImportSchema } from "../schemas/ciphers";
import { sessionIdentityQuery } from "../services/auth";
import { matchesAccountEncryptionKey } from "../services/ciphers/encryption-context";
import { buildCipherData } from "../services/ciphers/presentation";
import {
  insertChunks,
  isRevisionGuardFailure,
  revisionQuery,
} from "../services/db/batch";
import type { Ciphers, Folders } from "../types/db";
import { errorResponse } from "../utils/response";
import { matchesAccountCiphertextFormat } from "../utils/user-decryption";
import { now } from "../utils/time";

export const importCiphers = factory.createHandlers(
  vValidator("json", CipherImportSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    const db = c.get("db");
    const returnCipherMap = c.req.query("returnCipherMap") === "1";
    const { folders, ciphers, folderRelationships } = c.req.valid("json");
    if (ciphers.some((cipher) => !matchesAccountEncryptionKey(cipher, user)))
      return errorResponse("Invalid key cipher", 422);

    if (folders.some(({ name }) => !matchesAccountCiphertextFormat(user, name)))
      return errorResponse("Invalid folder encryption format", 422);

    if (folders.length + ciphers.length > LIMITS.performance.importItemLimit) {
      return errorResponse(
        `Import exceeds maximum of ${LIMITS.performance.importItemLimit} items`,
        400,
      );
    }

    const timestamp = now();
    const folderIdMap = new Map<number, string>();
    const folderRows: Insertable<Folders>[] = [];
    const referencesExistingFolders =
      folders.some(({ id }) => id) || ciphers.some(({ folderId }) => folderId);
    const ownedFolderIds = new Set(
      (referencesExistingFolders
        ? await db
            .selectFrom("folders")
            .select("id")
            .where("user_id", "=", user.id)
            .execute()
        : []
      ).map(({ id }) => id),
    );

    for (let index = 0; index < folders.length; index++) {
      const existingFolderId = folders[index].id;
      if (existingFolderId && ownedFolderIds.has(existingFolderId)) {
        folderIdMap.set(index, existingFolderId);
        continue;
      }
      const folderId = crypto.randomUUID();
      folderIdMap.set(index, folderId);
      folderRows.push({
        id: folderId,
        user_id: user.id,
        name: folders[index].name,
        created_at: timestamp,
        updated_at: timestamp,
      });
    }

    const cipherFolderMap = new Map<number, string>();
    for (const relationship of folderRelationships) {
      const folderId = folderIdMap.get(relationship.value);
      if (folderId) cipherFolderMap.set(relationship.key, folderId);
    }

    const cipherMap: Array<{
      index: number;
      sourceId: string | null;
      id: string;
    }> = [];
    const cipherRows: Insertable<Ciphers>[] = [];
    for (let index = 0; index < ciphers.length; index++) {
      const cipher = ciphers[index];
      const folderId =
        cipherFolderMap.get(index) ||
        (cipher.folderId && ownedFolderIds.has(cipher.folderId)
          ? cipher.folderId
          : null);
      const sourceId = cipher.id ? String(cipher.id).trim() || null : null;
      const cipherId = crypto.randomUUID();
      const archivedAt = Date.parse(cipher.archivedDate ?? "");
      cipherRows.push({
        id: cipherId,
        user_id: user.id,
        org_id: null,
        type: cipher.type,
        folder_id: folderId,
        name: cipher.name,
        notes: cipher.notes ?? null,
        favorite: cipher.favorite ? 1 : 0,
        data: buildCipherData(cipher),
        fields: cipher.fields ? JSON.stringify(cipher.fields) : null,
        password_history: cipher.passwordHistory
          ? JSON.stringify(cipher.passwordHistory)
          : null,
        reprompt: cipher.reprompt ?? 0,
        key: cipher.key ?? null,
        created_at: timestamp,
        updated_at: timestamp,
        archived_at: Number.isFinite(archivedAt)
          ? Math.floor(archivedAt / 1000)
          : null,
      });
      cipherMap.push({ index, sourceId, id: cipherId });
    }

    try {
      const dialect = c.get("dbDialect");
      const session = sessionIdentityQuery(db, c.get("payload")).select("id");
      await dialect.batch([
        ...insertChunks(folderRows, (rows) =>
          db.insertInto("folders").values(rows),
        ),
        ...insertChunks(cipherRows, (rows) =>
          db.insertInto("ciphers").values(rows),
        ),
        revisionQuery(db, user.id, timestamp, sql<boolean>`EXISTS ${session}`),
      ]);
    } catch (error) {
      if (isRevisionGuardFailure(error))
        return errorResponse("Account session changed during import", 409);
      // The composite foreign key verifies folder ownership at commit time.
      if (
        error instanceof Error &&
        /FOREIGN KEY constraint failed/i.test(error.message) &&
        cipherRows.some(
          ({ folder_id }) => folder_id != null && ownedFolderIds.has(folder_id),
        )
      ) {
        return errorResponse("An import folder changed during import", 409);
      }
      throw error;
    }

    return returnCipherMap
      ? c.json({ object: "import-result", cipherMap })
      : new Response(null, { status: 200 });
  },
);
