import {
  type CipherBulkShareInput,
  isSealedCipherData,
} from "@edgewarden/shared";
import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import { factory } from "../../http/factory";
import { redactedValidationHook } from "../../middleware/validation";
import { CipherBulkShareSchema } from "../../schemas/ciphers";
import { sessionIdentityQuery } from "../../services/auth";
import {
  bulkCipherMutationClaimQuery,
  conditionalCipherRevisionQuery,
  organizationCipherViewStateQuery,
  validateOrganizationCollections,
} from "../../services/ciphers/access";
import { buildCipherData } from "../../services/ciphers/presentation";
import { textColumnInJson } from "../../services/db/json-array";
import { errorResponse } from "../../utils/response";
import { now, optionalIsoToUnix } from "../../utils/time";
import { loadCipherResponses } from "./response";
import { prepareCipherAttachmentMutations } from "../../services/ciphers/attachment-mutation";

export const shareCiphers = factory.createHandlers(
  vValidator("json", CipherBulkShareSchema, redactedValidationHook),
  async (c) => {
    const body: CipherBulkShareInput = c.req.valid("json");
    const firstRequest = body.ciphers.at(0);
    if (!firstRequest) throw new Error("Validated bulk share is empty");
    const organizationId = firstRequest.organizationId;
    const db = c.get("db");
    const user = c.get("user");
    const access = await validateOrganizationCollections(
      db,
      user,
      organizationId,
      body.collectionIds,
    );
    if ("error" in access && access.error)
      return errorResponse(
        access.error,
        access.error.includes("not found") ? 404 : 403,
      );

    const cipherIds = body.ciphers.map((cipher) => cipher.id);
    const existing = await db
      .selectFrom("ciphers")
      .selectAll()
      .where("user_id", "=", user.id)
      .where("org_id", "is", null)
      .where(textColumnInJson("id", cipherIds))
      .where("deleted_at", "is", null)
      .execute();
    if (existing.length !== cipherIds.length)
      return errorResponse("Trying to share ciphers that you do not own", 400);
    const existingById = new Map(existing.map((cipher) => [cipher.id, cipher]));
    const changes = [];
    for (const cipher of body.ciphers) {
      if (
        cipher.encryptedFor !== undefined &&
        cipher.encryptedFor !== null &&
        cipher.encryptedFor !== user.id
      )
        return errorResponse(
          "Cipher was not encrypted for the current user",
          400,
        );
      const current = existingById.get(cipher.id);
      if (!current) return errorResponse("Cipher not found", 409);
      if (
        isSealedCipherData(JSON.parse(current.data).data) &&
        !isSealedCipherData(cipher.data)
      )
        return errorResponse(
          "This item requires a client that supports sealed items.",
          422,
        );
      if (
        cipher.lastKnownRevisionDate &&
        Math.floor(Date.parse(cipher.lastKnownRevisionDate) / 1000) !==
          current.updated_at
      )
        return errorResponse(
          "Cipher has been modified since it was last retrieved",
          409,
        );
      changes.push({ cipher: current, body: cipher });
    }

    const firstCipher = existing.at(0);
    if (!firstCipher) return errorResponse("Cipher not found", 409);
    const timestamp = now();
    const mutationToken = crypto.randomUUID();
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const attachmentMutation = await prepareCipherAttachmentMutations(
      db,
      changes,
      mutationToken,
      true,
    );
    if ("error" in attachmentMutation)
      return errorResponse(attachmentMutation.error, 400);
    const committed = db
      .selectFrom("ciphers")
      .select("id")
      .where(textColumnInJson("id", cipherIds))
      .where("mutation_token", "=", mutationToken)
      .where("org_id", "=", organizationId);
    // Ownership transfer must be atomic across the selected items. The first
    // statement claims the complete personal snapshot or none of it.
    const [claimed, active] = await c.get("dbDialect").batch([
      bulkCipherMutationClaimQuery(db, existing, mutationToken, {
        userId: user.id,
      })
        .where(({ exists }) => exists(session))
        .where(access.writeGuard)
        .where(attachmentMutation.guard),
      session,
      ...attachmentMutation.queries,
      ...changes.flatMap(({ cipher: current, body: cipher }) => {
        const updatedAt = Math.max(timestamp, current.updated_at + 1);
        const archivedAt = optionalIsoToUnix(cipher.archivedDate);
        return [
          db
            .updateTable("ciphers")
            .set({
              user_id: null,
              org_id: organizationId,
              type: cipher.type,
              folder_id: null,
              name: cipher.name,
              notes: cipher.notes ?? null,
              favorite: 0,
              archived_at: null,
              reprompt: cipher.reprompt ?? 0,
              key: cipher.key ?? null,
              data: buildCipherData(cipher),
              fields: cipher.fields ? JSON.stringify(cipher.fields) : null,
              password_history: cipher.passwordHistory
                ? JSON.stringify(cipher.passwordHistory)
                : null,
              updated_at: updatedAt,
            })
            .where("id", "=", cipher.id)
            .where("user_id", "=", user.id)
            .where("mutation_token", "=", mutationToken),
          organizationCipherViewStateQuery(db, {
            cipherId: cipher.id,
            userId: user.id,
            folderId: cipher.folderId ?? null,
            favorite: cipher.favorite ? 1 : 0,
            archivedAt:
              archivedAt === undefined ? current.archived_at : archivedAt,
            updatedAt,
            committedMutationToken: mutationToken,
          }),
        ];
      }),
      db.deleteFrom("cipher_collections").where("cipher_id", "in", committed),
      sql`
        INSERT INTO cipher_collections (cipher_id, collection_id, org_id)
        SELECT cipher.id, collection.value, ${organizationId}
        FROM ${committed} cipher
        CROSS JOIN json_each(${JSON.stringify(access.collectionIds)}) collection
      `.compile(db),
      conditionalCipherRevisionQuery(
        db,
        firstCipher.id,
        mutationToken,
        timestamp,
      ),
    ]);
    if (!active.rows.length)
      return errorResponse("Invalid or expired session", 401);
    if (claimed.numAffectedRows !== BigInt(existing.length))
      return errorResponse("Ciphers changed during sharing", 409);
    c.set("organizationVaultMutation", organizationId);

    const responses = await loadCipherResponses(c, cipherIds, "cipherDetails");
    const byId = new Map(responses.map((response) => [response.id, response]));
    if (byId.size !== cipherIds.length)
      return errorResponse("Cipher changed while sharing", 409);
    return c.json({
      data: cipherIds.map((id) => byId.get(id)!),
      object: "list",
      continuationToken: null,
    });
  },
);
