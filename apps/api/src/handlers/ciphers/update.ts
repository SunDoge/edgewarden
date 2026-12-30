import { type CipherInput, isSealedCipherData } from "@edgewarden/shared";
import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { type RawBuilder, sql } from "kysely";
import type { HonoEnv } from "../../env";
import { factory } from "../../http/factory";
import { redactedValidationHook } from "../../middleware/validation";
import { CipherSchema, CipherShareSchema } from "../../schemas/ciphers";
import { sessionIdentityQuery } from "../../services/auth";
import {
  cipherWriteGuard,
  conditionalCipherRevisionQuery,
  getCipherPermissions,
  getVisibleCipherCollectionIds,
  organizationCipherViewStateQuery,
  validateOrganizationCollections,
} from "../../services/ciphers/access";
import { matchesAccountEncryptionKey } from "../../services/ciphers/encryption-context";
import {
  buildCipherData,
  cipherToResponse,
} from "../../services/ciphers/presentation";
import * as attachmentsDb from "../../services/db/attachments";
import * as ciphersDb from "../../services/db/ciphers";
import type { EdgewardenBatchQuery } from "../../services/db/d1-dialect";
import * as foldersDb from "../../services/db/folders";
import { publishVaultChange } from "../../services/realtime";
import { errorResponse } from "../../utils/response";
import { now, optionalIsoToUnix, toIso } from "../../utils/time";
import { prepareCipherAttachmentMutations } from "../../services/ciphers/attachment-mutation";
import { loadCipherResponse } from "./response";

// Mutation tokens bind follow-up collection and revision statements to the exact cipher update that committed.
// GET /api/ciphers/:id
export const getCipher = factory.createHandlers(async (c) => {
  const cipher = c.get("cipher");
  const db = c.get("db");
  const collectionIds = await getVisibleCipherCollectionIds(
    db,
    cipher.id,
    c.get("orgMember"),
  );
  const permissions = await getCipherPermissions(
    db,
    cipher,
    c.get("orgMember"),
    collectionIds,
  );
  return c.json(
    cipherToResponse(
      cipher,
      await attachmentsDb.listByCipherIds(db, [cipher.id]),
      collectionIds,
      permissions,
    ),
  );
});

export const getCipherAdmin = factory.createHandlers(async (c) => {
  const response = await loadCipherResponse(
    c,
    c.get("cipher").id,
    undefined,
    "cipherMiniDetails",
  );
  return response ? c.json(response) : errorResponse("Not found", 404);
});

function updateConflict(c: Context<HonoEnv>, revisionDeltaSeconds?: number) {
  const cipher = c.get("cipher");
  console.warn(
    JSON.stringify({
      event: "cipher.update.conflict",
      requestId: c.req.header("cf-ray") ?? crypto.randomUUID(),
      scope: cipher.org_id ? "organization" : "personal",
      reason:
        revisionDeltaSeconds === undefined
          ? "write_guard"
          : "revision_mismatch",
      revisionDeltaSeconds,
    }),
  );
  // Re-send the current item revision only to the stale user's devices.
  // A null context includes the submitting extension if it missed the update.
  if (
    revisionDeltaSeconds !== undefined &&
    revisionDeltaSeconds > 0 &&
    !c.get("organizationCipherAdminGuard")
  ) {
    c.executionCtx.waitUntil(
      publishVaultChange(c.env, [c.get("user").id], cipher.updated_at, {
        resource: "cipher",
        id: cipher.id,
        action: "upsert",
        operation: "update",
        organizationId: cipher.org_id,
        resourceRevisionDate: toIso(cipher.updated_at),
        contextId: null,
      }),
    );
  }
  return errorResponse(
    "Cipher has been modified since it was last retrieved. Sync your vault and reopen the item before trying again.",
    409,
  );
}

// PUT /api/ciphers/:id
const updateCipherFromBody = async (c: Context<HonoEnv>, body: CipherInput) => {
  const user = c.get("user");
  const db = c.get("db");
  const cipher = c.get("cipher");
  const adminGuard = c.get("organizationCipherAdminGuard");
  if (adminGuard && body.encryptedFor && body.encryptedFor !== user.id)
    return errorResponse("Cipher was not encrypted for the current user", 400);
  const requestedOrganizationId = body.organizationId ?? null;
  const archivedAt = optionalIsoToUnix(body.archivedDate);
  if (
    isSealedCipherData(JSON.parse(cipher.data).data) &&
    !isSealedCipherData(body.data)
  )
    return errorResponse(
      "This item requires a client that supports sealed items.",
      422,
    );
  if (!requestedOrganizationId && !matchesAccountEncryptionKey(body, user))
    return errorResponse("Invalid key cipher", 422);
  const sharingPersonalCipher =
    cipher.org_id === null && requestedOrganizationId !== null;
  if (
    requestedOrganizationId !== (cipher.org_id ?? null) &&
    !sharingPersonalCipher
  )
    return errorResponse("Cipher ownership cannot be changed", 400);
  const collectionIds = [...new Set(body.collectionIds ?? [])];
  if (!requestedOrganizationId && collectionIds.length)
    return errorResponse("Personal ciphers cannot use collections", 400);
  if (
    !adminGuard &&
    body.folderId &&
    !(await foldersDb.getFolderById(db, body.folderId, user.id))
  ) {
    return errorResponse("Folder not found", 400);
  }
  let destinationGuard: RawBuilder<boolean> | undefined;
  if (sharingPersonalCipher) {
    const access = await validateOrganizationCollections(
      db,
      user,
      requestedOrganizationId,
      collectionIds,
    );
    if ("error" in access && access.error)
      return errorResponse(
        access.error,
        access.error.includes("not found") ? 404 : 403,
      );
    destinationGuard = access.writeGuard;
  }
  if (body.lastKnownRevisionDate) {
    const expectedRevision = Math.floor(
      Date.parse(body.lastKnownRevisionDate) / 1000,
    );
    if (expectedRevision !== cipher.updated_at) {
      return updateConflict(c, cipher.updated_at - expectedRevision);
    }
  }

  // Keep revisions monotonic even when two writes happen in the same second.
  const ts = Math.max(now(), cipher.updated_at + 1);
  const mutationToken = crypto.randomUUID();
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const attachmentMutation = await prepareCipherAttachmentMutations(
    db,
    [{ cipher, body }],
    mutationToken,
    sharingPersonalCipher,
  );
  if ("error" in attachmentMutation)
    return errorResponse(attachmentMutation.error, 400);
  const updateQuery = db
    .updateTable("ciphers")
    .set({
      user_id: sharingPersonalCipher ? null : cipher.user_id,
      org_id: sharingPersonalCipher ? requestedOrganizationId : cipher.org_id,
      type: body.type,
      folder_id: requestedOrganizationId ? null : (body.folderId ?? null),
      name: body.name,
      notes: body.notes ?? null,
      favorite: requestedOrganizationId ? 0 : body.favorite ? 1 : 0,
      archived_at: requestedOrganizationId ? null : archivedAt,
      reprompt: body.reprompt ?? 0,
      key: body.key ?? null,
      data: buildCipherData(body),
      fields: body.fields ? JSON.stringify(body.fields) : null,
      password_history: body.passwordHistory
        ? JSON.stringify(body.passwordHistory)
        : null,
      updated_at: ts,
      mutation_token: mutationToken,
    })
    .where("id", "=", cipher.id)
    .where(({ exists }) => exists(session))
    .where(sql<boolean>`mutation_token IS ${cipher.mutation_token}`)
    .where(attachmentMutation.guard)
    .where(adminGuard ?? destinationGuard ?? cipherWriteGuard(db, user, cipher))
    .$if(Boolean(body.lastKnownRevisionDate), (query) =>
      query.where("updated_at", "=", cipher.updated_at),
    );
  const committedCipher = db
    .selectFrom("ciphers")
    .select("id")
    .where("id", "=", cipher.id)
    .where("mutation_token", "=", mutationToken);
  const followupQueries: EdgewardenBatchQuery[] = [
    ...attachmentMutation.queries,
    ...(requestedOrganizationId && !adminGuard
      ? [
          organizationCipherViewStateQuery(db, {
            cipherId: cipher.id,
            userId: user.id,
            folderId: body.folderId ?? null,
            favorite: body.favorite ? 1 : 0,
            archivedAt:
              sharingPersonalCipher && archivedAt === undefined
                ? cipher.archived_at
                : archivedAt,
            updatedAt: ts,
            committedMutationToken: mutationToken,
          }),
        ]
      : []),
    // Native item edits do not carry collection assignments. Only initial
    // sharing creates links here; dedicated collection endpoints change them.
    // Leaving links untouched also avoids overwriting concurrent assignments.
    ...(sharingPersonalCipher ? collectionIds : []).map((collectionId) =>
      db
        .insertInto("cipher_collections")
        .columns(["cipher_id", "collection_id", "org_id"])
        .expression(
          db
            .selectNoFrom([
              sql<string>`${cipher.id}`.as("cipher_id"),
              sql<string>`${collectionId}`.as("collection_id"),
              sql<string>`${requestedOrganizationId}`.as("org_id"),
            ])
            .where(({ exists }) => exists(committedCipher)),
        ),
    ),
    conditionalCipherRevisionQuery(db, cipher.id, mutationToken, ts),
  ];
  const [updateResult, active] = await c
    .get("dbDialect")
    .batch([updateQuery, session, ...followupQueries]);
  if (!active.rows.length)
    return errorResponse("Invalid or expired session", 401);
  if (updateResult.numAffectedRows === 0n) {
    return updateConflict(c);
  }
  const updated = await ciphersDb.getCipherById(db, cipher.id, user.id);
  if (!updated) {
    console.error(
      JSON.stringify({
        event: "cipher.update_readback_missing",
        cipherId: cipher.id,
        userId: user.id,
      }),
    );
    return errorResponse("Cipher changed while updating", 409);
  }
  const response = await loadCipherResponse(c, updated.id);
  return response
    ? c.json(response)
    : errorResponse("Cipher access changed while updating", 409);
};

export const updateCipher = factory.createHandlers(
  vValidator("json", CipherSchema, redactedValidationHook),
  async (c) => updateCipherFromBody(c, c.req.valid("json")),
);

// PUT /api/ciphers/:id/share
export const shareCipher = factory.createHandlers(
  vValidator("json", CipherShareSchema, redactedValidationHook),
  async (c) => {
    if (c.get("cipher").org_id !== null)
      return errorResponse("Cipher is already owned by an organization", 400);
    const body = c.req.valid("json");
    return updateCipherFromBody(c, {
      ...body.cipher,
      collectionIds: body.collectionIds,
    });
  },
);
