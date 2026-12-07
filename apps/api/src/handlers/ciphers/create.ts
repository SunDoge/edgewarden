import type { CipherInput } from "@edgewarden/shared";
import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { sql } from "kysely";
import type { HonoEnv } from "../../env";
import { factory } from "../../http/factory";
import { redactedValidationHook } from "../../middleware/validation";
import { CipherCreateSchema, CipherSchema } from "../../schemas/ciphers";
import { sessionIdentityQuery } from "../../services/auth";
import {
  organizationCipherMembership,
  validateOrganizationCollections,
} from "../../services/ciphers/access";
import { matchesAccountEncryptionKey } from "../../services/ciphers/encryption-context";
import { buildCipherData } from "../../services/ciphers/presentation";
import {
  executeBatch,
  isRevisionGuardFailure,
  organizationRevisionQuery,
  revisionQuery,
} from "../../services/db/batch";
import * as ciphersDb from "../../services/db/ciphers";
import * as foldersDb from "../../services/db/folders";
import { errorResponse } from "../../utils/response";
import { now, optionalIsoToUnix } from "../../utils/time";
import { loadCipherResponse } from "./response";

// Creation validates organization and collection ownership before compiling the atomic write batch.
async function createCipherFromBody(
  c: Context<HonoEnv>,
  body: CipherInput,
  admin = false,
) {
  const user = c.get("user");
  const db = c.get("db");
  const id = crypto.randomUUID();
  const ts = now();
  const organizationId = body.organizationId ?? null;
  const archivedAt = optionalIsoToUnix(body.archivedDate) ?? null;
  if (admin && !organizationId)
    return errorResponse("Organization not found", 404);
  if (admin && body.encryptedFor && body.encryptedFor !== user.id)
    return errorResponse("Cipher was not encrypted for the current user", 400);
  const adminMembership =
    admin && organizationId
      ? organizationCipherMembership(db, user, organizationId, true).select(
          "member.id",
        )
      : null;
  if (adminMembership && !(await adminMembership.executeTakeFirst()))
    return errorResponse("Organization not found", 404);
  const adminGuard = adminMembership
    ? sql<boolean>`EXISTS ${adminMembership}`
    : undefined;
  if (!organizationId && !matchesAccountEncryptionKey(body, user))
    return errorResponse("Invalid key cipher", 422);
  const collectionIds = [...new Set(body.collectionIds ?? [])];
  if (!organizationId && collectionIds.length)
    return errorResponse("Personal ciphers cannot use collections", 400);
  if (
    !admin &&
    body.folderId &&
    !(await foldersDb.getFolderById(db, body.folderId, user.id))
  ) {
    return errorResponse("Folder not found", 400);
  }

  const access =
    organizationId && (!admin || collectionIds.length)
      ? await validateOrganizationCollections(
          db,
          user,
          organizationId,
          collectionIds,
        )
      : null;
  if (access && "error" in access && access.error)
    return errorResponse(
      access.error,
      access.error.includes("not found") ? 404 : 403,
    );
  const collectionGuard = access?.writeGuard;
  const createGuard =
    adminGuard && collectionGuard
      ? sql<boolean>`${adminGuard} AND ${collectionGuard}`
      : (adminGuard ?? collectionGuard);
  const values = {
    // Fail the insert if its organization access changes. D1 rolls back the
    // collection links and revision writes in the same batch.
    id: createGuard ? sql<string>`CASE WHEN ${createGuard} THEN ${id} END` : id,
    user_id: organizationId ? null : user.id,
    org_id: organizationId,
    type: body.type,
    folder_id: organizationId ? null : (body.folderId ?? null),
    name: body.name,
    notes: body.notes ?? null,
    favorite: organizationId ? 0 : body.favorite ? 1 : 0,
    archived_at: organizationId ? null : archivedAt,
    reprompt: body.reprompt ?? 0,
    key: body.key ?? null,
    data: buildCipherData(body),
    fields: body.fields ? JSON.stringify(body.fields) : null,
    password_history: body.passwordHistory
      ? JSON.stringify(body.passwordHistory)
      : null,
    created_at: ts,
    updated_at: ts,
  };
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const activeSession = sql<boolean>`EXISTS ${session}`;
  try {
    await executeBatch(c.get("dbDialect"), [
      db.insertInto("ciphers").values(values),
      ...(organizationId && !admin
        ? [
            db.insertInto("cipher_user_settings").values({
              cipher_id: id,
              user_id: user.id,
              folder_id: body.folderId ?? null,
              favorite: body.favorite ? 1 : 0,
              archived_at: archivedAt,
              updated_at: ts,
            }),
          ]
        : []),
      ...(organizationId
        ? collectionIds.map((collectionId) =>
            db.insertInto("cipher_collections").values({
              cipher_id: id,
              collection_id: collectionId,
              org_id: organizationId,
            }),
          )
        : []),
      organizationId
        ? organizationRevisionQuery(db, organizationId, ts, activeSession)
        : revisionQuery(db, user.id, ts, activeSession),
    ]);
  } catch (error) {
    if (isRevisionGuardFailure(error))
      return errorResponse("Invalid or expired session", 401);
    if (
      createGuard &&
      error instanceof Error &&
      error.message.includes("NOT NULL constraint failed: ciphers.id")
    )
      return errorResponse("Organization access changed while creating", 409);
    throw error;
  }
  if (adminGuard) c.set("organizationCipherAdminGuard", adminGuard);

  const created = await ciphersDb.getCipherById(db, id, user.id);
  if (!created) {
    console.error(
      JSON.stringify({
        event: "cipher.create_readback_missing",
        cipherId: id,
        userId: user.id,
      }),
    );
    return errorResponse("Cipher could not be read after creation", 500);
  }
  const response = await loadCipherResponse(c, created.id);
  return response
    ? c.json(response)
    : errorResponse("Cipher access changed while creating", 409);
}

// POST /api/ciphers
export const createCipher = factory.createHandlers(
  vValidator("json", CipherSchema, redactedValidationHook),
  (c) => createCipherFromBody(c, c.req.valid("json")),
);

// POST /api/ciphers/create supports native wrappers for both personal and org items.
function createCipherRoute(admin: boolean) {
  return factory.createHandlers(
    vValidator("json", CipherCreateSchema, redactedValidationHook),
    (c) => {
      const body = c.req.valid("json");
      return createCipherFromBody(
        c,
        "cipher" in body
          ? { ...body.cipher, collectionIds: body.collectionIds }
          : body,
        admin,
      );
    },
  );
}

export const createCipherInOrganization = createCipherRoute(false);
export const createCipherAdmin = createCipherRoute(true);
