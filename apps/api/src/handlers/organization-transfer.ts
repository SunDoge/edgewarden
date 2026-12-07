import {
  canManageOrganizationCollections,
  CipherImportSchema,
} from "@edgewarden/shared";
import { vValidator } from "@hono/valibot-validator";
import { type CompiledQuery, type Insertable, type Kysely, sql } from "kysely";
import * as v from "valibot";
import { LIMITS } from "../config";
import { factory } from "../http/factory";
import { redactedValidationHook } from "../middleware/validation";
import {
  buildCipherData,
  cipherToResponse,
} from "../services/ciphers/presentation";
import { insertChunks, organizationRevisionQuery } from "../services/db/batch";
import { textColumnInJson } from "../services/db/json-array";
import type {
  Ciphers,
  Collections,
  DB,
  Folders,
  CipherUserSettings,
} from "../types/db";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

const importNamedEntity = v.object({
  id: v.optional(v.nullable(v.string())),
  name: v.pipe(v.string(), v.minLength(1)),
});
const organizationImportSchema = v.object({
  ...CipherImportSchema.entries,
  folders: v.optional(v.array(importNamedEntity), []),
  collections: v.optional(
    v.array(
      v.object({
        ...importNamedEntity.entries,
        externalId: v.optional(v.nullable(v.string())),
      }),
    ),
    [],
  ),
  collectionRelationships: CipherImportSchema.entries.folderRelationships,
});
const organizationImportQuery = v.object({
  organizationId: v.pipe(v.string(), v.uuid()),
});

function readMembership(
  db: Kysely<DB>,
  organizationId: string,
  userId: string,
) {
  return db
    .selectFrom("org_members as member")
    .innerJoin("organizations as org", "org.id", "member.org_id")
    .select(["member.id", "member.role", "member.access_all"])
    .where("member.org_id", "=", organizationId)
    .where("member.user_id", "=", userId)
    .where("member.status", "=", "confirmed")
    .where("org.deletion_requested_at", "is", null);
}

export const exportOrganizationVault = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const organizationId = c.req.param("orgId");
  if (!organizationId) return errorResponse("Organization not found", 404);

  const authorized = readMembership(db, organizationId, c.get("user").id)
    .where("member.role", "in", ["owner", "admin"])
    .where("member.access_all", "=", 1);
  const [membership, collections, ciphers, links] = await c
    .get("dbDialect")
    .batch([
      authorized,
      db
        .selectFrom("collections")
        .select(["id", "name", "external_id as externalId"])
        .where("org_id", "=", organizationId)
        .where((eb) => eb.exists(authorized))
        .orderBy("id"),
      db
        .selectFrom("ciphers")
        .selectAll()
        .where("org_id", "=", organizationId)
        .where("deleted_at", "is", null)
        .where((eb) => eb.exists(authorized))
        .orderBy("id"),
      db
        .selectFrom("cipher_collections")
        .select(["cipher_id", "collection_id"])
        .where("org_id", "=", organizationId)
        .where((eb) => eb.exists(authorized))
        .orderBy("collection_id"),
    ]);
  if (!membership.rows.length)
    return errorResponse("Organization not found", 404);
  const linksByCipher = new Map<string, string[]>();
  for (const { cipher_id, collection_id } of links.rows) {
    const ids = linksByCipher.get(cipher_id) ?? [];
    ids.push(collection_id);
    linksByCipher.set(cipher_id, ids);
  }
  c.header("Cache-Control", "private, no-store");
  return c.json({
    object: "organizationExport",
    collections: collections.rows.map((collection) => ({
      ...collection,
      organizationId,
      object: "collection",
    })),
    ciphers: ciphers.rows.map((cipher) =>
      cipherToResponse(cipher, [], linksByCipher.get(cipher.id) ?? []),
    ),
  });
});

function importAuthorizationQuery(
  db: Kysely<DB>,
  args: {
    organizationId: string;
    userId: string;
    securityStamp: string;
    memberId: string;
    existingCollections: string[];
    existingFolders: string[];
    createsCollections: boolean;
    importsUnassignedItems: boolean;
    timestamp: number;
  },
): CompiledQuery {
  const collections = JSON.stringify(args.existingCollections);
  const folders = JSON.stringify(args.existingFolders);
  // Fail the entire D1 batch if membership, grants or owned folders changed
  // since validation. Using a NOT NULL revision column makes the guard part
  // of the same transaction as the inserts, including on D1 retries.
  return sql`
    INSERT INTO user_revisions (user_id, revision_date)
    SELECT ${args.userId}, CASE WHEN EXISTS (
      SELECT 1
      FROM org_members member
      INNER JOIN organizations org ON org.id = member.org_id
      INNER JOIN users actor ON actor.id = member.user_id
      WHERE member.id = ${args.memberId} AND member.user_id = ${args.userId}
        AND member.org_id = ${args.organizationId} AND member.status = 'confirmed'
        AND org.deletion_requested_at IS NULL
        AND actor.status = 'active' AND actor.deletion_requested_at IS NULL
        AND actor.security_stamp = ${args.securityStamp}
        AND (${!args.createsCollections} OR member.role IN ('owner', 'admin')
          OR (member.role = 'manager' AND member.access_all = 1))
        AND (${!args.importsUnassignedItems} OR member.access_all = 1)
        AND NOT EXISTS (
          SELECT 1 FROM json_each(${collections}) wanted
          WHERE NOT EXISTS (
            SELECT 1 FROM collections collection
            LEFT JOIN collection_members grant_row
              ON grant_row.collection_id = collection.id AND grant_row.org_member_id = member.id
            WHERE collection.org_id = org.id AND collection.id = wanted.value
              AND (member.access_all = 1 OR grant_row.read_only = 0)
          )
        )
        AND NOT EXISTS (
          SELECT 1 FROM json_each(${folders}) wanted
          WHERE NOT EXISTS (
            SELECT 1 FROM folders folder
            WHERE folder.user_id = actor.id AND folder.id = wanted.value
          )
        )
    ) THEN ${args.timestamp} ELSE NULL END
    WHERE true
    ON CONFLICT(user_id) DO UPDATE SET revision_date =
      MAX(user_revisions.revision_date + 1, excluded.revision_date)
  `.compile(db);
}

export const importOrganizationVault = factory.createHandlers(
  vValidator("query", organizationImportQuery),
  vValidator("json", organizationImportSchema, redactedValidationHook),
  async (c) => {
    const { organizationId } = c.req.valid("query");
    const {
      collections,
      ciphers,
      folders,
      collectionRelationships,
      folderRelationships,
    } = c.req.valid("json");
    const { id: userId, security_stamp: securityStamp } = c.get("user");
    const db = c.get("db");
    const timestamp = now();

    if (
      (!collections.length && !ciphers.length) ||
      collections.length + ciphers.length + folders.length >
        LIMITS.performance.importItemLimit
    ) {
      return errorResponse("Invalid import size", 400);
    }
    if (
      collectionRelationships.some(
        ({ key, value }) =>
          key >= ciphers.length || value >= collections.length,
      ) ||
      folderRelationships.some(
        ({ key, value }) => key >= ciphers.length || value >= folders.length,
      )
    ) {
      return errorResponse("Invalid import relationship", 400);
    }
    if (
      ciphers.some(
        (cipher) =>
          (cipher.organizationId != null &&
            cipher.organizationId !== organizationId) ||
          (cipher.encryptedFor != null && cipher.encryptedFor !== userId),
      )
    ) {
      return errorResponse("Cipher was encrypted for a different vault", 400);
    }

    const membership = await readMembership(
      db,
      organizationId,
      userId,
    ).executeTakeFirst();
    if (!membership) return errorResponse("Organization not found", 404);
    const [existing, ownedFolders] = await c.get("dbDialect").batch([
      db
        .selectFrom("collections as collection")
        .leftJoin("collection_members as access", (join) =>
          join
            .onRef("access.collection_id", "=", "collection.id")
            .on("access.org_member_id", "=", membership.id),
        )
        .select(["collection.id", "access.read_only"])
        .where("collection.org_id", "=", organizationId)
        .where(
          textColumnInJson(
            "collection.id",
            collections.flatMap(({ id }) => (id ? [id] : [])),
          ),
        ),
      db
        .selectFrom("folders")
        .select("id")
        .where("user_id", "=", userId)
        .where(
          textColumnInJson(
            "id",
            folders.flatMap(({ id }) => (id ? [id] : [])),
          ),
        ),
    ]);
    const access = new Map(existing.rows.map((row) => [row.id, row.read_only]));
    const ownedFolderIds = new Set(ownedFolders.rows.map(({ id }) => id));
    const collectionRows: Insertable<Collections>[] = [];
    const collectionIds = collections.map(({ id, name, externalId }) => {
      if (id && access.has(id)) return id;
      const newId = crypto.randomUUID();
      collectionRows.push({
        id: newId,
        org_id: organizationId,
        name,
        external_id: externalId ?? null,
        created_at: timestamp,
        updated_at: timestamp,
      });
      return newId;
    });
    const referencedCiphers = new Set(
      collectionRelationships.map(({ key }) => key),
    );
    const importsUnassignedItems = referencedCiphers.size !== ciphers.length;
    const accessAll = membership.access_all === 1;
    if (
      (collectionRows.length &&
        !canManageOrganizationCollections({
          role: membership.role,
          accessAll,
        })) ||
      (!accessAll &&
        (importsUnassignedItems ||
          [...access.values()].some((readOnly) => readOnly !== 0)))
    ) {
      return errorResponse(
        "Not enough privileges to import into this organization",
        403,
      );
    }

    const folderRows: Insertable<Folders>[] = [];
    const folderIds = folders.map(({ id, name }) => {
      if (id && ownedFolderIds.has(id)) return id;
      const newId = crypto.randomUUID();
      folderRows.push({
        id: newId,
        user_id: userId,
        name,
        created_at: timestamp,
        updated_at: timestamp,
      });
      return newId;
    });
    const cipherFolders = new Map(
      folderRelationships.map(({ key, value }) => [key, folderIds[value]]),
    );
    const viewRows: Insertable<CipherUserSettings>[] = [];
    const cipherRows: Insertable<Ciphers>[] = ciphers.map((cipher, index) => {
      const id = crypto.randomUUID();
      const folderId = cipherFolders.get(index) ?? null;
      const archivedAt =
        typeof cipher.archivedDate === "string"
          ? Date.parse(cipher.archivedDate)
          : NaN;
      if (folderId || cipher.favorite || Number.isFinite(archivedAt)) {
        viewRows.push({
          cipher_id: id,
          user_id: userId,
          folder_id: folderId,
          favorite: cipher.favorite ? 1 : 0,
          archived_at: Number.isFinite(archivedAt)
            ? Math.floor(archivedAt / 1000)
            : null,
          updated_at: timestamp,
        });
      }
      return {
        id,
        user_id: null,
        org_id: organizationId,
        type: cipher.type,
        folder_id: null,
        name: cipher.name,
        notes: cipher.notes ?? null,
        favorite: 0,
        data: buildCipherData(cipher),
        fields: cipher.fields ? JSON.stringify(cipher.fields) : null,
        password_history: cipher.passwordHistory
          ? JSON.stringify(cipher.passwordHistory)
          : null,
        reprompt: cipher.reprompt ?? 0,
        key: cipher.key ?? null,
        created_at: timestamp,
        updated_at: timestamp,
      };
    });
    const links = new Map(
      collectionRelationships.map(({ key, value }) => {
        const cipherId = cipherRows[key].id;
        const collectionId = collectionIds[value];
        return [
          `${cipherId}/${collectionId}`,
          {
            cipher_id: cipherId,
            collection_id: collectionId,
            org_id: organizationId,
          },
        ];
      }),
    );

    try {
      await c.get("dbDialect").batch([
        importAuthorizationQuery(db, {
          organizationId,
          userId,
          securityStamp,
          memberId: membership.id,
          existingCollections: [...access.keys()],
          existingFolders: [...ownedFolderIds],
          createsCollections: collectionRows.length > 0,
          importsUnassignedItems,
          timestamp,
        }),
        ...insertChunks(folderRows, (rows) =>
          db.insertInto("folders").values(rows),
        ),
        ...insertChunks(collectionRows, (rows) =>
          db.insertInto("collections").values(rows),
        ),
        ...insertChunks(
          collectionRows.map(({ id }) => ({
            collection_id: id,
            org_member_id: membership.id,
            org_id: organizationId,
            read_only: 0,
            hide_passwords: 0,
            manage: 1,
          })),
          (rows) => db.insertInto("collection_members").values(rows),
        ),
        ...insertChunks(cipherRows, (rows) =>
          db.insertInto("ciphers").values(rows),
        ),
        ...insertChunks([...links.values()], (rows) =>
          db.insertInto("cipher_collections").values(rows),
        ),
        ...insertChunks(viewRows, (rows) =>
          db.insertInto("cipher_user_settings").values(rows),
        ),
        organizationRevisionQuery(db, organizationId, timestamp),
      ]);
    } catch (error) {
      if (
        error instanceof Error &&
        /NOT NULL constraint failed: user_revisions\.revision_date/i.test(
          error.message,
        )
      ) {
        return errorResponse(
          "Organization or permissions changed during import",
          409,
        );
      }
      throw error;
    }
    c.set("organizationVaultMutation", organizationId);
    return new Response(null, { status: 200 });
  },
);
