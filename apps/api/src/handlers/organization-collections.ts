import { vValidator } from "@hono/valibot-validator";
import {
  BulkCollectionAccessSchema,
  BulkDeleteCollectionsSchema,
  canManageOrganizationCollections,
  canManageOrganizationMembers,
} from "@edgewarden/shared";
import { type Kysely, type RawBuilder, type Selectable, sql } from "kysely";
import type { Context } from "hono";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import {
  CreateCollectionSchema,
  UpdateCollectionSchema,
} from "../schemas/organizations";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { confirmedOrganizationMemberships } from "../services/ciphers/access";
import { conditionalCollectionRevisionQuery } from "../services/db/batch";
import type { EdgewardenBatchQuery } from "../services/db/d1-dialect";
import { textColumnInJson } from "../services/db/json-array";
import type { Collections, DB, OrgMembers } from "../types/db";
import { errorResponse } from "../utils/response";
import { now, toIso } from "../utils/time";
import { canManageRole } from "./organization-members";

function collectionResponse(
  collection: {
    id: string;
    org_id: string;
    name: string;
    external_id?: string | null;
    created_at: number;
    updated_at: number;
  },
  readOnly = false,
  hidePasswords = false,
  manage = false,
) {
  return {
    id: collection.id,
    organizationId: collection.org_id,
    name: collection.name,
    externalId: collection.external_id ?? null,
    type: 0,
    defaultUserCollectionEmail: null,
    readOnly,
    hidePasswords,
    manage,
    creationDate: toIso(collection.created_at),
    revisionDate: toIso(collection.updated_at),
    object: "collectionDetails",
  };
}

interface CollectionGrant {
  id: string;
  readOnly: boolean;
  hidePasswords: boolean;
  manage: boolean;
}

type CollectionAccessError = { error: string; status: 403 | 404 };

function collectionGrants(db: Kysely<DB>, orgId: string) {
  return db
    .selectFrom("collection_members as grant")
    .innerJoin("org_members as member", "member.id", "grant.org_member_id")
    .where("grant.org_id", "=", orgId)
    .select([
      "grant.collection_id",
      "member.id",
      "member.status",
      "grant.read_only",
      "grant.hide_passwords",
      "grant.manage",
    ]);
}

function toCollectionGrant(row: {
  id: string;
  read_only: number;
  hide_passwords: number;
  manage: number;
}): CollectionGrant {
  return {
    id: row.id,
    readOnly: Boolean(row.read_only),
    hidePasswords: Boolean(row.hide_passwords),
    manage: Boolean(row.manage),
  };
}

function canManageCollections(actor: Selectable<OrgMembers>) {
  return canManageOrganizationCollections({
    role: actor.role,
    accessAll: Boolean(actor.access_all),
  });
}

function collectionAccessDetails(
  collection: Parameters<typeof collectionResponse>[0],
  actor: Selectable<OrgMembers>,
  grants: Awaited<ReturnType<ReturnType<typeof collectionGrants>["execute"]>>,
) {
  const direct = grants.find(({ id }) => id === actor.id);
  return {
    ...collectionResponse(
      collection,
      !actor.access_all && Boolean(direct?.read_only),
      !actor.access_all && Boolean(direct?.hide_passwords),
      canManageCollections(actor),
    ),
    assigned: Boolean(direct),
    unmanaged: !grants.some(
      (grant) => grant.status === "confirmed" && grant.manage === 1,
    ),
    users: grants.map(toCollectionGrant),
    groups: [],
    object: "collectionAccessDetails",
  };
}

function currentCollectionManager(
  db: Kysely<DB>,
  actor: Selectable<OrgMembers>,
) {
  return db
    .selectFrom("org_members as member")
    .innerJoin("organizations as org", "org.id", "member.org_id")
    .select("member.id")
    .where("member.id", "=", actor.id)
    .where("member.org_id", "=", actor.org_id)
    .where("member.role", "=", actor.role)
    .where("member.access_all", "=", actor.access_all)
    .where("member.status", "=", "confirmed")
    .where("org.deletion_requested_at", "is", null);
}

async function collectionGrantTargetGuard(
  db: Kysely<DB>,
  actor: Selectable<OrgMembers>,
  memberIds: string[],
): Promise<CollectionAccessError | { guard: RawBuilder<boolean> }> {
  // The CLI adds the creator's explicit grant by default. A member who
  // already has full collection access gains no new access by editing it.
  const otherTargets =
    actor.access_all === 1
      ? memberIds.filter((id) => id !== actor.id)
      : memberIds;
  if (
    !otherTargets.length &&
    actor.access_all === 1 &&
    canManageCollections(actor)
  )
    return { guard: sql<boolean>`true` };
  if (!canManageOrganizationMembers(actor.role))
    return {
      error: "Only owners and administrators can change collection access",
      status: 403,
    } as const;
  const targets = await db
    .selectFrom("org_members")
    .select(["id", "role"])
    .where("org_id", "=", actor.org_id)
    .where(textColumnInJson("id", otherTargets))
    .execute();
  if (targets.length !== otherTargets.length)
    return { error: "Collection member not found", status: 404 } as const;
  if (targets.some(({ role }) => !canManageRole(actor.role, role)))
    return {
      error:
        "Cannot change collection access for a member with an equal or higher role",
      status: 403,
    } as const;
  return {
    guard: sql<boolean>`NOT EXISTS (
      SELECT 1 FROM json_each(${JSON.stringify(targets)}) target
      WHERE NOT EXISTS (
        SELECT 1 FROM org_members member WHERE member.org_id = ${actor.org_id}
          AND member.id = json_extract(target.value, '$.id')
          AND member.role = json_extract(target.value, '$.role')
      )
    )`,
  };
}

async function planCollectionGrants(
  db: Kysely<DB>,
  actor: Selectable<OrgMembers>,
  collectionId: string,
  mutationToken: string,
  users: CollectionGrant[] | null | undefined,
): Promise<
  | CollectionAccessError
  | { guard: RawBuilder<boolean>; queries: EdgewardenBatchQuery[] }
> {
  const unchanged = { guard: sql<boolean>`true`, queries: [] };
  if (!users) return unchanged;
  const existing = await collectionGrants(db, actor.org_id)
    .where("grant.collection_id", "=", collectionId)
    .execute();
  const current = new Map(
    existing.map((row) => [row.id, toCollectionGrant(row)]),
  );
  const requested = new Map(users.map((user) => [user.id, user]));
  const changed = [...new Set([...current.keys(), ...requested.keys()])].filter(
    (id) => {
      const before = current.get(id);
      const after = requested.get(id);
      return (
        before?.readOnly !== after?.readOnly ||
        before?.hidePasswords !== after?.hidePasswords ||
        before?.manage !== after?.manage
      );
    },
  );
  if (!changed.length) return unchanged;
  const targets = await collectionGrantTargetGuard(db, actor, changed);
  if ("error" in targets) return targets;

  // Member-centric edits can write these grants without updating the collection
  // row. Check the entire ACL and target roles again inside the write batch.
  const guard = sql<boolean>`
    (SELECT COUNT(*) FROM collection_members WHERE collection_id = ${collectionId}) = ${existing.length}
    AND NOT EXISTS (
      SELECT 1 FROM json_each(${JSON.stringify(existing)}) previous
      WHERE NOT EXISTS (
        SELECT 1 FROM collection_members grant
        WHERE grant.collection_id = ${collectionId}
          AND grant.org_member_id = json_extract(previous.value, '$.id')
          AND grant.read_only = json_extract(previous.value, '$.read_only')
          AND grant.hide_passwords = json_extract(previous.value, '$.hide_passwords')
          AND grant.manage = json_extract(previous.value, '$.manage')
      )
    )
    AND ${targets.guard}
  `;
  const committed = db
    .selectFrom("collections")
    .select("id")
    .where("id", "=", collectionId)
    .where("mutation_token", "=", mutationToken);
  return {
    guard,
    queries: [
      db
        .deleteFrom("collection_members")
        .where("collection_id", "=", collectionId)
        .where(({ exists }) => exists(committed)),
      sql`
        INSERT INTO collection_members (collection_id, org_member_id, org_id, read_only, hide_passwords, manage)
        SELECT ${collectionId}, json_extract(entry.value, '$.id'), ${actor.org_id},
          json_extract(entry.value, '$.readOnly'), json_extract(entry.value, '$.hidePasswords'),
          json_extract(entry.value, '$.manage')
        FROM json_each(${JSON.stringify(users)}) entry
        WHERE EXISTS ${committed}
      `.compile(db),
    ],
  };
}

export const listCollections = factory.createHandlers(async (c) => {
  const member = c.get("orgMember");
  let query = c
    .get("db")
    .selectFrom("collections as collection")
    .leftJoin("collection_members as access", (join) =>
      join
        .onRef("access.collection_id", "=", "collection.id")
        .on("access.org_member_id", "=", member.id),
    )
    .select([
      "collection.id",
      "collection.org_id",
      "collection.name",
      "collection.external_id",
      "collection.created_at",
      "collection.updated_at",
      "access.read_only",
      "access.hide_passwords",
      "access.manage",
    ])
    .where("collection.org_id", "=", member.org_id);
  if (!member.access_all)
    query = query.where("access.org_member_id", "=", member.id);
  const rows = await query.execute();
  return c.json({
    data: rows.map((row) =>
      collectionResponse(
        row,
        Boolean(row.read_only),
        Boolean(row.hide_passwords),
        Boolean(row.manage),
      ),
    ),
    object: "list",
    continuationToken: null,
  });
});

export const listUserCollections = factory.createHandlers(async (c) => {
  const rows = await confirmedOrganizationMemberships(
    c.get("db"),
    c.get("user"),
  )
    .innerJoin(
      "collections as collection",
      "collection.org_id",
      "member.org_id",
    )
    .leftJoin("collection_members as access", (join) =>
      join
        .onRef("access.collection_id", "=", "collection.id")
        .onRef("access.org_member_id", "=", "member.id")
        .on("member.access_all", "=", 0),
    )
    .select([
      "collection.id",
      "collection.org_id",
      "collection.name",
      "collection.external_id",
      "collection.created_at",
      "collection.updated_at",
      "access.read_only",
      "access.hide_passwords",
      "access.manage",
    ])
    .where((eb) =>
      eb.or([
        eb("member.access_all", "=", 1),
        eb("access.org_member_id", "=", eb.ref("member.id")),
      ]),
    )
    .execute();
  return c.json({
    data: rows.map((row) =>
      collectionResponse(
        row,
        Boolean(row.read_only),
        Boolean(row.hide_passwords),
        Boolean(row.manage),
      ),
    ),
    object: "list",
    continuationToken: null,
  });
});

export const getCollection = factory.createHandlers(async (c) => {
  const collection = c.get("collection");
  const member = c.get("orgMember");
  if (
    !member.access_all &&
    !canManageCollections(member) &&
    !(await collectionGrants(c.get("db"), collection.org_id)
      .where("grant.collection_id", "=", collection.id)
      .where("member.id", "=", member.id)
      .executeTakeFirst())
  )
    return errorResponse("Collection not found", 404);
  return c.json({ ...collectionResponse(collection), object: "collection" });
});

export const getCollectionDetails = factory.createHandlers(async (c) => {
  const collection = c.get("collection");
  const actor = c.get("orgMember");
  if (!canManageCollections(actor))
    return errorResponse("Collection not found", 404);
  const grants = await collectionGrants(c.get("db"), collection.org_id)
    .where("grant.collection_id", "=", collection.id)
    .execute();
  return c.json(collectionAccessDetails(collection, actor, grants));
});

export const listCollectionDetails = factory.createHandlers(async (c) => {
  const actor = c.get("orgMember");
  if (!canManageCollections(actor))
    return c.json({ data: [], object: "list", continuationToken: null });
  const db = c.get("db");
  const [collections, grants] = await Promise.all([
    db
      .selectFrom("collections")
      .selectAll()
      .where("org_id", "=", actor.org_id)
      .execute(),
    collectionGrants(db, actor.org_id).execute(),
  ]);
  const byCollection = Map.groupBy(
    grants,
    ({ collection_id }) => collection_id,
  );
  return c.json({
    data: collections.map((collection) =>
      collectionAccessDetails(
        collection,
        actor,
        byCollection.get(collection.id) ?? [],
      ),
    ),
    object: "list",
    continuationToken: null,
  });
});

export const listCollectionUsers = factory.createHandlers(async (c) => {
  const collection = c.get("collection");
  if (!canManageCollections(c.get("orgMember")))
    return errorResponse("Collection not found", 404);
  const grants = await collectionGrants(c.get("db"), collection.org_id)
    .where("grant.collection_id", "=", collection.id)
    .execute();
  return c.json(grants.map(toCollectionGrant));
});

export const createCollection = factory.createHandlers(
  vValidator("json", CreateCollectionSchema),
  async (c) => {
    const db = c.get("db");
    const actor = c.get("orgMember");
    const body = c.req.valid("json");
    const id = crypto.randomUUID();
    const mutationToken = crypto.randomUUID();
    const ts = now();
    const access = await planCollectionGrants(
      db,
      actor,
      id,
      mutationToken,
      body.users,
    );
    if ("error" in access) return errorResponse(access.error, access.status);
    const collection = {
      id,
      org_id: actor.org_id,
      name: body.name,
      external_id: body.externalId ?? null,
      mutation_token: mutationToken,
      created_at: ts,
      updated_at: ts,
    };
    const [created] = await c.get("dbDialect").batch([
      db
        .insertInto("collections")
        .columns([
          "id",
          "org_id",
          "name",
          "external_id",
          "mutation_token",
          "created_at",
          "updated_at",
        ])
        .expression(
          db
            .selectNoFrom([
              sql<string>`${collection.id}`.as("id"),
              sql<string>`${collection.org_id}`.as("org_id"),
              sql<string>`${collection.name}`.as("name"),
              sql<string | null>`${collection.external_id}`.as("external_id"),
              sql<string>`${collection.mutation_token}`.as("mutation_token"),
              sql<number>`${collection.created_at}`.as("created_at"),
              sql<number>`${collection.updated_at}`.as("updated_at"),
            ])
            .where(({ exists }) => exists(currentCollectionManager(db, actor)))
            .where(access.guard),
        ),
      ...access.queries,
      conditionalCollectionRevisionQuery(db, id, mutationToken, ts),
    ]);
    if (created.numAffectedRows !== 1n)
      return errorResponse("Collection access changed during creation", 409);
    const grants = await collectionGrants(db, actor.org_id)
      .where("grant.collection_id", "=", id)
      .execute();
    return c.json(collectionAccessDetails(collection, actor, grants), 201);
  },
);

export const updateCollection = factory.createHandlers(
  vValidator("json", UpdateCollectionSchema),
  async (c) => {
    const collection = c.get("collection");
    const actor = c.get("orgMember");
    const db = c.get("db");
    const body = c.req.valid("json");
    const ts = Math.max(now(), collection.updated_at + 1);
    const mutationToken = crypto.randomUUID();
    const access = await planCollectionGrants(
      db,
      actor,
      collection.id,
      mutationToken,
      body.users,
    );
    if ("error" in access) return errorResponse(access.error, access.status);
    const updatedCollection = {
      ...collection,
      name: body.name ?? collection.name,
      external_id:
        body.externalId === undefined
          ? collection.external_id
          : body.externalId,
      updated_at: ts,
      mutation_token: mutationToken,
    };
    const [updated] = await c.get("dbDialect").batch([
      db
        .updateTable("collections")
        .set({
          name: updatedCollection.name,
          external_id: updatedCollection.external_id,
          updated_at: ts,
          mutation_token: mutationToken,
        })
        .where("id", "=", collection.id)
        .where(sql<boolean>`mutation_token IS ${collection.mutation_token}`)
        .where(({ exists }) => exists(currentCollectionManager(db, actor)))
        .where(access.guard),
      ...access.queries,
      conditionalCollectionRevisionQuery(db, collection.id, mutationToken, ts),
    ]);
    if (updated.numAffectedRows !== 1n)
      return errorResponse("Collection changed during update", 409);
    const grants = await collectionGrants(db, actor.org_id)
      .where("grant.collection_id", "=", collection.id)
      .execute();
    return c.json(collectionAccessDetails(updatedCollection, actor, grants));
  },
);

type CollectionSelection = Pick<
  Selectable<Collections>,
  "id" | "mutation_token"
>;

function selectCollections(db: Kysely<DB>, orgId: string, ids: string[]) {
  return db
    .selectFrom("collections")
    .select(["id", "mutation_token"])
    .where("org_id", "=", orgId)
    .where(textColumnInJson("id", ids))
    .execute();
}

function claimCollectionSet(
  db: Kysely<DB>,
  actor: Selectable<OrgMembers>,
  collections: CollectionSelection[],
  mutationToken: string,
) {
  return db
    .updateTable("collections")
    .set({ mutation_token: mutationToken })
    .where("org_id", "=", actor.org_id)
    .where(
      textColumnInJson(
        "id",
        collections.map(({ id }) => id),
      ),
    )
    .where(({ exists }) => exists(currentCollectionManager(db, actor)))
    .where(sql<boolean>`(
      SELECT COUNT(*)
      FROM collections current
      INNER JOIN json_each(${JSON.stringify(collections)}) expected
        ON current.id = json_extract(expected.value, '$.id')
      WHERE current.org_id = ${actor.org_id}
        AND (current.mutation_token IS json_extract(expected.value, '$.mutation_token')
          OR current.mutation_token = ${mutationToken})
    ) = ${collections.length}`);
}

export const bulkCollectionAccess = factory.createHandlers(
  vValidator("json", BulkCollectionAccessSchema),
  async (c) => {
    const db = c.get("db");
    const actor = c.get("orgMember");
    const { collectionIds, users } = c.req.valid("json");
    const collections = await selectCollections(
      db,
      actor.org_id,
      collectionIds,
    );
    if (collections.length !== collectionIds.length)
      return errorResponse("One or more collections not found", 404);
    const targetGuard = await collectionGrantTargetGuard(
      db,
      actor,
      (users ?? []).map(({ id }) => id),
    );
    if ("error" in targetGuard)
      return errorResponse(targetGuard.error, targetGuard.status);
    if (!users?.length) return c.body(null, 200);

    const mutationToken = crypto.randomUUID();
    const ts = now();
    const [claimed] = await c.get("dbDialect").batch([
      claimCollectionSet(db, actor, collections, mutationToken)
        .set({ updated_at: sql<number>`MAX(updated_at + 1, ${ts})` })
        .where(targetGuard.guard),
      // Bulk assignment is additive. Only the members in the request receive
      // new permissions, while every other existing grant is kept.
      sql`
        INSERT INTO collection_members (collection_id, org_member_id, org_id, read_only, hide_passwords, manage)
        SELECT collection.id, json_extract(member.value, '$.id'), collection.org_id,
          json_extract(member.value, '$.readOnly'), json_extract(member.value, '$.hidePasswords'),
          json_extract(member.value, '$.manage')
        FROM collections collection CROSS JOIN json_each(${JSON.stringify(users)}) member
        WHERE collection.org_id = ${actor.org_id}
          AND collection.mutation_token = ${mutationToken}
        ON CONFLICT(collection_id, org_member_id) DO UPDATE SET
          read_only = excluded.read_only, hide_passwords = excluded.hide_passwords, manage = excluded.manage
      `.compile(db),
      conditionalCollectionRevisionQuery(
        db,
        collectionIds[0],
        mutationToken,
        ts,
      ),
    ]);
    if (claimed.numAffectedRows !== BigInt(collectionIds.length))
      return errorResponse("Collection access changed during update", 409);
    return c.body(null, 200);
  },
);

async function deleteCollectionSet(
  c: Context<HonoEnv>,
  collections: CollectionSelection[],
  bulk: boolean,
) {
  const db = c.get("db");
  const actor = c.get("orgMember");
  const ids = collections.map(({ id }) => id);
  const ts = now();
  const mutationToken = crypto.randomUUID();
  const [claimed, , , deleted] = await c.get("dbDialect").batch([
    claimCollectionSet(
      db,
      actor,
      collections,
      mutationToken,
    ).where(sql<boolean>`NOT EXISTS (
        SELECT 1 FROM cipher_collections current_link
        INNER JOIN ciphers cipher ON cipher.id = current_link.cipher_id
        WHERE current_link.org_id = ${actor.org_id}
          AND ${textColumnInJson("current_link.collection_id", ids)}
          AND (cipher.deleted_at IS NULL OR cipher.purge_after IS NULL OR cipher.purge_after > ${ts})
          AND NOT EXISTS (
            SELECT 1 FROM cipher_collections other_link
            WHERE other_link.cipher_id = current_link.cipher_id
              AND NOT (${textColumnInJson("other_link.collection_id", ids)})
          )
      )`),
    conditionalCollectionRevisionQuery(db, ids[0], mutationToken, ts),
    auditEventInsertQuery(
      db,
      {
        actorUserId: c.get("user").id,
        action: bulk
          ? "organization.collection.delete.bulk"
          : "organization.collection.delete",
        category: "org",
        level: "warning",
        targetType: bulk ? "organization" : "collection",
        targetId: bulk ? actor.org_id : ids[0],
        metadata: auditRequestMetadata(c.req.raw),
      },
      sql<boolean>`EXISTS (
				SELECT 1 FROM collections
				WHERE org_id = ${actor.org_id}
				  AND mutation_token = ${mutationToken}
			)`,
      ts,
    ),
    db
      .deleteFrom("collections")
      .where("org_id", "=", actor.org_id)
      .where("mutation_token", "=", mutationToken)
      .returning("id"),
  ]);
  if (
    claimed.numAffectedRows !== BigInt(ids.length) ||
    deleted.rows.length !== ids.length
  )
    return errorResponse(
      "Collection changed or still has exclusively linked items",
      409,
    );
  return new Response(null, { status: 204 });
}

export const deleteCollection = factory.createHandlers((c) => {
  const { id, mutation_token } = c.get("collection");
  return deleteCollectionSet(c, [{ id, mutation_token }], false);
});

export const bulkDeleteCollections = factory.createHandlers(
  vValidator("json", BulkDeleteCollectionsSchema),
  async (c) => {
    const { ids } = c.req.valid("json");
    const actor = c.get("orgMember");
    const collections = await selectCollections(c.get("db"), actor.org_id, ids);
    if (collections.length !== ids.length)
      return errorResponse("One or more collections not found", 404);
    return deleteCollectionSet(c, collections, true);
  },
);
