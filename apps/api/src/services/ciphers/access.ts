import {
  type CompiledQuery,
  type Expression,
  type Kysely,
  type RawBuilder,
  type Selectable,
  sql,
} from "kysely";
import type {
  Ciphers,
  CollectionMembers,
  DB,
  OrgMembers,
  Users,
} from "../../types/db";
import { now } from "../../utils/time";
import { organizationRevisionQuery, revisionQuery } from "../db/batch";
import { textColumnInJson } from "../db/json-array";
import type { CipherPermissions } from "./presentation";

export function confirmedOrganizationMemberships(
  db: Kysely<DB>,
  user: Pick<Selectable<Users>, "id" | "security_stamp">,
) {
  return db
    .selectFrom("org_members as member")
    .innerJoin("organizations as org", "org.id", "member.org_id")
    .innerJoin("users as actor", "actor.id", "member.user_id")
    .where("member.user_id", "=", user.id)
    .where("member.status", "=", "confirmed")
    .where("org.deletion_requested_at", "is", null)
    .where("actor.status", "=", "active")
    .where("actor.deletion_requested_at", "is", null)
    .where("actor.security_stamp", "=", user.security_stamp);
}

export function organizationCipherMembership(
  db: Kysely<DB>,
  user: Pick<Selectable<Users>, "id" | "security_stamp">,
  organizationId: string,
  admin: boolean,
) {
  return confirmedOrganizationMemberships(db, user)
    .where("member.org_id", "=", organizationId)
    .$if(admin, (query) =>
      query
        .where("member.role", "in", ["owner", "admin"])
        .where("member.access_all", "=", 1),
    );
}

export function visibleOrganizationCipherMembership(
  db: Kysely<DB>,
  user: Pick<Selectable<Users>, "id" | "security_stamp">,
  organizationId: string,
  cipherId: string,
) {
  return organizationCipherMembership(db, user, organizationId, false).where(
    (eb) =>
      eb.or([
        eb("member.access_all", "=", 1),
        eb.exists(
          eb
            .selectFrom("cipher_collections as link")
            .innerJoin(
              "collection_members as grant",
              "grant.collection_id",
              "link.collection_id",
            )
            .select("link.cipher_id")
            .where("link.cipher_id", "=", cipherId)
            .whereRef("grant.org_member_id", "=", "member.id"),
        ),
      ]),
  );
}

export function writableOrganizationCipherMembership(
  db: Kysely<DB>,
  user: Pick<Selectable<Users>, "id" | "security_stamp">,
  organizationId: string | Expression<string>,
  cipherId: string | Expression<string>,
) {
  return confirmedOrganizationMemberships(db, user)
    .select("member.id")
    .where("member.org_id", "=", organizationId)
    .where((eb) =>
      eb.or([
        eb("member.access_all", "=", 1),
        eb.exists(
          eb
            .selectFrom("cipher_collections as link")
            .innerJoin(
              "collection_members as grant",
              "grant.collection_id",
              "link.collection_id",
            )
            .select("link.cipher_id")
            .where("link.cipher_id", "=", cipherId)
            .whereRef("grant.org_member_id", "=", "member.id")
            .where("grant.read_only", "=", 0),
        ),
      ]),
    );
}

export function cipherWriteGuard(
  db: Kysely<DB>,
  user: Pick<Selectable<Users>, "id" | "security_stamp">,
  cipher: Pick<Selectable<Ciphers>, "id" | "org_id">,
) {
  if (!cipher.org_id) return sql<boolean>`true`;
  return sql<boolean>`EXISTS ${writableOrganizationCipherMembership(
    db,
    user,
    cipher.org_id,
    cipher.id,
  )}`;
}

export async function getCipherCollectionIds(
  db: Kysely<DB>,
  cipherId: string,
): Promise<string[]> {
  return (
    await db
      .selectFrom("cipher_collections")
      .select("collection_id")
      .where("cipher_id", "=", cipherId)
      .execute()
  ).map((row) => row.collection_id);
}

export async function getVisibleCipherCollectionIds(
  db: Kysely<DB>,
  cipherId: string,
  member: Selectable<OrgMembers> | undefined,
): Promise<string[]> {
  if (!member || member.access_all === 1) {
    return getCipherCollectionIds(db, cipherId);
  }
  return (
    await db
      .selectFrom("cipher_collections as link")
      .innerJoin("collection_members as access", (join) =>
        join
          .onRef("access.collection_id", "=", "link.collection_id")
          .on("access.org_member_id", "=", member.id),
      )
      .select("link.collection_id")
      .where("link.cipher_id", "=", cipherId)
      .execute()
  ).map((row) => row.collection_id);
}

export async function getCipherPermissions(
  db: Kysely<DB>,
  cipher: Selectable<Ciphers>,
  member: Selectable<OrgMembers> | undefined,
  collectionIds: string[],
): Promise<CipherPermissions> {
  if (!cipher.org_id || member?.access_all === 1) {
    return { edit: true, viewPassword: true };
  }
  if (!member) return { edit: false, viewPassword: false };
  const access = collectionIds.length
    ? await db
        .selectFrom("collection_members")
        .select(["read_only", "hide_passwords"])
        .where("org_member_id", "=", member.id)
        .where(textColumnInJson("collection_id", collectionIds))
        .execute()
    : [];
  return {
    // Bitwarden combines duplicate collection grants using the most permissive
    // matching grant. A cipher in one writable and one read-only collection is
    // therefore writable; inaccessible collections do not weaken that grant.
    edit: access.some((row) => row.read_only !== 1),
    viewPassword: access.some((row) => row.hide_passwords !== 1),
  };
}

export async function resolveOrganizationCipherCollectionsForUpdate(
  db: Kysely<DB>,
  member: Selectable<OrgMembers>,
  organizationId: string,
  currentCollectionIds: string[],
  requestedCollectionIds: string[],
): Promise<{ collectionIds: string[] } | { error: string }> {
  const requestedIds = [...new Set(requestedCollectionIds)];
  const requestedCollections = await db
    .selectFrom("collections")
    .select("id")
    .where("org_id", "=", organizationId)
    .where(textColumnInJson("id", requestedIds))
    .execute();
  if (requestedCollections.length !== requestedIds.length)
    return { error: "Collection not found" };
  if (member.access_all === 1) {
    return { collectionIds: requestedIds };
  }

  const candidateIds = [...new Set([...currentCollectionIds, ...requestedIds])];
  const access = await db
    .selectFrom("collection_members")
    .select(["collection_id", "read_only", "hide_passwords"])
    .where("org_member_id", "=", member.id)
    .where(textColumnInJson("collection_id", candidateIds))
    .execute();
  return resolveRestrictedCipherCollections(
    currentCollectionIds,
    requestedIds,
    new Map(access.map((grant) => [grant.collection_id, grant])),
  );
}

export function resolveRestrictedCipherCollections(
  currentCollectionIds: string[],
  requestedIds: string[],
  access: ReadonlyMap<
    string,
    Pick<Selectable<CollectionMembers>, "read_only" | "hide_passwords">
  >,
): { collectionIds: string[] } | { error: string } {
  const writable = (id: string) => access.get(id)?.read_only === 0;
  if (!currentCollectionIds.some(writable))
    return { error: "Collection is read-only" };
  const currentIds = new Set(currentCollectionIds);
  if (requestedIds.some((id) => !currentIds.has(id) && !writable(id)))
    return { error: "Collection is read-only" };

  // Only writable assignments are replaceable by this member. Preserve every
  // existing read-only or inaccessible assignment, matching the official
  // CollectionCipher_UpdateCollections behavior.
  const retainedIds = currentCollectionIds.filter((id) => !writable(id));
  const requestedWritableIds = requestedIds.filter(writable);
  const collectionIds = [...new Set([...retainedIds, ...requestedWritableIds])];
  const changesAssignment =
    collectionIds.length !== currentIds.size ||
    collectionIds.some((id) => !currentIds.has(id));
  if (
    changesAssignment &&
    !currentCollectionIds.some((id) => access.get(id)?.hide_passwords === 0)
  )
    return {
      error: "Hidden password access cannot change collection assignments",
    };
  return { collectionIds };
}

export function organizationCipherCollectionWriteGuard(
  db: Kysely<DB>,
  user: Pick<Selectable<Users>, "id" | "security_stamp">,
  organizationId: string,
  updates: {
    id: string;
    current: string[];
    collectionIds: string[];
  }[],
) {
  const plans = JSON.stringify(
    updates.map(({ id, current, collectionIds }) => {
      const source = new Set(current);
      const destination = new Set(collectionIds);
      const changed = [
        ...current.filter((collectionId) => !destination.has(collectionId)),
        ...collectionIds.filter((collectionId) => !source.has(collectionId)),
      ];
      return { id, current, collectionIds, changed };
    }),
  );
  const membership = organizationCipherMembership(
    db,
    user,
    organizationId,
    false,
  )
    .select("member.id")
    .where(sql<boolean>`NOT EXISTS (
      SELECT 1
      FROM json_each(${plans}) AS plan
      WHERE
        -- Collection removals can change links independently of the cipher token.
        (SELECT COUNT(*) FROM cipher_collections
          WHERE cipher_id = json_extract(plan.value, '$.id'))
          <> json_array_length(plan.value, '$.current')
        OR EXISTS (
          SELECT 1 FROM json_each(plan.value, '$.current') AS expected
          WHERE NOT EXISTS (
            SELECT 1 FROM cipher_collections
            WHERE cipher_id = json_extract(plan.value, '$.id')
              AND collection_id = expected.value
          )
        )
        OR EXISTS (
          SELECT 1 FROM json_each(plan.value, '$.collectionIds') AS destination
          WHERE NOT EXISTS (
            SELECT 1 FROM collections
            WHERE id = destination.value AND org_id = member.org_id
          )
        )
        OR (member.access_all <> 1 AND (
          NOT EXISTS (
            SELECT 1 FROM json_each(plan.value, '$.current') AS source
            JOIN collection_members grant ON grant.collection_id = source.value
            WHERE grant.org_member_id = member.id AND grant.read_only = 0
          )
          OR EXISTS (
            SELECT 1 FROM json_each(plan.value, '$.changed') AS changed
            WHERE NOT EXISTS (
              SELECT 1 FROM collection_members grant
              WHERE grant.org_member_id = member.id
                AND grant.collection_id = changed.value AND grant.read_only = 0
            )
          )
          OR (
            json_array_length(plan.value, '$.changed') > 0
            AND NOT EXISTS (
              SELECT 1 FROM json_each(plan.value, '$.current') AS source
              JOIN collection_members grant ON grant.collection_id = source.value
              WHERE grant.org_member_id = member.id AND grant.hide_passwords = 0
            )
          )
        ))
    )`);
  return sql<boolean>`EXISTS ${membership}`;
}

export async function revisionQueriesForCipher(
  db: Kysely<DB>,
  cipher: Pick<Selectable<Ciphers>, "user_id" | "org_id">,
  timestamp = now(),
): Promise<CompiledQuery[]> {
  if (cipher.user_id) return [revisionQuery(db, cipher.user_id, timestamp)];
  if (!cipher.org_id) return [];
  return [organizationRevisionQuery(db, cipher.org_id, timestamp)];
}

export function conditionalCipherRevisionQuery(
  db: Kysely<DB>,
  cipherId: string | RawBuilder<string>,
  mutationToken: string,
  timestamp = now(),
  viewUserId?: string,
): CompiledQuery {
  return sql`
		INSERT INTO user_revisions (user_id, revision_date)
		SELECT user_id, ${timestamp} FROM ciphers
		WHERE id = ${cipherId} AND mutation_token = ${mutationToken}
		  AND user_id IS NOT NULL
		UNION
		SELECT member.user_id, ${timestamp}
		FROM ciphers cipher
		INNER JOIN org_members member ON member.org_id = cipher.org_id
		WHERE cipher.id = ${cipherId}
		  AND cipher.mutation_token = ${mutationToken}
		  AND member.status = 'confirmed'
		  AND member.user_id IS NOT NULL
		  AND (${viewUserId ?? null} IS NULL OR member.user_id = ${viewUserId ?? null})
		ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
			user_revisions.revision_date + 1,
			excluded.revision_date
		)
	`.compile(db);
}

interface CipherMutationFenceCandidate {
  id: string;
  mutation_token: string | null;
}

/**
 * Claims every candidate with one compare-and-swap statement. The count guard
 * makes the claim all-or-nothing, so later statements cannot mutate only the
 * subset that remained unchanged.
 */
export function bulkCipherMutationClaimQuery(
  db: Kysely<DB>,
  candidates: readonly CipherMutationFenceCandidate[],
  mutationToken: string,
  owner: { userId: string } | { organizationId: string },
) {
  const serializedState = JSON.stringify(candidates);
  const expectedCount = candidates.length;
  const query = db
    .updateTable("ciphers")
    .set({ mutation_token: mutationToken })
    .where(
      textColumnInJson(
        "id",
        candidates.map((cipher) => cipher.id),
      ),
    )
    .where(sql<boolean>`(
      SELECT COUNT(*)
      FROM ciphers current
      INNER JOIN json_each(${serializedState}) expected
        ON json_extract(expected.value, '$.id') = current.id
       AND current.mutation_token IS json_extract(expected.value, '$.mutation_token')
      WHERE ${
        "userId" in owner
          ? sql<boolean>`current.user_id = ${owner.userId} AND current.org_id IS NULL`
          : sql<boolean>`current.org_id = ${owner.organizationId}`
      }
    ) = ${expectedCount}`);
  return "userId" in owner
    ? query.where("user_id", "=", owner.userId).where("org_id", "is", null)
    : query.where("org_id", "=", owner.organizationId);
}

export async function validateOrganizationCollections(
  db: Kysely<DB>,
  user: Pick<Selectable<Users>, "id" | "security_stamp">,
  organizationId: string,
  collectionIds: string[],
) {
  const uniqueIds = [...new Set(collectionIds)];
  if (!uniqueIds.length)
    return { error: "At least one collection is required" } as const;
  const membership = organizationCipherMembership(
    db,
    user,
    organizationId,
    false,
  );
  const member = await membership.selectAll("member").executeTakeFirst();
  if (!member) return { error: "Organization not found" } as const;
  const destinations = db
    .selectFrom("collections as destination")
    .where("destination.org_id", "=", organizationId)
    .where(textColumnInJson("destination.id", uniqueIds));
  const collections = await destinations.select("destination.id").execute();
  if (collections.length !== uniqueIds.length)
    return { error: "Collection not found" } as const;
  if (!member.access_all) {
    const writable = await db
      .selectFrom("collection_members")
      .select("collection_id")
      .where("org_member_id", "=", member.id)
      .where(textColumnInJson("collection_id", uniqueIds))
      .where("read_only", "=", 0)
      .execute();
    if (writable.length !== uniqueIds.length)
      return { error: "Collection is read-only" } as const;
  }
  const writableCount = destinations
    .select(({ fn }) => fn.count("destination.id").as("count"))
    .where(sql<boolean>`(member.access_all = 1 OR EXISTS (
      SELECT 1 FROM collection_members grant
      WHERE grant.collection_id = destination.id
        AND grant.org_member_id = member.id
        AND grant.read_only = 0
    ))`);
  const authorized = membership
    .select("member.id")
    .where(sql<boolean>`(${writableCount}) = ${uniqueIds.length}`);
  return {
    member,
    collectionIds: uniqueIds,
    writeGuard: sql<boolean>`EXISTS ${authorized}`,
  } as const;
}

/**
 * Persists the current member's view of an organization cipher only after the
 * owning cipher mutation has committed. The conditional INSERT keeps the view
 * update in the same D1 batch without opening a cross-request race window.
 */
export function organizationCipherViewStateQuery(
  db: Kysely<DB>,
  args: {
    cipherId: string;
    userId: string;
    folderId: string | null;
    favorite: number;
    archivedAt: number | null | undefined;
    updatedAt: number;
    committedMutationToken: string;
  },
) {
  return db
    .insertInto("cipher_user_settings")
    .columns([
      "cipher_id",
      "user_id",
      "folder_id",
      "favorite",
      "archived_at",
      "updated_at",
    ])
    .expression(
      db
        .selectFrom("ciphers")
        .select([
          sql<string>`${args.cipherId}`.as("cipher_id"),
          sql<string>`${args.userId}`.as("user_id"),
          sql<string | null>`${args.folderId}`.as("folder_id"),
          sql<number>`${args.favorite}`.as("favorite"),
          sql<number | null>`${args.archivedAt ?? null}`.as("archived_at"),
          sql<number>`${args.updatedAt}`.as("updated_at"),
        ])
        .where("id", "=", args.cipherId)
        .where("org_id", "is not", null)
        .where("mutation_token", "=", args.committedMutationToken),
    )
    .onConflict((conflict) =>
      conflict.columns(["cipher_id", "user_id"]).doUpdateSet({
        folder_id: args.folderId,
        favorite: args.favorite,
        archived_at: args.archivedAt,
        updated_at: args.updatedAt,
      }),
    );
}

export function visibleOrganizationCipherViewBulkUpsertQuery(
  db: Kysely<DB>,
  args: {
    userId: string;
    cipherIds: string[];
    updatedAt: number;
    destinationExists: Expression<boolean>;
    folderId?: string | null;
    archivedAt?: number | null;
  },
) {
  const ids = JSON.stringify([...new Set(args.cipherIds)]);
  const folder =
    args.folderId === undefined
      ? sql`current_view.folder_id`
      : sql`${args.folderId}`;
  const archived =
    args.archivedAt === undefined
      ? sql`current_view.archived_at`
      : sql`${args.archivedAt}`;
  const changed =
    args.folderId !== undefined
      ? sql<boolean>`current_view.folder_id IS NOT ${args.folderId}`
      : args.archivedAt === null
        ? sql<boolean>`current_view.archived_at IS NOT NULL`
        : sql<boolean>`current_view.archived_at IS NULL`;
  const eligible =
    args.folderId !== undefined
      ? sql<boolean>`cipher.purge_token IS NULL
        AND (cipher.purge_after IS NULL OR cipher.purge_after > ${args.updatedAt})`
      : sql<boolean>`cipher.deleted_at IS NULL`;
  return sql<{ id: string }>`
		INSERT INTO cipher_user_settings (
			cipher_id, user_id, folder_id, favorite, archived_at, updated_at
		)
		SELECT
			cipher.id,
			${args.userId},
			${folder},
			COALESCE(current_view.favorite, 0),
			${archived},
			${args.updatedAt}
		FROM ciphers cipher
		INNER JOIN organizations org
			ON org.id = cipher.org_id AND org.deletion_requested_at IS NULL
		INNER JOIN org_members member
			ON member.org_id = cipher.org_id
		 AND member.user_id = ${args.userId}
		 AND member.status = 'confirmed'
		LEFT JOIN cipher_user_settings current_view
			ON current_view.cipher_id = cipher.id
		 AND current_view.user_id = ${args.userId}
		WHERE cipher.id IN (SELECT value FROM json_each(${ids}))
		  AND (${eligible})
		  AND ${args.destinationExists}
		  AND (${changed})
		  AND (
			member.access_all = 1
			OR EXISTS (
				SELECT 1
				FROM cipher_collections link
				INNER JOIN collection_members access
					ON access.collection_id = link.collection_id
				 AND access.org_member_id = member.id
				WHERE link.cipher_id = cipher.id
			)
		  )
		ON CONFLICT(cipher_id, user_id) DO UPDATE SET
			folder_id = excluded.folder_id,
			favorite = excluded.favorite,
			archived_at = excluded.archived_at,
			updated_at = excluded.updated_at
		RETURNING cipher_id AS id
	`.compile(db);
}
