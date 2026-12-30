import type {
  CipherBulkCollectionsInput,
  CipherCollectionsInput,
} from "@edgewarden/shared";
import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { sql } from "kysely";
import type { HonoEnv } from "../../env";
import { factory } from "../../http/factory";
import { redactedValidationHook } from "../../middleware/validation";
import {
  CipherBulkCollectionsSchema,
  CipherCollectionsSchema,
} from "../../schemas/ciphers";
import { sessionIdentityQuery } from "../../services/auth";
import {
  bulkCipherMutationClaimQuery,
  conditionalCipherRevisionQuery,
  getCipherCollectionIds,
  organizationCipherCollectionWriteGuard,
  resolveOrganizationCipherCollectionsForUpdate,
  resolveRestrictedCipherCollections,
  validateOrganizationCollections,
} from "../../services/ciphers/access";
import { readCipherAudience } from "../../services/ciphers/notifications";
import { textColumnInJson } from "../../services/db/json-array";
import { logPushRelayFailure } from "../../services/push-relay";
import { errorResponse } from "../../utils/response";
import { now } from "../../utils/time";
import { loadCipherResponse } from "./response";

// Both lists contain unique IDs after resolving the member's grants.
function assignmentsChanged(current: string[], next: string[]) {
  if (current.length !== next.length) return true;
  const existing = new Set(current);
  return next.some((id) => !existing.has(id));
}

async function updateCollections(
  c: Context<HonoEnv, string, { out: { json: CipherCollectionsInput } }>,
  v2: boolean,
) {
  const { collectionIds } = c.req.valid("json");
  const cipher = c.get("cipher");
  const member = c.get("orgMember");
  if (!cipher.org_id || !member) return errorResponse("Not found", 404);
  const db = c.get("db");
  const current = await getCipherCollectionIds(db, cipher.id);
  const access = await resolveOrganizationCipherCollectionsForUpdate(
    db,
    member,
    cipher.org_id,
    current,
    collectionIds,
  );
  if ("error" in access)
    return errorResponse(
      access.error,
      access.error.includes("not found") ? 404 : 403,
    );
  // Replaying an assignment must not invalidate an open Bitwarden editor.
  if (!assignmentsChanged(current, access.collectionIds))
    return collectionResponse(c, cipher.id, v2);

  const previousRecipients = await readCipherAudience(db, cipher.id, {
    organizationId: cipher.org_id,
  })
    .then(({ recipients }) => [...recipients.keys()])
    .catch((error) => {
      logPushRelayFailure("organization.cipher.audience.failed", error);
      return null;
    });

  const timestamp = Math.max(now(), cipher.updated_at + 1);
  const mutationToken = crypto.randomUUID();
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  // Link replacement is conditional on this exact cipher update winning, so
  // a stale request cannot overwrite links after a newer item edit.
  const committed = db
    .selectFrom("ciphers")
    .select("id")
    .where("id", "=", cipher.id)
    .where("mutation_token", "=", mutationToken);
  const [updated, active] = await c.get("dbDialect").batch([
    db
      .updateTable("ciphers")
      .set({ updated_at: timestamp, mutation_token: mutationToken })
      .where("id", "=", cipher.id)
      .where(({ exists }) => exists(session))
      .where(c.get("organizationCipherAdminGuard") ?? sql<boolean>`true`)
      .where(
        organizationCipherCollectionWriteGuard(
          db,
          c.get("user"),
          cipher.org_id,
          [{ id: cipher.id, current, collectionIds: access.collectionIds }],
        ),
      )
      .where(sql<boolean>`mutation_token IS ${cipher.mutation_token}`),
    session,
    db
      .deleteFrom("cipher_collections")
      .where("cipher_id", "=", cipher.id)
      .where(({ exists }) => exists(committed)),
    ...access.collectionIds.map((collectionId) =>
      db
        .insertInto("cipher_collections")
        .columns(["cipher_id", "collection_id", "org_id"])
        .expression(
          db
            .selectNoFrom([
              sql<string>`${cipher.id}`.as("cipher_id"),
              sql<string>`${collectionId}`.as("collection_id"),
              sql<string>`${cipher.org_id}`.as("org_id"),
            ])
            .where(({ exists }) => exists(committed)),
        ),
    ),
    conditionalCipherRevisionQuery(db, cipher.id, mutationToken, timestamp),
  ]);
  if (!active.rows.length)
    return errorResponse("Invalid or expired session", 401);
  if (updated.numAffectedRows !== 1n)
    return errorResponse("Cipher changed during collection update", 409);
  c.set("previousCipherRecipients", previousRecipients);
  return collectionResponse(c, cipher.id, v2);
}

async function collectionResponse(
  c: Context<HonoEnv>,
  cipherId: string,
  v2: boolean,
) {
  const response = await loadCipherResponse(
    c,
    cipherId,
    undefined,
    "cipherMiniDetails",
  );
  if (!response) {
    if (c.get("organizationCipherAdminGuard"))
      return errorResponse("Not found", 404);
    // The committed update removed the member's last visible collection link.
    // Follow the official v2 contract and report success with the
    // "unavailable" marker instead of a conflict the client would retry
    // against state that already changed.
    return c.json({ unavailable: true, cipher: null });
  }
  return v2
    ? c.json({ unavailable: false, cipher: response })
    : c.json(response);
}

export const updateCipherCollections = factory.createHandlers(
  vValidator("json", CipherCollectionsSchema, redactedValidationHook),
  async (c) => updateCollections(c, false),
);

export const updateCipherCollectionsV2 = factory.createHandlers(
  vValidator("json", CipherCollectionsSchema, redactedValidationHook),
  async (c) => updateCollections(c, true),
);

export const updateCipherCollectionsBulk = factory.createHandlers(
  vValidator("json", CipherBulkCollectionsSchema),
  async (c) => {
    const body: CipherBulkCollectionsInput = c.req.valid("json");
    const db = c.get("db");
    const access = await validateOrganizationCollections(
      db,
      c.get("user"),
      body.organizationId,
      body.collectionIds,
    );
    if ("error" in access && access.error)
      return errorResponse(
        access.error,
        access.error.includes("not found") ? 404 : 403,
      );
    const cipherIds = [...new Set(body.cipherIds)];
    const [selected, links, grants] = await c
      .get("dbDialect")
      .batch([
        db
          .selectFrom("ciphers")
          .select(["id", "mutation_token"])
          .where("org_id", "=", body.organizationId)
          .where(textColumnInJson("id", cipherIds))
          .where("deleted_at", "is", null),
        db
          .selectFrom("cipher_collections")
          .select(["cipher_id", "collection_id"])
          .where("org_id", "=", body.organizationId)
          .where(textColumnInJson("cipher_id", cipherIds)),
        db
          .selectFrom("collection_members")
          .select(["collection_id", "read_only", "hide_passwords"])
          .where("org_member_id", "=", access.member.id),
      ]);
    const ciphers = selected.rows;
    if (ciphers.length !== cipherIds.length)
      return errorResponse("Cipher not found", 404);

    const linksByCipher = Map.groupBy(links.rows, (link) => link.cipher_id);
    const grantsByCollection = new Map(
      grants.rows.map((grant) => [grant.collection_id, grant]),
    );
    const requestedCollections = new Set(access.collectionIds);
    const updates: Array<{
      id: string;
      current: string[];
      collectionIds: string[];
    }> = [];
    for (const cipher of ciphers) {
      const current = (linksByCipher.get(cipher.id) ?? []).map(
        ({ collection_id }) => collection_id,
      );
      const requested = body.removeCollections
        ? current.filter((id) => !requestedCollections.has(id))
        : [...new Set([...current, ...requestedCollections])];
      if (access.member.access_all === 1) {
        updates.push({ id: cipher.id, current, collectionIds: requested });
        continue;
      }
      if (!current.some((id) => grantsByCollection.get(id)?.read_only === 0))
        return errorResponse("Cipher not found", 404);
      const resolved = resolveRestrictedCipherCollections(
        current,
        requested,
        grantsByCollection,
      );
      if ("error" in resolved) return errorResponse(resolved.error, 403);
      updates.push({
        id: cipher.id,
        current,
        collectionIds: resolved.collectionIds,
      });
    }

    if (!ciphers.length) return errorResponse("Cipher not found", 404);
    const changes = updates.filter(({ current, collectionIds }) =>
      assignmentsChanged(current, collectionIds),
    );
    const firstCipher = changes.at(0);
    if (!firstCipher) return new Response(null, { status: 200 });
    const changedIds = changes.map(({ id }) => id);
    const timestamp = now();
    const mutationToken = crypto.randomUUID();
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const committed = db
      .selectFrom("ciphers")
      .select("id")
      .where(textColumnInJson("id", cipherIds))
      .where("org_id", "=", body.organizationId)
      .where("mutation_token", "=", mutationToken);
    const assignments = JSON.stringify(
      changes.map(({ id, collectionIds }) => ({ id, collectionIds })),
    );
    // Validate the complete snapshot, but only claim and rewrite changed items.
    const [claimed, active] = await c.get("dbDialect").batch([
      bulkCipherMutationClaimQuery(db, ciphers, mutationToken, {
        organizationId: body.organizationId,
      })
        .where(textColumnInJson("id", changedIds))
        .set({ updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})` })
        .where(({ exists }) => exists(session))
        .where(access.writeGuard)
        .where(
          organizationCipherCollectionWriteGuard(
            db,
            c.get("user"),
            body.organizationId,
            updates,
          ),
        ),
      session,
      db.deleteFrom("cipher_collections").where("cipher_id", "in", committed),
      sql`
        INSERT INTO cipher_collections (cipher_id, collection_id, org_id)
        SELECT cipher.id, collection.value, ${body.organizationId}
        FROM json_each(${assignments}) plan
        JOIN ${committed} cipher ON cipher.id = json_extract(plan.value, '$.id')
        CROSS JOIN json_each(plan.value, '$.collectionIds') collection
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
    if (claimed.numAffectedRows !== BigInt(changes.length))
      return errorResponse("Ciphers changed during collection update", 409);
    c.set("organizationVaultMutation", body.organizationId);
    return new Response(null, { status: 200 });
  },
);
