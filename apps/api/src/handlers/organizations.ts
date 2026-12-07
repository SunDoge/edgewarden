import { vValidator } from "@hono/valibot-validator";
import { type Kysely, sql } from "kysely";
import * as v from "valibot";
import { factory } from "../http/factory";
import { redactedValidationHook } from "../middleware/validation";
import { AccountActionVerificationSchema } from "../schemas/accounts";
import {
  CreateOrganizationSchema,
  UpdateOrganizationSchema,
} from "../schemas/organizations";
import { verifyAccountActionSecret } from "../services/account-action-verification";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { sessionIdentityQuery } from "../services/auth";
import {
  conditionalOrganizationRevisionQuery,
  executeBatch,
  revisionQuery,
} from "../services/db/batch";
import { organizationAdminToResponse } from "../services/organizations/admin-presentation";
import { scheduleOrganizationPushRegistrationSync } from "../services/organizations/notifications";
import { profileOrganizationToResponse } from "../services/organizations/profile-presentation";
import type { DB } from "../types/db";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

interface OrganizationResponseSource {
  id?: string;
  org_id?: string;
  name: string;
  public_key: string | null;
  private_key: string | null;
}

interface OrganizationMemberResponseSource {
  id?: string;
  member_id?: string;
  key: string | null;
  role: string;
  access_all: number;
}

function organizationResponse(
  org: OrganizationResponseSource,
  member: OrganizationMemberResponseSource,
  userId: string,
) {
  const memberId = member.id ?? member.member_id;
  const organizationId = org.id ?? org.org_id;
  if (!memberId || !organizationId)
    throw new Error("Organization response identifiers are required");
  return profileOrganizationToResponse(
    {
      member_id: memberId,
      org_id: organizationId,
      key: member.key,
      role: member.role,
      access_all: member.access_all,
      name: org.name,
      public_key: org.public_key,
      private_key: org.private_key,
    },
    userId,
  );
}

export const getOrganizationPublicKey = factory.createHandlers(
  vValidator("param", v.object({ orgId: v.pipe(v.string(), v.uuid()) })),
  async (c) => {
    const organization = await c
      .get("db")
      .selectFrom("organizations")
      .select("public_key")
      .where("id", "=", c.req.valid("param").orgId)
      .where("deletion_requested_at", "is", null)
      .executeTakeFirst();
    if (!organization?.public_key)
      return errorResponse("Organization public key not found", 404);
    return c.json({
      publicKey: organization.public_key,
      privateKey: null,
      object: "organizationPublicKey",
    });
  },
);

const publicKeyUser = vValidator(
  "param",
  v.object({ userId: v.pipe(v.string(), v.uuid()) }),
);

function activeUserForPublicKey(db: Kysely<DB>, userId: string) {
  return db
    .selectFrom("users")
    .where("id", "=", userId)
    .where("status", "=", "active")
    .where("deletion_requested_at", "is", null);
}

export const getUserPublicKey = factory.createHandlers(
  publicKeyUser,
  async (c) => {
    const user = await activeUserForPublicKey(
      c.get("db"),
      c.req.valid("param").userId,
    )
      .select(["id", "public_key"])
      .executeTakeFirst();
    if (!user?.public_key)
      return errorResponse("User public key not found", 404);
    return c.json({
      userId: user.id,
      publicKey: user.public_key,
      object: "userKey",
    });
  },
);

export const getUserPublicKeys = factory.createHandlers(
  publicKeyUser,
  async (c) => {
    const user = await activeUserForPublicKey(
      c.get("db"),
      c.req.valid("param").userId,
    )
      .select(["public_key", "signed_public_key", "verifying_key"])
      .executeTakeFirst();
    if (!user?.public_key)
      return errorResponse("User public keys not found", 404);
    return c.json({
      object: "publicKeys",
      publicKey: user.public_key,
      signedPublicKey: user.signed_public_key,
      verifyingKey: user.verifying_key,
    });
  },
);

export const listOrganizations = factory.createHandlers(async (c) => {
  const rows = await c
    .get("db")
    .selectFrom("org_members as member")
    .innerJoin("organizations as org", "org.id", "member.org_id")
    .select([
      "org.id",
      "org.name",
      "org.public_key",
      "org.private_key",
      "org.created_at",
      "org.updated_at",
      "member.key",
      "member.id as member_id",
      "member.role",
      "member.status",
      "member.access_all",
    ])
    .where("member.user_id", "=", c.get("user").id)
    .where("member.status", "=", "confirmed")
    .where("org.deletion_requested_at", "is", null)
    .execute();
  return c.json({
    data: rows.map((row) => organizationResponse(row, row, c.get("user").id)),
    object: "list",
    continuationToken: null,
  });
});

export const createOrganization = factory.createHandlers(
  vValidator("json", CreateOrganizationSchema),
  async (c) => {
    const body = c.req.valid("json");
    const db = c.get("db");
    const user = c.get("user");
    if (!user.public_key || !user.private_key) {
      return errorResponse("Account encryption keys are required", 409);
    }
    const orgId = crypto.randomUUID();
    const memberId = crypto.randomUUID();
    const collectionId = crypto.randomUUID();
    const ts = now();
    await executeBatch(c.get("dbDialect"), [
      db.insertInto("organizations").values({
        id: orgId,
        name: body.name,
        public_key: body.publicKey ?? null,
        private_key: body.encryptedPrivateKey ?? null,
        created_at: ts,
        updated_at: ts,
      }),
      db.insertInto("org_members").values({
        id: memberId,
        org_id: orgId,
        user_id: user.id,
        email: user.email,
        role: "owner",
        status: "confirmed",
        access_all: 1,
        key: body.key,
        created_at: ts,
        updated_at: ts,
      }),
      db.insertInto("collections").values({
        id: collectionId,
        org_id: orgId,
        name: body.collectionName,
        created_at: ts,
        updated_at: ts,
      }),
      revisionQuery(db, user.id, ts),
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: "organization.create",
          category: "org",
          targetType: "organization",
          targetId: orgId,
          metadata: auditRequestMetadata(c.req.raw),
        },
        sql<boolean>`EXISTS (SELECT 1 FROM organizations WHERE id = ${orgId})`,
        ts,
      ),
    ]);
    const org = await db
      .selectFrom("organizations")
      .selectAll()
      .where("id", "=", orgId)
      .executeTakeFirstOrThrow();
    scheduleOrganizationPushRegistrationSync(c, orgId, [user.id]);
    return c.json(organizationAdminToResponse(org, true), 201);
  },
);

export const getOrganization = factory.createHandlers(async (c) => {
  const member = c.get("orgMember");
  const org = await c
    .get("db")
    .selectFrom("organizations")
    .selectAll()
    .where("id", "=", member.org_id)
    .executeTakeFirstOrThrow();
  return c.json(organizationAdminToResponse(org, member.access_all === 1));
});

export const updateOrganization = factory.createHandlers(
  vValidator("json", UpdateOrganizationSchema),
  async (c) => {
    const db = c.get("db");
    const member = c.get("orgMember");
    const existing = await db
      .selectFrom("organizations")
      .selectAll()
      .where("id", "=", member.org_id)
      .where("deletion_requested_at", "is", null)
      .executeTakeFirst();
    if (!existing) return errorResponse("Organization not found", 404);
    const ts = Math.max(now(), existing.updated_at + 1);
    const name = c.req.valid("json").name;
    const mutationToken = crypto.randomUUID();
    const [updated] = await c.get("dbDialect").batch([
      db
        .updateTable("organizations")
        .set({ name, updated_at: ts, deletion_token: mutationToken })
        .where("id", "=", member.org_id)
        .where("deletion_requested_at", "is", null)
        .where(sql<boolean>`deletion_token IS ${existing.deletion_token}`)
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("org_members as current_owner")
              .select("current_owner.id")
              .where("current_owner.id", "=", member.id)
              .where("current_owner.org_id", "=", member.org_id)
              .where("current_owner.role", "=", "owner")
              .where("current_owner.status", "=", "confirmed")
              .where(
                sql<boolean>`current_owner.mutation_token IS ${member.mutation_token}`,
              ),
          ),
        ),
      conditionalOrganizationRevisionQuery(
        db,
        member.org_id,
        mutationToken,
        ts,
      ),
    ]);
    if (updated.numAffectedRows !== 1n)
      return errorResponse("Organization changed during update", 409);
    const org = await db
      .selectFrom("organizations")
      .selectAll()
      .where("id", "=", member.org_id)
      .executeTakeFirstOrThrow();
    return c.json(organizationAdminToResponse(org, member.access_all === 1));
  },
);

export const deleteOrganization = factory.createHandlers(
  vValidator("json", AccountActionVerificationSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    if (!(await verifyAccountActionSecret(c, c.req.valid("json")))) {
      return errorResponse("User verification failed.", 400);
    }
    const member = c.get("orgMember");
    const orgId = member.org_id;
    const db = c.get("db");
    const timestamp = now();
    const deletionToken = crypto.randomUUID();
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const activeOrganization = db
      .selectFrom("organizations")
      .where("id", "=", orgId)
      .where("deletion_requested_at", "is", null);
    const existing = await activeOrganization
      .select("deletion_token")
      .executeTakeFirst();
    if (!existing) return new Response(null, { status: 204 });
    const ownsDeletion = db
      .selectFrom("organizations")
      .select("id")
      .where("id", "=", orgId)
      .where("deletion_token", "=", deletionToken);
    const [deleted] = await c.get("dbDialect").batch([
      db
        .updateTable("organizations")
        .set({
          deletion_requested_at: timestamp,
          deletion_token: deletionToken,
          updated_at: timestamp,
        })
        .where("id", "=", orgId)
        .where("deletion_requested_at", "is", null)
        .where(sql<boolean>`deletion_token IS ${existing.deletion_token}`)
        .where(({ exists }) => exists(session))
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("org_members as current_owner")
              .select("current_owner.id")
              .where("current_owner.id", "=", member.id)
              .where("current_owner.org_id", "=", orgId)
              .where("current_owner.user_id", "=", user.id)
              .where("current_owner.role", "=", "owner")
              .where("current_owner.status", "=", "confirmed")
              .where(
                sql<boolean>`current_owner.mutation_token IS ${member.mutation_token}`,
              ),
          ),
        ),
      db
        .updateTable("ciphers")
        .set({
          deleted_at: timestamp,
          purge_after: timestamp,
          updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
          mutation_token: deletionToken,
        })
        .where("org_id", "=", orgId)
        .where(({ exists }) => exists(ownsDeletion)),
      db
        .updateTable("sends")
        .set({
          deletion_date: timestamp,
          updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
        })
        .where("org_id", "=", orgId)
        .where(({ exists }) => exists(ownsDeletion)),
      conditionalOrganizationRevisionQuery(db, orgId, deletionToken, timestamp),
      auditEventInsertQuery(
        db,
        {
          actorUserId: c.get("user").id,
          action: "organization.delete",
          category: "org",
          level: "warning",
          targetType: "organization",
          targetId: orgId,
          metadata: auditRequestMetadata(c.req.raw),
        },
        sql<boolean>`EXISTS (
					SELECT 1 FROM organizations
					WHERE id = ${orgId} AND deletion_token = ${deletionToken}
				)`,
        timestamp,
      ),
    ]);
    if (deleted.numAffectedRows !== 1n) {
      if (!(await session.executeTakeFirst()))
        return errorResponse("Unauthorized", 401);
      if (await activeOrganization.select("id").executeTakeFirst())
        return errorResponse("Organization changed during deletion", 409);
    } else {
      scheduleOrganizationPushRegistrationSync(c, orgId);
    }
    return new Response(null, { status: 204 });
  },
);

export {
  createCollection,
  deleteCollection,
  listCollections,
  listUserCollections,
  updateCollection,
} from "./organization-collections";

export {
  getInviteePublicKey,
  inviteOrganizationMember,
  listOrganizationMembers,
  removeOrganizationMember,
  updateOrganizationMember,
} from "./organization-members";
