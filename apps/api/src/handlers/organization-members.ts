import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { type Kysely, type Selectable, sql } from "kysely";
import type { HonoEnv } from "../env";
import type { DB, OrgMembers } from "../types/db";
import { notifyOrganizationMemberChange } from "../services/organizations/notifications";
import { factory } from "../http/factory";
import {
  InviteOrganizationMemberSchema,
  NativeOrganizationMemberUpdateSchema,
  OrganizationInviteeQuerySchema,
  OrganizationPublicKeysSchema,
  UpdateOrganizationMemberSchema,
} from "../schemas/organizations";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { sessionIdentityQuery } from "../services/auth";
import {
  conditionalOrganizationMemberRevisionQuery,
  organizationMemberCollectionAccessQuery,
  organizationMemberInvitationRevisionQuery,
} from "../services/db/batch";
import { textColumnInJson } from "../services/db/json-array";
import {
  organizationPermissions,
  organizationRoleType,
} from "../services/organizations/profile-presentation";
import { errorResponse } from "../utils/response";
import { now, toIso } from "../utils/time";
import { userYubicoPublicIds } from "../utils/yubico";

const ROLE_LEVEL: Record<string, number> = {
  member: 0,
  manager: 1,
  admin: 2,
  owner: 3,
};

export function canManageRole(actorRole: string, targetRole: string) {
  return (ROLE_LEVEL[actorRole] ?? -1) > (ROLE_LEVEL[targetRole] ?? 99);
}

type MemberCollection = {
  id: string;
  readOnly: boolean;
  hidePasswords: boolean;
  manage?: boolean;
};

export async function validateCollectionAccess<Grant extends MemberCollection>(
  db: Kysely<DB>,
  orgId: string,
  accessAll: boolean,
  collections: Grant[],
  allowEmpty = false,
) {
  if (accessAll) return { collections: [] } as const;
  const unique = [
    ...new Map(
      collections.map((collection) => [collection.id, collection]),
    ).values(),
  ];
  if (!unique.length) {
    return allowEmpty
      ? ({ collections: [] } as const)
      : ({
          error: "At least one collection is required for restricted access",
        } as const);
  }
  const rows = await db
    .selectFrom("collections")
    .select("id")
    .where("org_id", "=", orgId)
    .where(
      textColumnInJson(
        "id",
        unique.map((item) => item.id),
      ),
    )
    .execute();
  if (rows.length !== unique.length) {
    return { error: "Collection not found" } as const;
  }
  return { collections: unique } as const;
}

export const getInviteePublicKey = factory.createHandlers(
  vValidator("query", OrganizationInviteeQuerySchema),
  async (c) => {
    const email = c.req.valid("query").email.trim().toLowerCase();
    const user = await c
      .get("db")
      .selectFrom("users")
      .select(["id", "email", "public_key"])
      .where("email", "=", email)
      .where("status", "=", "active")
      .executeTakeFirst();
    if (!user?.public_key) {
      return errorResponse("User is not available for encrypted sharing", 404);
    }
    return c.json({
      id: user.id,
      email: user.email,
      publicKey: user.public_key,
      object: "organizationInvitee",
    });
  },
);

async function organizationMembers(
  c: Context<HonoEnv>,
  {
    memberId,
    includeCollections = true,
  }: { memberId?: string; includeCollections?: boolean } = {},
) {
  const db = c.get("db");
  const orgId = c.get("orgMember").org_id;
  const authorized = confirmedOrganizationActor(c);
  const members = db
    .selectFrom("org_members as member")
    .where("member.org_id", "=", orgId)
    .$if(memberId !== undefined, (query) =>
      query.where("member.id", "=", memberId ?? ""),
    )
    .where(({ exists }) => exists(authorized));
  const details = members
    .leftJoin("users as account", "account.id", "member.user_id")
    .select([
      "member.id",
      "member.user_id",
      "member.email",
      "member.role",
      "member.status",
      "member.prior_active_status",
      "member.access_all",
      "member.created_at",
      "account.name",
      "account.avatar_color",
      "account.yubikey_config",
    ])
    .select((eb) => [
      eb("account.master_password_hash", "!=", "").as("has_master_password"),
      eb
        .or([
          eb("account.totp_secret", "!=", ""),
          eb("account.two_factor_email", "!=", ""),
          eb.exists(
            eb
              .selectFrom("webauthn_credentials as credential")
              .select("credential.id")
              .whereRef("credential.user_id", "=", "account.id")
              .where("credential.purpose", "=", "twoFactor"),
          ),
        ])
        .as("has_two_factor"),
    ])
    .orderBy("member.created_at");
  const grants = db
    .selectFrom("collection_members")
    .select([
      "org_member_id",
      "collection_id",
      "read_only",
      "hide_passwords",
      "manage",
    ])
    .where("org_member_id", "in", members.select("member.id"));
  const [snapshot, access] = await c
    .get("dbDialect")
    .batch([details, ...(includeCollections ? [grants] : [])]);
  if (!snapshot.rows.length) return null;
  const accessByMember = Map.groupBy(
    access?.rows ?? [],
    (access) => access.org_member_id,
  );
  return snapshot.rows.map((member) => ({
    id: member.id,
    userId: member.user_id,
    name: member.name,
    avatarColor: member.avatar_color,
    email: member.email,
    hasMasterPassword: Boolean(member.has_master_password),
    twoFactorEnabled:
      Boolean(member.has_two_factor) || userYubicoPublicIds(member).length > 0,
    role: member.role,
    status: member.status,
    revocationReason:
      member.status === "revoked" ? (member.prior_active_status ? 1 : 0) : null,
    accessAll: Boolean(member.access_all),
    collections: (accessByMember.get(member.id) ?? []).map((access) => ({
      id: access.collection_id,
      readOnly: Boolean(access.read_only),
      hidePasswords: Boolean(access.hide_passwords),
      manage: Boolean(access.manage),
    })),
    creationDate: toIso(member.created_at),
    object: "organizationUser",
  }));
}

type MemberDetails = NonNullable<
  Awaited<ReturnType<typeof organizationMembers>>
>[number];

const nativeMemberStatuses: Record<string, number> = {
  invited: 0,
  accepted: 1,
  confirmed: 2,
  revoked: -1,
};

function nativeOrganizationMember(member: MemberDetails, object: string) {
  return {
    ...member,
    type: organizationRoleType(member.role),
    status: nativeMemberStatuses[member.status] ?? -1,
    groups: [],
    permissions: organizationPermissions(member.role, member.accessAll),
    accessSecretsManager: false,
    resetPasswordEnrolled: false,
    object,
  };
}

export const listOrganizationMembers = factory.createHandlers(async (c) => {
  const data = await organizationMembers(c);
  if (!data) return errorResponse("Organization not found", 404);
  return c.json({ data, object: "list", continuationToken: null });
});

export const listNativeOrganizationMembers = factory.createHandlers(
  async (c) => {
    const members = await organizationMembers(c, {
      includeCollections:
        c.req.query("includeCollections")?.toLowerCase() === "true",
    });
    if (!members) return errorResponse("Organization not found", 404);
    return c.json({
      data: members.map((member) =>
        nativeOrganizationMember(member, "organizationUserUserDetails"),
      ),
      object: "list",
      continuationToken: null,
    });
  },
);

export const listNativeOrganizationMemberSummaries = factory.createHandlers(
  async (c) => {
    const rows = await c
      .get("db")
      .selectFrom("org_members as member")
      .leftJoin("users as account", "account.id", "member.user_id")
      .select([
        "member.id",
        "member.user_id",
        "member.role",
        "member.status",
        "account.name",
        "member.email",
      ])
      .where("member.org_id", "=", c.get("orgMember").org_id)
      .where(({ exists }) => exists(confirmedOrganizationActor(c)))
      .orderBy("member.created_at")
      .execute();
    if (!rows.length) return errorResponse("Organization not found", 404);
    return c.json({
      data: rows.map((member) => ({
        id: member.id,
        userId: member.user_id,
        name: member.name,
        email: member.email,
        type: organizationRoleType(member.role),
        status: nativeMemberStatuses[member.status] ?? -1,
        object: "organizationUserUserMiniDetails",
      })),
      object: "list",
      continuationToken: null,
    });
  },
);

export const getNativeOrganizationMember = factory.createHandlers(async (c) => {
  const members = await organizationMembers(c, {
    memberId: c.req.param("memberId") ?? "",
  });
  const member = members?.[0];
  return member
    ? c.json(nativeOrganizationMember(member, "organizationUserDetails"))
    : errorResponse("Member not found", 404);
});

export const inviteOrganizationMember = factory.createHandlers(
  vValidator("json", InviteOrganizationMemberSchema),
  async (c) => {
    const body = c.req.valid("json");
    const db = c.get("db");
    const orgId = c.get("orgMember").org_id;
    if (!canManageRole(c.get("orgMember").role, body.role)) {
      return errorResponse(
        "Cannot assign a role equal to or above your own",
        403,
      );
    }
    const access = await validateCollectionAccess(
      db,
      orgId,
      body.accessAll,
      body.collections,
    );
    if ("error" in access && access.error) {
      return errorResponse(
        access.error,
        access.error.includes("not found") ? 404 : 400,
      );
    }
    const target = await db
      .selectFrom("users")
      .select(["id", "email", "public_key"])
      .where("email", "=", body.email.toLowerCase())
      .where("status", "=", "active")
      .executeTakeFirst();
    if (!target?.public_key) {
      return errorResponse("User is not available for encrypted sharing", 404);
    }
    const ts = now();
    const memberId = crypto.randomUUID();
    const mutationToken = crypto.randomUUID();
    const collectionIds = JSON.stringify(
      access.collections.map((item) => item.id),
    );
    const [inserted] = await c.get("dbDialect").batch([
      db
        .insertInto("org_members")
        .columns([
          "id",
          "org_id",
          "user_id",
          "email",
          "role",
          "status",
          "access_all",
          "key",
          "created_at",
          "updated_at",
          "mutation_token",
        ])
        .expression(
          db
            .selectFrom("users as target_user")
            .select([
              sql<string>`${memberId}`.as("id"),
              sql<string>`${orgId}`.as("org_id"),
              "target_user.id as user_id",
              "target_user.email",
              sql<string>`${body.role}`.as("role"),
              sql<string>`'confirmed'`.as("status"),
              sql<number>`${body.accessAll ? 1 : 0}`.as("access_all"),
              sql<string>`${body.key}`.as("key"),
              sql<number>`${ts}`.as("created_at"),
              sql<number>`${ts}`.as("updated_at"),
              sql<string>`${mutationToken}`.as("mutation_token"),
            ])
            .where("target_user.id", "=", target.id)
            .where("target_user.email", "=", target.email)
            .where("target_user.status", "=", "active")
            .where("target_user.public_key", "=", target.public_key)
            .where(({ exists }) => exists(confirmedOrganizationActor(c)))
            .where(sql<boolean>`not exists (
							select 1 from org_members existing
							where existing.org_id = ${orgId}
							  and existing.email = ${target.email}
						)`)
            .$if(!body.accessAll, (query) =>
              query.where(sql<boolean>`not exists (
								select 1 from json_each(${collectionIds}) requested
								where not exists (
									select 1 from collections collection
									where collection.id = requested.value
									  and collection.org_id = ${orgId}
								)
							)`),
            ),
        ),
      ...access.collections.map((item) =>
        organizationMemberCollectionAccessQuery(
          db,
          memberId,
          item.id,
          item.readOnly,
          item.hidePasswords,
          mutationToken,
        ),
      ),
      organizationMemberInvitationRevisionQuery(
        db,
        memberId,
        c.get("user").id,
        mutationToken,
        ts,
      ),
      auditEventInsertQuery(
        db,
        {
          actorUserId: c.get("user").id,
          action: "organization.member.add",
          category: "org",
          targetType: "organizationMember",
          targetId: memberId,
          metadata: {
            ...auditRequestMetadata(c.req.raw),
            targetEmail: target.email,
          },
        },
        sql<boolean>`EXISTS (
					SELECT 1 FROM org_members
					WHERE id = ${memberId} AND mutation_token = ${mutationToken}
				)`,
        ts,
      ),
    ]);
    if (inserted.numAffectedRows !== 1n)
      return errorResponse("Member invitation changed or already exists", 409);
    notifyOrganizationMemberChange(c, [target.id]);
    return c.json(
      {
        id: memberId,
        email: target.email,
        role: body.role,
        status: "confirmed",
        accessAll: body.accessAll,
        object: "organizationUser",
      },
      201,
    );
  },
);

export function confirmedOrganizationActor(c: Context<HonoEnv>) {
  const actor = c.get("orgMember");
  const db = c.get("db");
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  return db
    .selectFrom("org_members as current_actor")
    .innerJoin("organizations as org", "org.id", "current_actor.org_id")
    .select("current_actor.id")
    .where("current_actor.id", "=", actor.id)
    .where("current_actor.org_id", "=", actor.org_id)
    .where("current_actor.user_id", "=", c.get("user").id)
    .where("current_actor.role", "=", actor.role)
    .where("current_actor.status", "=", "confirmed")
    .where(
      sql<boolean>`current_actor.mutation_token IS ${actor.mutation_token}`,
    )
    .where("org.deletion_requested_at", "is", null)
    .where(({ exists }) => exists(session));
}

function otherActiveOrganizationOwners(
  db: Kysely<DB>,
  orgId: string,
  memberId: string,
) {
  return db
    .selectFrom("org_members as member")
    .innerJoin("users as account", "account.id", "member.user_id")
    .select("member.id")
    .where("member.org_id", "=", orgId)
    .where("member.id", "!=", memberId)
    .where("member.role", "=", "owner")
    .where("member.status", "=", "confirmed")
    .where("account.status", "=", "active")
    .where("account.deletion_requested_at", "is", null);
}

async function saveOrganizationMember(
  c: Context<HonoEnv>,
  body: {
    role: "owner" | "admin" | "manager" | "member";
    accessAll?: boolean;
    collections: MemberCollection[];
    email?: string | null;
  },
  native: boolean,
) {
  const memberId = c.req.param("memberId");
  if (!memberId) return errorResponse("Member not found", 404);
  const db = c.get("db");
  const actor = c.get("orgMember");
  const target = await db
    .selectFrom("org_members")
    .selectAll()
    .where("id", "=", memberId)
    .where("org_id", "=", actor.org_id)
    .executeTakeFirst();
  const ownerCanEditOwners = native && actor.role === "owner";
  if (
    !target ||
    (!canManageRole(actor.role, target.role) &&
      !(ownerCanEditOwners && target.role === "owner"))
  )
    return errorResponse("Member not found", 404);
  if (
    !canManageRole(actor.role, body.role) &&
    !(ownerCanEditOwners && body.role === "owner")
  )
    return errorResponse(
      "Cannot assign a role equal to or above your own",
      403,
    );
  if (
    body.role === "owner" &&
    target.role !== "owner" &&
    target.status !== "confirmed"
  )
    return errorResponse("Confirm the member before granting ownership", 400);
  if (body.email && body.email !== target.email)
    return errorResponse(
      "Organization membership editing cannot change the account email",
      400,
    );

  const promotedToAdmin = body.role === "admin" && target.role !== "admin";
  const keepsFullAccess =
    body.role === target.role &&
    !body.collections.length &&
    target.access_all === 1;
  const accessAll =
    body.role === "owner" ||
    (body.accessAll ?? (promotedToAdmin || keepsFullAccess));
  const access = await validateCollectionAccess(
    db,
    actor.org_id,
    accessAll,
    body.collections,
    native,
  );
  if ("error" in access && access.error)
    return errorResponse(
      access.error,
      access.error.includes("not found") ? 404 : 400,
    );
  const assignments = JSON.stringify(
    access.collections.map((grant) => ({
      ...grant,
      manage: grant.manage ?? false,
    })),
  );
  const ts = now();
  const mutationToken = crypto.randomUUID();
  const committed = db
    .selectFrom("org_members")
    .select(["id", "org_id"])
    .where("id", "=", target.id)
    .where("mutation_token", "=", mutationToken);
  const demotesOwner =
    target.role === "owner" &&
    target.status === "confirmed" &&
    body.role !== "owner";
  const otherOwners = otherActiveOrganizationOwners(
    db,
    actor.org_id,
    target.id,
  );
  const [updated] = await c.get("dbDialect").batch([
    db
      .updateTable("org_members")
      .set({
        role: body.role,
        access_all: Number(accessAll),
        updated_at: sql<number>`MAX(updated_at + 1, ${ts})`,
        mutation_token: mutationToken,
      })
      .where("id", "=", target.id)
      .where("org_id", "=", actor.org_id)
      .where("role", "=", target.role)
      .where("status", "=", target.status)
      .where(sql<boolean>`mutation_token IS ${target.mutation_token}`)
      .where(({ exists }) => exists(confirmedOrganizationActor(c)))
      .$if(demotesOwner, (query) =>
        query.where(({ exists }) => exists(otherOwners)),
      )
      .where(sql<boolean>`NOT EXISTS (
        SELECT 1 FROM json_each(${assignments}) requested
        WHERE NOT EXISTS (
          SELECT 1 FROM collections collection
          WHERE collection.id = json_extract(requested.value, '$.id')
            AND collection.org_id = ${actor.org_id}
        )
      )`),
    db
      .deleteFrom("collection_members")
      .where("org_member_id", "=", target.id)
      .where(({ exists }) => exists(committed)),
    sql`
      INSERT INTO collection_members (collection_id, org_member_id, org_id, read_only, hide_passwords, manage)
      SELECT json_extract(grant.value, '$.id'), member.id, member.org_id,
        json_extract(grant.value, '$.readOnly'), json_extract(grant.value, '$.hidePasswords'),
        json_extract(grant.value, '$.manage')
      FROM ${committed.as("member")} CROSS JOIN json_each(${assignments}) grant
    `.compile(db),
    conditionalOrganizationMemberRevisionQuery(
      db,
      target.id,
      mutationToken,
      ts,
    ),
    auditEventInsertQuery(
      db,
      {
        actorUserId: c.get("user").id,
        action: "organization.member.update",
        category: "org",
        targetType: "organizationMember",
        targetId: target.id,
        metadata: auditRequestMetadata(c.req.raw),
      },
      sql<boolean>`EXISTS ${committed}`,
      ts,
    ),
  ]);
  if (updated.numAffectedRows !== 1n) {
    if (demotesOwner && !(await otherOwners.executeTakeFirst()))
      return errorResponse("The organization must keep an active owner", 400);
    return errorResponse("Member permissions changed concurrently", 409);
  }
  notifyOrganizationMemberChange(c, [target.user_id]);
  if (native) return c.body(null, 200);
  return c.json({
    id: target.id,
    email: target.email,
    role: body.role,
    status: target.status,
    accessAll,
    collections: access.collections,
    object: "organizationUser",
  });
}

export const updateOrganizationMember = factory.createHandlers(
  vValidator("json", UpdateOrganizationMemberSchema),
  (c) => saveOrganizationMember(c, c.req.valid("json"), false),
);

const nativeRoles = {
  0: "owner",
  1: "admin",
  2: "member",
  4: "manager",
} as const;
const collectionManagerPermissions = [
  "createNewCollections",
  "editAnyCollection",
  "deleteAnyCollection",
];

export function resolveNativeMemberRole(
  type: keyof typeof nativeRoles,
  requestedAccessAll?: boolean,
  permissions?: Record<string, boolean> | null,
) {
  const role = nativeRoles[type];
  if (role !== "manager") return { role, accessAll: requestedAccessAll };
  const enabled = Object.entries(permissions ?? {})
    .filter(([, value]) => value)
    .map(([permission]) => permission);
  const managesAll =
    enabled.length === collectionManagerPermissions.length &&
    collectionManagerPermissions.every((permission) =>
      enabled.includes(permission),
    );
  if (enabled.length && !managesAll)
    return {
      error:
        "Select all collection management permissions for the manager role",
    } as const;
  return { role, accessAll: requestedAccessAll ?? managesAll };
}

export const updateNativeOrganizationMember = factory.createHandlers(
  vValidator("json", NativeOrganizationMemberUpdateSchema),
  (c) => {
    const body = c.req.valid("json");
    const access = resolveNativeMemberRole(
      body.type,
      body.accessAll,
      body.permissions,
    );
    if (access.error !== undefined) return errorResponse(access.error, 400);
    return saveOrganizationMember(
      c,
      { ...body, ...access, collections: body.collections ?? [] },
      true,
    );
  },
);

type MemberOperation = "leave" | "remove" | "revoke" | "restore";
type MemberOperationError = { status: 400 | 404 | 409; error: string };

function restoredMemberStatus(member: Selectable<OrgMembers>) {
  const status =
    member.prior_active_status ??
    (member.user_id
      ? member.key?.trim()
        ? "confirmed"
        : "accepted"
      : "invited");
  // An invited member still needs to accept, and a confirmed member must
  // retain both the account binding and its wrapped organization key.
  if (status === "invited") return status;
  if (!member.user_id || (status === "confirmed" && !member.key?.trim()))
    return null;
  return status;
}

async function changeOrganizationMembers(
  c: Context<HonoEnv>,
  ids: string[],
  operation: MemberOperation,
  bulk: boolean,
) {
  const db = c.get("db");
  const actor = c.get("orgMember");
  const user = c.get("user");
  const leaves = operation === "leave";
  const deletesMembership = leaves || operation === "remove";
  const ownerLeaves = leaves && actor.role === "owner";
  const otherOwners = otherActiveOrganizationOwners(db, actor.org_id, actor.id);
  const targets = await db
    .selectFrom("org_members")
    .selectAll()
    .where("org_id", "=", actor.org_id)
    .where(textColumnInJson("id", ids))
    .execute();
  const failures = new Map<string, MemberOperationError>(
    ids.map((id) => [id, { status: 404, error: "Member not found" }]),
  );
  const changes = [];
  for (const target of targets) {
    // The committing actor must still be an active owner and cannot target
    // themselves here, so removing a co-owner always leaves that actor in place.
    const managesOtherOwner =
      actor.role === "owner" && target.role === "owner";
    if (leaves) {
      if (target.id !== actor.id) continue;
    } else if (
      target.id === actor.id ||
      (!canManageRole(actor.role, target.role) && !managesOtherOwner)
    ) {
      continue;
    }

    let status = target.status;
    if (operation === "revoke") {
      if (status === "revoked") {
        failures.set(target.id, {
          status: 400,
          error: "Member is already revoked",
        });
        continue;
      }
      status = "revoked";
    }
    if (operation === "restore") {
      if (status !== "revoked") {
        failures.set(target.id, {
          status: 400,
          error: "Member is not revoked",
        });
        continue;
      }
      const restored = restoredMemberStatus(target);
      if (!restored) {
        failures.set(target.id, {
          status: 409,
          error: "Member's previous access could not be restored",
        });
        continue;
      }
      status = restored;
    }
    failures.set(target.id, {
      status: 409,
      error: "Member changed during the operation",
    });
    changes.push({
      id: target.id,
      user_id: target.user_id,
      role: target.role,
      status: target.status,
      mutation_token: target.mutation_token,
      next_status: status,
      prior_active_status: operation === "revoke" ? target.status : null,
    });
  }
  if (!changes.length) return failures;

  const timestamp = now();
  const mutationToken = crypto.randomUUID();
  const expected = db
    .selectFrom(
      sql<{ value: string }>`json_each(${JSON.stringify(changes)})`.as(
        "expected",
      ),
    )
    .where(sql<boolean>`json_extract(expected.value, '$.id') = org_members.id`);
  const currentActor = confirmedOrganizationActor(c);
  const committed = db
    .selectFrom("org_members")
    .select(["id", "user_id"])
    .where("org_id", "=", actor.org_id)
    .where("mutation_token", "=", mutationToken);
  const action = operation === "remove" ? "delete" : operation;
  const [changed] = await c.get("dbDialect").batch([
    db
      .updateTable("org_members")
      .set({
        mutation_token: mutationToken,
        updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
      })
      .$if(!deletesMembership, (query) =>
        query.set({
          status: expected.select(
            sql<string>`json_extract(expected.value, '$.next_status')`.as(
              "status",
            ),
          ),
          prior_active_status: expected.select(
            sql<
              string | null
            >`json_extract(expected.value, '$.prior_active_status')`.as(
              "prior_active_status",
            ),
          ),
        }),
      )
      .where("org_id", "=", actor.org_id)
      .where(
        textColumnInJson(
          "id",
          changes.map(({ id }) => id),
        ),
      )
      .where(({ exists }) => exists(currentActor))
      .$if(ownerLeaves, (query) =>
        query.where(({ exists }) => exists(otherOwners)),
      )
      .where(({ exists }) =>
        exists(
          expected.select(sql<number>`1`.as("found")).where(sql<boolean>`
        org_members.mutation_token IS json_extract(expected.value, '$.mutation_token')
        AND org_members.user_id IS json_extract(expected.value, '$.user_id')
        AND org_members.status = json_extract(expected.value, '$.status')
        AND org_members.role = json_extract(expected.value, '$.role')
      `),
        ),
      )
      .returning(["id", "user_id"]),
    sql`
      INSERT INTO user_revisions (user_id, revision_date)
      SELECT DISTINCT member.user_id, ${timestamp}
      FROM ${committed.as("member")}
      WHERE member.user_id IS NOT NULL
      ON CONFLICT(user_id) DO UPDATE SET
        revision_date = MAX(user_revisions.revision_date + 1, excluded.revision_date)
    `.compile(db),
    auditEventInsertQuery(
      db,
      {
        actorUserId: user.id,
        action: `organization.member.${action}${bulk ? ".bulk" : ""}`,
        category: "org",
        level: operation === "restore" ? "info" : "warning",
        targetType: bulk ? "organization" : "organizationMember",
        targetId: bulk ? actor.org_id : ids[0],
        metadata: auditRequestMetadata(c.req.raw),
      },
      sql<boolean>`EXISTS ${committed}`,
      timestamp,
    ),
    ...(deletesMembership
      ? [
          db
            .deleteFrom("org_members")
            .where("org_id", "=", actor.org_id)
            .where("mutation_token", "=", mutationToken),
        ]
      : []),
  ]);
  for (const member of changed.rows) failures.delete(member.id);
  notifyOrganizationMemberChange(c, changed.rows.map(({ user_id }) => user_id));
  if (
    ownerLeaves &&
    failures.get(actor.id)?.status === 409 &&
    !(await otherOwners.executeTakeFirst())
  ) {
    failures.set(actor.id, {
      status: 400,
      error: "The organization must keep an active owner",
    });
  }
  return failures;
}

export const leaveOrganization = factory.createHandlers(async (c) => {
  const memberId = c.get("orgMember").id;
  const failures = await changeOrganizationMembers(
    c,
    [memberId],
    "leave",
    false,
  );
  const failure = failures.get(memberId);
  return failure
    ? errorResponse(failure.error, failure.status)
    : c.body(null, 200);
});

function organizationMemberOperation(operation: MemberOperation) {
  return factory.createHandlers(async (c) => {
    const memberId = c.req.param("memberId");
    if (!memberId) return errorResponse("Member not found", 404);
    const result = await changeOrganizationMembers(
      c,
      [memberId],
      operation,
      false,
    );
    const failure = result.get(memberId);
    return failure
      ? errorResponse(failure.error, failure.status)
      : c.body(null, 204);
  });
}

function bulkOrganizationMemberOperation(operation: MemberOperation) {
  return factory.createHandlers(
    vValidator("json", OrganizationPublicKeysSchema),
    async (c) => {
      const ids = [...new Set(c.req.valid("json").ids)];
      const failures = await changeOrganizationMembers(c, ids, operation, true);
      return c.json({
        data: ids.map((id) => ({
          id,
          error: failures.get(id)?.error ?? "",
          object: "OrganizationBulkConfirmResponseModel",
        })),
        object: "list",
        continuationToken: null,
      });
    },
  );
}

export const removeOrganizationMember = organizationMemberOperation("remove");
export const revokeOrganizationMember = organizationMemberOperation("revoke");
export const restoreOrganizationMember = organizationMemberOperation("restore");
export const bulkRemoveOrganizationMembers =
  bulkOrganizationMemberOperation("remove");
export const bulkRevokeOrganizationMembers =
  bulkOrganizationMemberOperation("revoke");
export const bulkRestoreOrganizationMembers =
  bulkOrganizationMemberOperation("restore");
