import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { type Kysely, type Selectable, sql } from "kysely";
import { isDemoRuntime } from "../demo/policy";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import {
  NativeOrganizationInviteSchema,
  OrganizationBulkConfirmSchema,
  OrganizationEmailInviteSchema,
  OrganizationInviteAcceptSchema,
  OrganizationInviteConfirmSchema,
  OrganizationInvitePreviewSchema,
  OrganizationPublicKeysSchema,
} from "../schemas/organizations";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { hashCredential } from "../services/credential-protection";
import { type EdgewardenBatchQuery } from "../services/db/d1-dialect";
import { organizationMemberInvitationRevisionQuery } from "../services/db/batch";
import { textColumnInJson } from "../services/db/json-array";
import {
  resolveEmailSettings,
  scheduleTransactionalEmail,
} from "../services/email";
import {
  organizationInvitationEmail,
  organizationMembershipEmail,
} from "../services/invitation-email";
import { notifyOrganizationMemberChange } from "../services/organizations/notifications";
import { inviteConsumptionLockKey } from "../services/registration-policy";
import type { DB, OrgMembers } from "../types/db";
import { errorResponse } from "../utils/response";
import { now, toIso } from "../utils/time";
import {
  canManageRole,
  resolveNativeMemberRole,
  validateCollectionAccess,
} from "./organization-members";

const INVITATION_TTL = 5 * 86_400;
const RESEND_INTERVAL = 60;
type Member = Selectable<OrgMembers>;
type InvitationAccess = {
  role: "owner" | "admin" | "manager" | "member";
  accessAll: boolean;
  collections?: {
    id: string;
    readOnly: boolean;
    hidePasswords: boolean;
    manage: boolean;
  }[];
};

function canManageInvitationRole(actorRole: string, inviteeRole: string) {
  return (
    canManageRole(actorRole, inviteeRole) ||
    (actorRole === "owner" && inviteeRole === "owner")
  );
}

function activeActor(db: Kysely<DB>, actor: Member) {
  return db
    .selectFrom("org_members as invite_actor")
    .innerJoin(
      "organizations as invite_org",
      "invite_org.id",
      "invite_actor.org_id",
    )
    .select("invite_actor.id")
    .where("invite_actor.id", "=", actor.id)
    .where("invite_actor.org_id", "=", actor.org_id)
    .where("invite_actor.role", "=", actor.role)
    .where("invite_actor.status", "=", "confirmed")
    .where("invite_org.deletion_requested_at", "is", null)
    .where("invite_actor.mutation_token", "is", actor.mutation_token);
}

async function createInvitation() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return { token, code: await hashCredential(token) };
}

async function canSendInvitation(c: Context<HonoEnv>) {
  return (
    !isDemoRuntime(c.env) &&
    Boolean((await resolveEmailSettings(c.get("db"), c.env)).activeProvider)
  );
}

function mailInvitation(
  c: Context<HonoEnv>,
  member: { id: string; email: string; organizationName: string },
  token: string,
  expiresAt: number,
) {
  const url = new URL("/register", c.req.url);
  url.hash = new URLSearchParams({
    invite: token,
    email: member.email,
    organizationMember: member.id,
  }).toString();
  scheduleTransactionalEmail(c.executionCtx, c.env, () =>
    organizationInvitationEmail({
      to: member.email,
      organizationName: member.organizationName,
      inviteLink: url.toString(),
      expiresAt: toIso(expiresAt),
    }),
  );
}

async function inviteMembers(
  c: Context<HonoEnv>,
  emails: string[],
  access: InvitationAccess,
) {
  const db = c.get("db");
  const actor = c.get("orgMember");
  if (!canManageInvitationRole(actor.role, access.role))
    return errorResponse("You do not have permission to invite this role", 403);
  const collections = access.collections ?? [];
  if (collections.some((item) => item.manage))
    return errorResponse("Collection management grants are not supported", 400);
  const organization = await db
    .selectFrom("organizations")
    .select("name")
    .where("id", "=", actor.org_id)
    .executeTakeFirst();
  if (!organization) return errorResponse("Organization not found", 404);
  if (!(await canSendInvitation(c)))
    return errorResponse("Organization invitation email is unavailable.", 400);

  const normalized = [...new Set(emails.map((email) => email.toLowerCase()))];
  const duplicate = await db
    .selectFrom("org_members")
    .select("id")
    .where("org_id", "=", actor.org_id)
    .where(textColumnInJson("email", normalized))
    .executeTakeFirst();
  if (duplicate)
    return errorResponse(
      "One of the addresses is already a member or invited",
      409,
    );
  const collectionAccess = collections.length
    ? await validateCollectionAccess(
        db,
        actor.org_id,
        access.accessAll,
        collections,
      )
    : { collections: [] };
  if ("error" in collectionAccess && collectionAccess.error)
    return errorResponse(collectionAccess.error, 404);
  const grants = JSON.stringify(collectionAccess.collections);
  const records = await Promise.all(
    normalized.map(async (email) => ({
      email,
      id: crypto.randomUUID(),
      ...(await createInvitation()),
    })),
  );
  const timestamp = now();
  const expiresAt = timestamp + INVITATION_TTL;
  const statements: EdgewardenBatchQuery[] = [];
  for (const record of records) {
    statements.push(
      sql`
        INSERT INTO org_members (id, org_id, email, role, status, access_all, created_at, updated_at)
        SELECT ${record.id}, ${actor.org_id}, ${record.email}, ${access.role}, 'invited',
               ${access.accessAll ? 1 : 0}, ${timestamp}, ${timestamp}
        WHERE EXISTS ${activeActor(db, actor)}
          AND NOT EXISTS (
            SELECT 1 FROM json_each(${grants}) grant_row
            WHERE NOT EXISTS (
              SELECT 1 FROM collections
              WHERE id = json_extract(grant_row.value, '$.id') AND org_id = ${actor.org_id}
            )
          )
      `.compile(db),
      sql`
        INSERT INTO organization_invitations (member_id, code, created_at, expires_at)
        SELECT id, ${record.code}, ${timestamp}, ${expiresAt}
        FROM org_members WHERE id = ${record.id}
      `.compile(db),
      sql`
        INSERT INTO collection_members (collection_id, org_member_id, org_id, read_only, hide_passwords)
        SELECT json_extract(grant_row.value, '$.id'), member.id, member.org_id,
               json_extract(grant_row.value, '$.readOnly'), json_extract(grant_row.value, '$.hidePasswords')
        FROM org_members member, json_each(${grants}) grant_row
        WHERE member.id = ${record.id}
      `.compile(db),
      auditEventInsertQuery(
        db,
        {
          actorUserId: c.get("user").id,
          action: "organization.member.invite",
          category: "org",
          targetType: "organizationMember",
          targetId: record.id,
          metadata: auditRequestMetadata(c.req.raw),
        },
        sql<boolean>`EXISTS (SELECT 1 FROM org_members WHERE id = ${record.id})`,
        timestamp,
      ),
    );
  }
  try {
    await c.get("dbDialect").batch(statements);
  } catch (error) {
    const nowDuplicate = await db
      .selectFrom("org_members")
      .select("id")
      .where("org_id", "=", actor.org_id)
      .where(textColumnInJson("email", normalized))
      .executeTakeFirst();
    if (nowDuplicate)
      return errorResponse(
        "One of the addresses is already a member or invited",
        409,
      );
    throw error;
  }
  const created = await db
    .selectFrom("organization_invitations")
    .select("member_id")
    .where(
      textColumnInJson(
        "member_id",
        records.map((record) => record.id),
      ),
    )
    .execute();
  if (created.length !== records.length)
    return errorResponse(
      "Your access or the selected collections changed. Try again.",
      409,
    );
  for (const record of records)
    mailInvitation(
      c,
      { ...record, organizationName: organization.name },
      record.token,
      expiresAt,
    );
  return c.body(null, 200);
}

export const inviteOrganizationMembers = factory.createHandlers(
  vValidator("json", NativeOrganizationInviteSchema),
  (c) => {
    const body = c.req.valid("json");
    const access = resolveNativeMemberRole(
      body.type,
      body.accessAll,
      body.permissions,
    );
    if (access.error !== undefined) return errorResponse(access.error, 400);
    return inviteMembers(c, body.emails, {
      role: access.role,
      accessAll:
        access.role === "owner" ||
        (access.accessAll ?? access.role === "admin"),
      collections: body.collections,
    });
  },
);

export const inviteOrganizationMemberByEmail = factory.createHandlers(
  vValidator("json", OrganizationEmailInviteSchema),
  (c) => {
    const body = c.req.valid("json");
    return inviteMembers(c, [body.email], body);
  },
);

async function resendInvitation(c: Context<HonoEnv>, memberId: string) {
  const db = c.get("db");
  const actor = c.get("orgMember");
  const member = await db
    .selectFrom("org_members as member")
    .innerJoin("organizations as org", "org.id", "member.org_id")
    .select([
      "member.id",
      "member.email",
      "member.role",
      "member.status",
      "org.name as organizationName",
    ])
    .where("member.id", "=", memberId)
    .where("member.org_id", "=", actor.org_id)
    .executeTakeFirst();
  if (
    !member ||
    member.status !== "invited" ||
    !canManageInvitationRole(actor.role, member.role)
  )
    return errorResponse("Pending invitation not found", 404);
  if (!(await canSendInvitation(c)))
    return errorResponse("Organization invitation email is unavailable.", 400);
  const { token, code } = await createInvitation();
  const timestamp = now();
  const expiresAt = timestamp + INVITATION_TTL;
  const issued = await sql<{ member_id: string }>`
    INSERT INTO organization_invitations (member_id, code, created_at, expires_at)
    SELECT id, ${code}, ${timestamp}, ${expiresAt} FROM org_members
    WHERE id = ${memberId} AND org_id = ${actor.org_id} AND role = ${member.role}
      AND status = 'invited' AND EXISTS ${activeActor(db, actor)}
    ON CONFLICT(member_id) DO UPDATE SET
      code = excluded.code, created_at = excluded.created_at, expires_at = excluded.expires_at
    WHERE organization_invitations.created_at <= ${timestamp - RESEND_INTERVAL}
    RETURNING member_id
  `.execute(db);
  if (!issued.rows.length)
    return errorResponse(
      "Wait one minute before resending an invitation.",
      409,
    );
  mailInvitation(c, member, token, expiresAt);
  return c.body(null, 200);
}

export const resendOrganizationInvitation = factory.createHandlers((c) =>
  resendInvitation(c, c.req.param("memberId") ?? ""),
);

async function bulkInvitationResult(id: string, response: Response) {
  const body = response.ok ? null : await response.json<{ message?: string }>();
  return {
    id,
    error: body
      ? (body.message ?? "Organization invitation could not be updated")
      : null,
    object: "OrganizationBulkConfirmResponseModel",
  };
}

export const resendOrganizationInvitations = factory.createHandlers(
  vValidator("json", OrganizationPublicKeysSchema),
  async (c) => {
    const data = [];
    for (const id of new Set(c.req.valid("json").ids)) {
      data.push(await bulkInvitationResult(id, await resendInvitation(c, id)));
    }
    return c.json({ data, object: "list", continuationToken: null });
  },
);

export const previewOrganizationInvitation = factory.createHandlers(
  vValidator("json", OrganizationInvitePreviewSchema),
  async (c) => {
    const { memberId, token } = c.req.valid("json");
    const invite = await c
      .get("db")
      .selectFrom("organization_invitations as invitation")
      .innerJoin("org_members as member", "member.id", "invitation.member_id")
      .innerJoin("organizations as org", "org.id", "member.org_id")
      .select([
        "org.id as organizationId",
        "org.name as organizationName",
        "member.email",
      ])
      .where("invitation.member_id", "=", memberId)
      .where("invitation.code", "=", await hashCredential(token))
      .where("invitation.expires_at", ">", now())
      .where("member.email", "=", c.get("user").email)
      .where("member.status", "=", "invited")
      .where("org.deletion_requested_at", "is", null)
      .executeTakeFirst();
    return invite
      ? c.json(invite)
      : errorResponse("Invitation is invalid or has expired.", 404);
  },
);

export const acceptOrganizationInvitation = factory.createHandlers(
  vValidator("json", OrganizationInviteAcceptSchema),
  async (c) => {
    const db = c.get("db");
    const memberId = c.req.param("memberId") ?? "";
    const orgId = c.req.param("orgId") ?? "";
    const user = c.get("user");
    if (!user.public_key)
      return errorResponse("Invitation is invalid or has expired.", 404);
    const code = await hashCredential(c.req.valid("json").token);
    const timestamp = now();
    const mutationToken = crypto.randomUUID();
    const [accepted, , , , managers] = await c.get("dbDialect").batch([
      db
        .updateTable("org_members")
        .set({
          user_id: user.id,
          status: "accepted",
          updated_at: timestamp,
          mutation_token: mutationToken,
        })
        .where("id", "=", memberId)
        .where("org_id", "=", orgId)
        .where("email", "=", user.email)
        .where("status", "=", "invited")
        .where("user_id", "is", null)
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("organizations")
              .select("id")
              .where("id", "=", orgId)
              .where("deletion_requested_at", "is", null),
          ),
        )
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("organization_invitations")
              .select("member_id")
              .where("member_id", "=", memberId)
              .where("code", "=", code)
              .where("expires_at", ">", timestamp),
          ),
        ),
      db
        .deleteFrom("organization_invitations")
        .where("member_id", "=", memberId)
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("org_members")
              .select("id")
              .where("id", "=", memberId)
              .where("mutation_token", "=", mutationToken),
          ),
        ),
      db
        .deleteFrom("config")
        .where("key", "=", inviteConsumptionLockKey(code))
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("org_members")
              .select("id")
              .where("id", "=", memberId)
              .where("mutation_token", "=", mutationToken),
          ),
        ),
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: "organization.member.accept",
          category: "org",
          targetType: "organizationMember",
          targetId: memberId,
          metadata: auditRequestMetadata(c.req.raw),
        },
        sql<boolean>`EXISTS (SELECT 1 FROM org_members WHERE id = ${memberId} AND mutation_token = ${mutationToken})`,
        timestamp,
      ),
      db
        .selectFrom("org_members as manager")
        .innerJoin("users as account", "account.id", "manager.user_id")
        .select("account.email")
        .where("manager.org_id", "=", orgId)
        .where("manager.status", "=", "confirmed")
        .where("manager.role", "in", ["owner", "admin"])
        .where("account.status", "=", "active"),
    ]);
    if (accepted.numAffectedRows !== 1n)
      return errorResponse("Invitation is invalid or has expired.", 404);
    if (!isDemoRuntime(c.env)) {
      for (const { email } of managers.rows) {
        scheduleTransactionalEmail(c.executionCtx, c.env, () =>
          organizationMembershipEmail(email, "accepted"),
        );
      }
    }
    return c.body(null, 200);
  },
);

export const organizationMemberPublicKeys = factory.createHandlers(
  vValidator("json", OrganizationPublicKeysSchema),
  async (c) => {
    const keys = await c
      .get("db")
      .selectFrom("org_members as member")
      .innerJoin("users as user", "user.id", "member.user_id")
      .select([
        "member.id",
        "member.user_id as userId",
        "user.public_key as key",
      ])
      .where("member.org_id", "=", c.get("orgMember").org_id)
      .where("member.status", "in", ["accepted", "confirmed"])
      .where("user.status", "=", "active")
      .where("user.public_key", "is not", null)
      .where(textColumnInJson("member.id", c.req.valid("json").ids))
      .execute();
    return c.json({
      object: "list",
      continuationToken: null,
      data: keys.map((row) => ({
        ...row,
        object: "organizationUserPublicKeyResponseModel",
      })),
    });
  },
);

async function confirmInvitation(
  c: Context<HonoEnv>,
  memberId: string,
  key: string,
  publicKey?: string,
) {
  const db = c.get("db");
  const actor = c.get("orgMember");
  const target = await db
    .selectFrom("org_members as member")
    .innerJoin("users as user", "user.id", "member.user_id")
    .select([
      "member.role",
      "member.user_id",
      "member.mutation_token",
      "user.public_key",
      "user.email",
    ])
    .where("member.id", "=", memberId)
    .where("member.org_id", "=", actor.org_id)
    .where("member.status", "=", "accepted")
    .where("user.status", "=", "active")
    .executeTakeFirst();
  if (
    !target?.public_key ||
    !target.user_id ||
    !canManageInvitationRole(actor.role, target.role)
  )
    return errorResponse("Accepted invitation not found", 404);
  if (publicKey && publicKey !== target.public_key)
    return errorResponse("The invitee's public key changed. Try again.", 409);
  const timestamp = now();
  const mutationToken = crypto.randomUUID();
  const [confirmed] = await c.get("dbDialect").batch([
    db
      .updateTable("org_members")
      .set({
        key,
        status: "confirmed",
        updated_at: timestamp,
        mutation_token: mutationToken,
      })
      .where("id", "=", memberId)
      .where("org_id", "=", actor.org_id)
      .where("role", "=", target.role)
      .where("status", "=", "accepted")
      .where("user_id", "=", target.user_id)
      .where("mutation_token", "is", target.mutation_token)
      .where((eb) => eb.exists(activeActor(db, actor)))
      .where((eb) =>
        eb.exists(
          db
            .selectFrom("users")
            .select("id")
            .where("users.id", "=", target.user_id)
            .where("users.public_key", "=", target.public_key)
            .where("users.status", "=", "active")
            .where("users.deletion_requested_at", "is", null),
        ),
      ),
    organizationMemberInvitationRevisionQuery(
      db,
      memberId,
      c.get("user").id,
      mutationToken,
      timestamp,
    ),
    auditEventInsertQuery(
      db,
      {
        actorUserId: c.get("user").id,
        action: "organization.member.confirm",
        category: "org",
        targetType: "organizationMember",
        targetId: memberId,
        metadata: auditRequestMetadata(c.req.raw),
      },
      sql<boolean>`EXISTS (SELECT 1 FROM org_members WHERE id = ${memberId} AND mutation_token = ${mutationToken})`,
      timestamp,
    ),
  ]);
  if (confirmed.numAffectedRows !== 1n)
    return errorResponse("The invitation changed. Try again.", 409);
  notifyOrganizationMemberChange(c, target.user_id);
  if (!isDemoRuntime(c.env)) {
    scheduleTransactionalEmail(c.executionCtx, c.env, () =>
      organizationMembershipEmail(target.email, "confirmed"),
    );
  }
  return c.body(null, 200);
}

export const confirmOrganizationInvitation = factory.createHandlers(
  vValidator("json", OrganizationInviteConfirmSchema),
  (c) => {
    const { key, publicKey } = c.req.valid("json");
    return confirmInvitation(c, c.req.param("memberId") ?? "", key, publicKey);
  },
);

export const confirmOrganizationInvitations = factory.createHandlers(
  vValidator("json", OrganizationBulkConfirmSchema),
  async (c) => {
    const data = [];
    for (const { id, key } of c.req.valid("json").keys) {
      data.push(
        await bulkInvitationResult(id, await confirmInvitation(c, id, key)),
      );
    }
    return c.json({ data, object: "list", continuationToken: null });
  },
);
