import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { sql } from "kysely";
import type { HonoEnv } from "../env";
import { createEmergencyInvitation } from "./emergency-access-invitations";
import { factory } from "../http/factory";
import {
  EmergencyAccessConfirmSchema,
  EmergencyAccessInviteSchema,
  EmergencyAccessPasswordSchema,
  EmergencyAccessUpdateSchema,
  emergencyAccessType,
} from "../schemas/emergency-access";
import { notifyRevokedAccountSessions } from "../services/account-logout";
import { safeWriteAuditEvent } from "../services/audit";
import { hashPasswordServer, sessionIdentityQuery } from "../services/auth";
import { cipherToResponse } from "../services/ciphers/presentation";
import {
  conditionalDeviceTrustTokenDeletionQuery,
  conditionalPendingAuthRequestDeletionQuery,
  conditionalRefreshTokenDeletionQuery,
  conditionalTwoFactorCredentialDeletionQuery,
  conditionalUserRevisionQuery,
  emergencyGrantRevisions,
  isRevisionGuardFailure,
  revisionQuery,
} from "../services/db/batch";
import { emergencyAccessEmail } from "../services/emergency-access-email";
import {
  approveDueEmergencyAccess,
  EmergencyAccessStatus as Status,
  notifyEmergencyAccessTimeouts,
} from "../services/emergency-access-recovery";
import {
  resolveEmailSettings,
  scheduleTransactionalEmail,
} from "../services/email";
import { loadRegistrationPolicy } from "../services/registration-policy";
import type { EmergencyAccessInvitations } from "../types/db";
import { buildDirectUploadUrl, getSafeJwtSecret } from "../utils/direct-upload";
import { createAttachmentDownloadToken } from "../utils/jwt";
import { errorResponse } from "../utils/response";
import { now, toIso } from "../utils/time";

function pendingResponse(row: EmergencyAccessInvitations) {
  return {
    id: row.id,
    granteeId: row.recipient_id,
    email: row.email,
    name: null,
    type: row.type,
    status: Status.Invited,
    waitTimeDays: row.wait_time_days,
    recoveryInitiatedDate: null,
    avatarColor: null,
    object: "emergencyAccessGranteeDetails",
  };
}

type EmergencyRow = {
  id: string;
  grantor_id: string;
  grantee_id: string;
  key_encrypted: string | null;
  type: number;
  status: number;
  wait_time_days: number;
  recovery_initiated_at: number | null;
  created_at: number;
  updated_at: number;
};

async function approveExpired(c: Context<HonoEnv>, accessId?: string) {
  const approved = await approveDueEmergencyAccess(
    c.get("db"),
    c.get("dbDialect"),
    { userId: c.get("user").id, accessId },
  );
  if (approved.length)
    c.executionCtx.waitUntil(
      notifyEmergencyAccessTimeouts(c.env, approved, c.req.url),
    );
}

function baseResponse(row: EmergencyRow) {
  return {
    id: row.id,
    status: row.status,
    type: row.type,
    waitTimeDays: row.wait_time_days,
    recoveryInitiatedDate: row.recovery_initiated_at
      ? toIso(row.recovery_initiated_at)
      : null,
    object: "emergencyAccess",
  };
}

function emergencyGrant(c: Context<HonoEnv>) {
  const db = c.get("db");
  return db
    .selectFrom("emergency_access")
    .where("id", "=", c.req.param("id") ?? "")
    .where(({ exists }) =>
      exists(sessionIdentityQuery(db, c.get("payload")).select("id")),
    );
}

function pendingEmergencyGrant(c: Context<HonoEnv>) {
  const db = c.get("db");
  return db
    .selectFrom("emergency_access_invitations")
    .where("id", "=", c.req.param("id") ?? "")
    .where("grantor_id", "=", c.get("user").id)
    .where(({ exists }) =>
      exists(sessionIdentityQuery(db, c.get("payload")).select("id")),
    );
}

export const listTrustedEmergencyContacts = factory.createHandlers(
  async (c) => {
    const user = c.get("user");
    const db = c.get("db");
    await approveExpired(c);
    const pending = await db
      .selectFrom("emergency_access_invitations")
      .selectAll()
      .where("grantor_id", "=", user.id)
      .orderBy("created_at", "asc")
      .execute();
    const rows = await db
      .selectFrom("emergency_access as access")
      .innerJoin("users as grantee", "grantee.id", "access.grantee_id")
      .select([
        "access.id",
        "access.status",
        "access.type",
        "access.wait_time_days",
        "access.recovery_initiated_at",
        "access.created_at",
        "access.updated_at",
        "access.grantor_id",
        "access.grantee_id",
        "access.key_encrypted",
        "grantee.email",
        "grantee.name",
        "grantee.avatar_color",
      ])
      .where("access.grantor_id", "=", user.id)
      .orderBy("access.created_at", "asc")
      .execute();
    return c.json({
      data: [
        ...pending.map(pendingResponse),
        ...rows.map((row) => ({
          ...baseResponse(row),
          granteeId: row.grantee_id,
          email: row.email,
          name: row.name,
          avatarColor: row.avatar_color,
          object: "emergencyAccessGranteeDetails",
        })),
      ],
      object: "list",
      continuationToken: null,
    });
  },
);

export const listGrantedEmergencyAccess = factory.createHandlers(async (c) => {
  const user = c.get("user");
  const db = c.get("db");
  await approveExpired(c);
  const rows = await db
    .selectFrom("emergency_access as access")
    .innerJoin("users as grantor", "grantor.id", "access.grantor_id")
    .select([
      "access.id",
      "access.status",
      "access.type",
      "access.wait_time_days",
      "access.recovery_initiated_at",
      "access.created_at",
      "access.updated_at",
      "access.grantor_id",
      "access.grantee_id",
      "access.key_encrypted",
      "grantor.email",
      "grantor.name",
      "grantor.avatar_color",
    ])
    .where("access.grantee_id", "=", user.id)
    .orderBy("access.created_at", "asc")
    .execute();
  return c.json({
    data: rows.map((row) => ({
      ...baseResponse(row),
      grantorId: row.grantor_id,
      email: row.email,
      name: row.name,
      avatarColor: row.avatar_color,
      object: "emergencyAccessGrantorDetails",
    })),
    object: "list",
    continuationToken: null,
  });
});

export const getEmergencyAccess = factory.createHandlers(async (c) => {
  const id = c.req.param("id") ?? "";
  await approveExpired(c, id);
  const row = await c
    .get("db")
    .selectFrom("emergency_access as access")
    .innerJoin("users as grantee", "grantee.id", "access.grantee_id")
    .select([
      "access.id",
      "access.status",
      "access.type",
      "access.wait_time_days",
      "access.recovery_initiated_at",
      "access.created_at",
      "access.updated_at",
      "access.grantor_id",
      "access.grantee_id",
      "access.key_encrypted",
      "grantee.email",
      "grantee.name",
      "grantee.avatar_color",
    ])
    .where("access.id", "=", id)
    .where("access.grantor_id", "=", c.get("user").id)
    .executeTakeFirst();
  if (!row) {
    const pending = await c
      .get("db")
      .selectFrom("emergency_access_invitations")
      .selectAll()
      .where("id", "=", id)
      .where("grantor_id", "=", c.get("user").id)
      .executeTakeFirst();
    return pending
      ? c.json(pendingResponse(pending))
      : errorResponse("Emergency access not found.", 404);
  }
  return c.json({
    ...baseResponse(row),
    granteeId: row.grantee_id,
    email: row.email,
    name: row.name,
    avatarColor: row.avatar_color,
    object: "emergencyAccessGranteeDetails",
  });
});

export const inviteEmergencyContact = factory.createHandlers(
  vValidator("json", EmergencyAccessInviteSchema),
  async (c) => {
    const body = c.req.valid("json");
    const grantor = c.get("user");
    if (body.email === grantor.email)
      return errorResponse(
        "You cannot set yourself as an emergency contact.",
        400,
      );
    const db = c.get("db");
    const grantee = await db
      .selectFrom("users")
      .select(["id", "email", "name"])
      .where("email", "=", body.email)
      .where("status", "=", "active")
      .where("deletion_requested_at", "is", null)
      .executeTakeFirst();
    if ((await resolveEmailSettings(db, c.env)).activeProvider) {
      if (!grantee) {
        const policy = await loadRegistrationPolicy(db, c.env);
        if (!policy.signupsAllowed && !policy.invitationsAllowed)
          return errorResponse(
            "Registration is disabled for new emergency contacts.",
            403,
          );
      }
      return createEmergencyInvitation(
        c,
        { ...body, type: emergencyAccessType(body.type) },
        grantee?.id ?? null,
      );
    }
    if (!grantee)
      return errorResponse(
        "Emergency contact must already have an account on this server.",
        404,
      );
    const timestamp = now();
    const pending = await db
      .selectFrom("emergency_access_invitations")
      .select("id")
      .where("grantor_id", "=", grantor.id)
      .where("email", "=", grantee.email)
      .executeTakeFirst();
    if (pending)
      return errorResponse("This user is already an emergency contact.", 409);
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const activeContact = db
      .selectFrom("users")
      .select("id")
      .where("id", "=", grantee.id)
      .where("email", "=", grantee.email)
      .where("status", "=", "active")
      .where("deletion_requested_at", "is", null);
    try {
      await c.get("dbDialect").batch([
        revisionQuery(
          db,
          grantor.id,
          timestamp,
          sql<boolean>`EXISTS ${session} AND EXISTS ${activeContact}`,
        ),
        db.insertInto("emergency_access").values({
          id: crypto.randomUUID(),
          grantor_id: grantor.id,
          grantee_id: grantee.id,
          key_encrypted: null,
          type: emergencyAccessType(body.type),
          status: Status.Accepted,
          wait_time_days: body.waitTimeDays,
          recovery_initiated_at: null,
          created_at: timestamp,
          updated_at: timestamp,
        }),
        revisionQuery(db, grantee.id, timestamp),
      ]);
    } catch (error) {
      if (isRevisionGuardFailure(error))
        return errorResponse(
          "Emergency contact or device session changed.",
          409,
        );
      if (String(error).toLowerCase().includes("unique"))
        return errorResponse("This user is already an emergency contact.", 409);
      throw error;
    }
    await safeWriteAuditEvent(db, {
      actorUserId: grantor.id,
      action: "emergency_access.invite",
      category: "auth",
      targetType: "user",
      targetId: grantee.id,
      metadata: {
        targetEmail: grantee.email,
        type: emergencyAccessType(body.type),
      },
    });
    scheduleTransactionalEmail(c.executionCtx, c.env, (settings) =>
      emergencyAccessEmail({
        event: "invited",
        to: grantee.email,
        actorName: grantor.name,
        actorEmail: grantor.email,
        requestUrl: c.req.url,
        privacyMode: settings.privacyMode,
      }),
    );
    return new Response(null, { status: 200 });
  },
);

export const confirmEmergencyContact = factory.createHandlers(
  vValidator("json", EmergencyAccessConfirmSchema),
  async (c) => {
    const body = c.req.valid("json");
    const user = c.get("user");
    const db = c.get("db");
    const timestamp = now();
    const eligible = emergencyGrant(c)
      .where("grantor_id", "=", user.id)
      .where("status", "=", Status.Accepted);
    const [, changed] = await c.get("dbDialect").batch([
      emergencyGrantRevisions(
        db,
        eligible.select(["grantor_id", "grantee_id"]),
        timestamp,
      ),
      db
        .updateTable("emergency_access")
        .set({
          status: Status.Confirmed,
          key_encrypted: body.key,
          updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
        })
        .where("id", "in", eligible.select("id"))
        .returningAll(),
    ]);
    const row = changed.rows[0];
    if (!row)
      return errorResponse(
        "Emergency access is not awaiting confirmation.",
        409,
      );
    const grantee = await db
      .selectFrom("users")
      .select("email")
      .where("id", "=", row.grantee_id)
      .executeTakeFirst();
    if (grantee)
      scheduleTransactionalEmail(c.executionCtx, c.env, (settings) =>
        emergencyAccessEmail({
          event: "confirmed",
          to: grantee.email,
          actorName: user.name,
          actorEmail: user.email,
          requestUrl: c.req.url,
          privacyMode: settings.privacyMode,
        }),
      );
    return c.json(baseResponse(row));
  },
);

export const updateEmergencyContact = factory.createHandlers(
  vValidator("json", EmergencyAccessUpdateSchema),
  async (c) => {
    const body = c.req.valid("json");
    const user = c.get("user");
    const db = c.get("db");
    const timestamp = now();
    const eligible = emergencyGrant(c).where("grantor_id", "=", user.id);
    const pending = pendingEmergencyGrant(c);
    const terms = {
      type: emergencyAccessType(body.type),
      wait_time_days: body.waitTimeDays,
    };
    // Acceptance moves the invitation into the grant table with the same ID.
    // Match both states in one transaction so an edit follows that move.
    const [, updated, invitation] = await c.get("dbDialect").batch([
      emergencyGrantRevisions(
        db,
        eligible
          .select(["grantor_id", "grantee_id"])
          .union(pending.select(["grantor_id", "grantor_id as grantee_id"])),
        timestamp,
      ),
      db
        .updateTable("emergency_access")
        .set({
          ...terms,
          ...(body.keyEncrypted && { key_encrypted: body.keyEncrypted }),
          updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
        })
        .where("id", "in", eligible.select("id"))
        .returningAll(),
      db
        .updateTable("emergency_access_invitations")
        .set(terms)
        .where("id", "in", pending.select("id"))
        .returningAll(),
    ]);
    if (updated.rows[0]) return c.json(baseResponse(updated.rows[0]));
    if (invitation.rows[0]) return c.json(pendingResponse(invitation.rows[0]));
    return errorResponse("Emergency access not found.", 404);
  },
);

async function transitionEmergencyAccess(
  c: Context<HonoEnv>,
  actor: "grantor_id" | "grantee_id",
  previousStatuses: readonly number[],
  status: number,
) {
  const user = c.get("user");
  const db = c.get("db");
  const timestamp = now();
  const eligible = emergencyGrant(c)
    .where(actor, "=", user.id)
    .where("status", "in", previousStatuses);
  const [, changed] = await c.get("dbDialect").batch([
    emergencyGrantRevisions(
      db,
      eligible.select(["grantor_id", "grantee_id"]),
      timestamp,
    ),
    db
      .updateTable("emergency_access")
      .set({
        status,
        recovery_initiated_at:
          status === Status.Initiated
            ? timestamp
            : status === Status.Approved
              ? sql`recovery_initiated_at`
              : null,
        ...(status === Status.Initiated && { recovery_reminded_at: null }),
        updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
      })
      .where("id", "in", eligible.select("id"))
      .returningAll(),
  ]);
  return changed.rows[0];
}

export const initiateEmergencyAccess = factory.createHandlers(async (c) => {
  const row = await transitionEmergencyAccess(
    c,
    "grantee_id",
    [Status.Confirmed],
    Status.Initiated,
  );
  if (!row)
    return errorResponse(
      "Emergency access is not confirmed or was already requested.",
      409,
    );
  const user = c.get("user");
  const db = c.get("db");
  await safeWriteAuditEvent(db, {
    actorUserId: user.id,
    action: "emergency_access.request",
    category: "auth",
    targetType: "emergency_access",
    targetId: row.id,
  });
  const grantor = await db
    .selectFrom("users")
    .select(["email", "name"])
    .where("id", "=", row.grantor_id)
    .executeTakeFirst();
  if (grantor)
    scheduleTransactionalEmail(c.executionCtx, c.env, (settings) =>
      emergencyAccessEmail({
        event: "requested",
        to: grantor.email,
        actorName: user.name,
        actorEmail: user.email,
        requestUrl: c.req.url,
        privacyMode: settings.privacyMode,
      }),
    );
  return c.json(baseResponse(row));
});

async function decide(c: Context<HonoEnv>, approved: boolean) {
  const row = await transitionEmergencyAccess(
    c,
    "grantor_id",
    approved ? [Status.Initiated] : [Status.Initiated, Status.Approved],
    approved ? Status.Approved : Status.Confirmed,
  );
  if (!row)
    return errorResponse(
      "There is no emergency access request to change.",
      409,
    );
  const user = c.get("user");
  const db = c.get("db");
  await safeWriteAuditEvent(db, {
    actorUserId: user.id,
    action: approved ? "emergency_access.approve" : "emergency_access.reject",
    category: "auth",
    targetType: "emergency_access",
    targetId: row.id,
  });
  const grantee = await db
    .selectFrom("users")
    .select(["email", "name"])
    .where("id", "=", row.grantee_id)
    .executeTakeFirst();
  if (grantee)
    scheduleTransactionalEmail(c.executionCtx, c.env, (settings) =>
      emergencyAccessEmail({
        event: approved ? "approved" : "rejected",
        to: grantee.email,
        actorName: user.name,
        actorEmail: user.email,
        requestUrl: c.req.url,
        privacyMode: settings.privacyMode,
      }),
    );
  return c.json(baseResponse(row));
}

export const approveEmergencyAccess = factory.createHandlers((c) =>
  decide(c, true),
);
export const rejectEmergencyAccess = factory.createHandlers((c) =>
  decide(c, false),
);

export const deleteEmergencyAccess = factory.createHandlers(async (c) => {
  const user = c.get("user");
  const db = c.get("db");
  const eligible = emergencyGrant(c).where((eb) =>
    eb.or([eb("grantor_id", "=", user.id), eb("grantee_id", "=", user.id)]),
  );
  const pending = pendingEmergencyGrant(c);
  const [, canceled, removed] = await c
    .get("dbDialect")
    .batch([
      emergencyGrantRevisions(
        db,
        eligible
          .select(["grantor_id", "grantee_id"])
          .union(pending.select(["grantor_id", "grantor_id as grantee_id"])),
        now(),
      ),
      db
        .deleteFrom("emergency_access_invitations")
        .where("id", "in", pending.select("id")),
      db
        .deleteFrom("emergency_access")
        .where("id", "in", eligible.select("id"))
        .returning("id"),
    ]);
  if (canceled.numAffectedRows === 1n) return c.body(null, 200);
  const row = removed.rows[0];
  if (!row) return errorResponse("Emergency access not found.", 404);
  await safeWriteAuditEvent(db, {
    actorUserId: user.id,
    action: "emergency_access.delete",
    category: "auth",
    targetType: "emergency_access",
    targetId: row.id,
  });
  return new Response(null, { status: 200 });
});

function approvedAccessQuery(c: Context<HonoEnv>, type: 0 | 1) {
  const db = c.get("db");
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  return db
    .selectFrom("emergency_access as access")
    .innerJoin("users as grantor", "grantor.id", "access.grantor_id")
    .where("access.id", "=", c.req.param("id") ?? "")
    .where("access.grantee_id", "=", c.get("user").id)
    .where("access.status", "=", Status.Approved)
    .where("access.type", "=", type)
    .where("access.key_encrypted", "is not", null)
    .where("grantor.status", "=", "active")
    .where("grantor.deletion_requested_at", "is", null)
    .where(({ exists }) => exists(session));
}

async function approvedAccess(c: Context<HonoEnv>, type: 0 | 1) {
  await approveExpired(c, c.req.param("id") ?? "");
  return approvedAccessQuery(c, type).selectAll("access").executeTakeFirst();
}

function emergencyViewCiphers(c: Context<HonoEnv>, timestamp: number) {
  return c
    .get("db")
    .selectFrom("ciphers")
    .where(
      "user_id",
      "in",
      approvedAccessQuery(c, 0).select("access.grantor_id"),
    )
    .where("org_id", "is", null)
    .where(({ eb, or }) =>
      or([eb("purge_after", "is", null), eb("purge_after", ">", timestamp)]),
    );
}

function emergencyViewAttachments(c: Context<HonoEnv>, timestamp: number) {
  return c
    .get("db")
    .selectFrom("attachments")
    .selectAll()
    .where("cipher_id", "in", emergencyViewCiphers(c, timestamp).select("id"))
    .where("deleted_at", "is", null)
    .where("storage_key", "!=", "");
}

export const viewEmergencyAccess = factory.createHandlers(async (c) => {
  await approveExpired(c, c.req.param("id") ?? "");
  const timestamp = now();
  // Key rotation changes the grant's wrapped key and vault data together.
  // Read them from the same snapshot so the contact can decrypt the response.
  const [access, ciphers, attachments] = await c
    .get("dbDialect")
    .batch([
      approvedAccessQuery(c, 0).select("access.key_encrypted"),
      emergencyViewCiphers(c, timestamp).selectAll(),
      emergencyViewAttachments(c, timestamp).orderBy("created_at", "asc"),
    ]);
  const grant = access.rows[0];
  if (!grant)
    return errorResponse("Emergency access is not approved for viewing.", 403);
  const grouped = Map.groupBy(
    attachments.rows,
    (attachment) => attachment.cipher_id,
  );
  c.header("Cache-Control", "private, no-store");
  return c.json({
    ciphers: ciphers.rows.map((cipher) =>
      cipherToResponse(cipher, grouped.get(cipher.id), [], {
        edit: false,
        viewPassword: true,
      }),
    ),
    keyEncrypted: grant.key_encrypted,
    object: "emergencyAccessView",
  });
});

export const getEmergencyAccessAttachment = factory.createHandlers(
  async (c) => {
    await approveExpired(c, c.req.param("id") ?? "");
    const cipherId = c.req.param("cipherId") ?? "";
    const attachmentId = c.req.param("attachmentId") ?? "";
    const [grants, attachments] = await c
      .get("dbDialect")
      .batch([
        approvedAccessQuery(c, 0).select(["access.id", "access.updated_at"]),
        emergencyViewAttachments(c, now())
          .where("cipher_id", "=", cipherId)
          .where("id", "=", attachmentId),
      ]);
    const access = grants.rows[0];
    if (!access)
      return errorResponse(
        "Emergency access is not approved for viewing.",
        403,
      );
    const attachment = attachments.rows[0];
    if (!attachment?.storage_key)
      return errorResponse("Attachment not found.", 404);
    const secret = getSafeJwtSecret(c.env);
    if (!secret) return errorResponse("Server configuration error", 500);
    const token = await createAttachmentDownloadToken(
      c.get("payload"),
      cipherId,
      attachment.id,
      attachment.storage_key,
      secret,
      {
        emergencyAccessId: access.id,
        emergencyAccessRevision: access.updated_at,
      },
    );
    c.header("Cache-Control", "private, no-store");
    return c.json({
      object: "attachment",
      id: attachment.id,
      url: buildDirectUploadUrl(
        c.req.raw,
        "/api/ciphers/attachment/download",
        token,
      ),
      fileName: attachment.file_name,
      key: attachment.key,
      size: String(attachment.size),
      sizeName: attachment.size_name,
    });
  },
);

export const takeoverEmergencyAccess = factory.createHandlers(async (c) => {
  await approveExpired(c, c.req.param("id") ?? "");
  const grantor = await approvedAccessQuery(c, 1)
    .select([
      "access.key_encrypted",
      "grantor.kdf_type",
      "grantor.kdf_iterations",
      "grantor.kdf_memory",
      "grantor.kdf_parallelism",
      "grantor.master_password_salt",
      "grantor.email",
    ])
    .executeTakeFirst();
  if (!grantor)
    return errorResponse("Emergency access is not approved for takeover.", 403);
  c.header("Cache-Control", "private, no-store");
  return c.json({
    kdf: grantor.kdf_type,
    kdfIterations: grantor.kdf_iterations,
    kdfMemory: grantor.kdf_memory,
    kdfParallelism: grantor.kdf_parallelism,
    keyEncrypted: grantor.key_encrypted,
    salt: grantor.master_password_salt ?? grantor.email,
    object: "emergencyAccessTakeover",
  });
});

export const takeoverEmergencyAccessPassword = factory.createHandlers(
  vValidator("json", EmergencyAccessPasswordSchema),
  async (c) => {
    const access = await approvedAccess(c, 1);
    if (!access)
      return errorResponse(
        "Emergency access is not approved for takeover.",
        403,
      );
    const db = c.get("db");
    const grantor = await db
      .selectFrom("users")
      .select([
        "email",
        "security_stamp",
        "master_password_salt",
        "kdf_type",
        "kdf_iterations",
        "kdf_memory",
        "kdf_parallelism",
        "user_key_id",
      ])
      .where("id", "=", access.grantor_id)
      .executeTakeFirstOrThrow();
    const body = c.req.valid("json");
    let clientHash: string;
    let wrappedKey: string;
    if (body.authenticationData && body.unlockData) {
      const authentication = body.authenticationData;
      const unlock = body.unlockData;
      const salt = grantor.master_password_salt ?? grantor.email;
      const sameKdf = [authentication.kdf, unlock.kdf].every(
        (kdf) =>
          kdf.kdfType === grantor.kdf_type &&
          kdf.iterations === grantor.kdf_iterations &&
          (kdf.memory ?? null) === grantor.kdf_memory &&
          (kdf.parallelism ?? null) === grantor.kdf_parallelism,
      );
      if (
        authentication.salt !== salt ||
        unlock.salt !== salt ||
        !sameKdf ||
        (unlock.containedKeyId ?? null) !== grantor.user_key_id
      )
        return errorResponse(
          "Emergency takeover key parameters are invalid.",
          400,
        );
      clientHash = authentication.masterPasswordAuthenticationHash;
      wrappedKey = unlock.masterKeyWrappedUserKey;
    } else {
      if (grantor.user_key_id)
        return errorResponse(
          "Emergency takeover requires the current account key ID.",
          400,
        );
      clientHash = String(body.newMasterPasswordHash);
      wrappedKey = String(body.key);
    }
    const stamp = crypto.randomUUID();
    const timestamp = now();
    const hash = await hashPasswordServer(clientHash, grantor.email);
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const takeoverCommitted = sql<boolean>`EXISTS (
      SELECT 1 FROM users WHERE id = ${access.grantor_id} AND security_stamp = ${stamp}
    )`;
    const [changed] = await c.get("dbDialect").batch([
      db
        .updateTable("users")
        .set({
          master_password_hash: hash,
          key: wrappedKey,
          security_stamp: stamp,
          totp_secret: null,
          totp_recovery_code: null,
          two_factor_email: null,
          verify_devices: 0,
          yubikey_config: '{"keys":[],"nfc":false}',
          updated_at: timestamp,
        })
        .where("id", "=", access.grantor_id)
        .where("security_stamp", "=", grantor.security_stamp)
        .where("status", "=", "active")
        .where("deletion_requested_at", "is", null)
        .where(({ exists }) => exists(session))
        .where(({ exists, selectFrom }) =>
          exists(
            selectFrom("emergency_access")
              .select("id")
              .where("id", "=", access.id)
              .where("grantor_id", "=", access.grantor_id)
              .where("grantee_id", "=", access.grantee_id)
              .where("status", "=", Status.Approved)
              .where("updated_at", "=", access.updated_at)
              .where("type", "=", 1)
              .where("key_encrypted", "is", access.key_encrypted),
          ),
        ),
      conditionalRefreshTokenDeletionQuery(db, access.grantor_id, stamp),
      conditionalDeviceTrustTokenDeletionQuery(db, access.grantor_id, stamp),
      conditionalPendingAuthRequestDeletionQuery(db, access.grantor_id, stamp),
      conditionalTwoFactorCredentialDeletionQuery(db, access.grantor_id, stamp),
      db
        .deleteFrom("webauthn_challenges")
        .where("user_id", "=", access.grantor_id)
        .where("used_at", "is", null)
        .where(takeoverCommitted),
      db
        .deleteFrom("login_email_codes")
        .where("user_id", "=", access.grantor_id)
        .where(takeoverCommitted),
      db
        .deleteFrom("org_members")
        .where("user_id", "=", access.grantor_id)
        .where("role", "!=", "owner")
        .where(takeoverCommitted),
      conditionalUserRevisionQuery(db, access.grantor_id, stamp, timestamp),
    ]);
    if (changed.numAffectedRows !== 1n)
      return errorResponse(
        "The account changed during takeover. Retry with fresh data.",
        409,
      );
    notifyRevokedAccountSessions(c, access.grantor_id, grantor.security_stamp);
    await safeWriteAuditEvent(db, {
      actorUserId: c.get("user").id,
      action: "emergency_access.takeover",
      category: "auth",
      level: "warning",
      targetType: "user",
      targetId: access.grantor_id,
    });
    scheduleTransactionalEmail(c.executionCtx, c.env, (settings) =>
      emergencyAccessEmail({
        event: "takeover",
        to: grantor.email,
        actorName: c.get("user").name,
        actorEmail: c.get("user").email,
        requestUrl: c.req.url,
        privacyMode: settings.privacyMode,
      }),
    );
    return new Response(null, { status: 200 });
  },
);

export const emergencyAccessPolicies = factory.createHandlers(async (c) => {
  const access = await approvedAccess(c, 1);
  if (!access)
    return errorResponse("Emergency access is not approved for takeover.", 403);
  return c.json({ data: [], object: "list", continuationToken: null });
});
