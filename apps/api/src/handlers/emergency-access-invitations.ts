import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { sql } from "kysely";
import * as v from "valibot";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import { sessionIdentityQuery } from "../services/auth";
import { hashCredential } from "../services/credential-protection";
import { emergencyAccessEmail } from "../services/emergency-access-email";
import {
  resolveEmailSettings,
  scheduleTransactionalEmail,
} from "../services/email";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

const invitationLifetime = 7 * 86400;
const resendInterval = 60;

function invitationToken() {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

function sendInvitation(
  c: Context<HonoEnv>,
  id: string,
  email: string,
  token: string,
) {
  const grantor = c.get("user");
  const requestUrl = c.req.url;
  const url = new URL("/register", requestUrl);
  url.hash = new URLSearchParams({
    emergencyAccess: id,
    invite: token,
    email,
  }).toString();
  scheduleTransactionalEmail(c.executionCtx, c.env, (settings) =>
    emergencyAccessEmail({
      event: "invited",
      to: email,
      actorName: grantor.name,
      actorEmail: grantor.email,
      requestUrl,
      privacyMode: settings.privacyMode,
      invitationUrl: url.href,
    }),
  );
}

export async function createEmergencyInvitation(
  c: Context<HonoEnv>,
  body: { email: string; type: number; waitTimeDays: number },
  recipientId: string | null,
) {
  const db = c.get("db");
  const grantor = c.get("user");
  const id = crypto.randomUUID();
  const token = invitationToken();
  const code = await hashCredential(token);
  const timestamp = now();
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const result = await sql<{ id: string }>`
    INSERT INTO emergency_access_invitations
      (id, grantor_id, recipient_id, email, code, type, wait_time_days, created_at, sent_at, expires_at)
    SELECT ${id}, ${grantor.id}, ${recipientId}, ${body.email}, ${code}, ${body.type},
      ${body.waitTimeDays}, ${timestamp}, ${timestamp}, ${timestamp + invitationLifetime}
    WHERE EXISTS ${session}
      AND (${recipientId} IS NULL OR EXISTS (
        SELECT 1 FROM users
        WHERE id = ${recipientId} AND email = ${body.email}
          AND status = 'active' AND deletion_requested_at IS NULL
      ))
      AND NOT EXISTS (
        SELECT 1 FROM emergency_access access
        INNER JOIN users recipient ON recipient.id = access.grantee_id
        WHERE access.grantor_id = ${grantor.id} AND recipient.email = ${body.email}
      )
    ON CONFLICT (grantor_id, email) DO NOTHING
    RETURNING id
  `.execute(db);
  if (!result.rows.length)
    return errorResponse(
      "Emergency contact or device session changed, or the invitation already exists.",
      409,
    );
  sendInvitation(c, id, body.email, token);
  return c.body(null, 200);
}

export const resendEmergencyInvitation = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const id = c.req.param("id") ?? "";
  const grantorId = c.get("user").id;
  const pending = await db
    .selectFrom("emergency_access_invitations")
    .selectAll()
    .where("id", "=", id)
    .where("grantor_id", "=", grantorId)
    .executeTakeFirst();
  if (!pending)
    return errorResponse("Emergency access invitation not found.", 404);
  if (!(await resolveEmailSettings(db, c.env)).activeProvider)
    return errorResponse(
      "Emergency access invitation email is unavailable.",
      409,
    );
  const timestamp = now();
  const token = invitationToken();
  const changed = await db
    .updateTable("emergency_access_invitations")
    .set({
      code: await hashCredential(token),
      sent_at: timestamp,
      expires_at: timestamp + invitationLifetime,
    })
    .where("id", "=", id)
    .where("grantor_id", "=", grantorId)
    .where("sent_at", "<=", timestamp - resendInterval)
    .where((eb) =>
      eb.or([
        eb("recipient_id", "is", null),
        eb.exists(
          eb
            .selectFrom("users")
            .select("id")
            .whereRef(
              "users.id",
              "=",
              "emergency_access_invitations.recipient_id",
            )
            .where("status", "=", "active")
            .where("deletion_requested_at", "is", null)
            .where("email", "=", pending.email),
        ),
      ]),
    )
    .executeTakeFirst();
  if (changed.numUpdatedRows !== 1n)
    return errorResponse(
      "The invitation changed or was sent less than a minute ago.",
      409,
    );
  sendInvitation(c, id, pending.email, token);
  return c.body(null, 200);
});

export const acceptEmergencyInvitation = factory.createHandlers(
  vValidator(
    "json",
    v.object({ token: v.pipe(v.string(), v.minLength(1), v.maxLength(4096)) }),
  ),
  async (c) => {
    const db = c.get("db");
    const id = c.req.param("id") ?? "";
    const recipient = c.get("user");
    const code = await hashCredential(c.req.valid("json").token);
    const timestamp = now();
    const selection = db
      .selectFrom("emergency_access_invitations as invitation")
      .innerJoin("users as grantor", "grantor.id", "invitation.grantor_id")
      .innerJoin("users as recipient", (join) =>
        join.on("recipient.id", "=", recipient.id),
      )
      .where("invitation.id", "=", id)
      .where("invitation.code", "=", code)
      .where("invitation.expires_at", ">", timestamp)
      .whereRef("invitation.email", "=", "recipient.email")
      .where("recipient.security_stamp", "=", recipient.security_stamp)
      .where("recipient.status", "=", "active")
      .where("recipient.deletion_requested_at", "is", null)
      .where("grantor.status", "=", "active")
      .where("grantor.deletion_requested_at", "is", null)
      .where("grantor.id", "!=", recipient.id)
      .where((eb) =>
        eb.or([
          eb("invitation.recipient_id", "is", null),
          eb("invitation.recipient_id", "=", recipient.id),
        ]),
      );
    const pending = await selection
      .select(["grantor.id", "grantor.email"])
      .executeTakeFirst();
    if (!pending)
      return errorResponse(
        "Emergency access invitation is invalid or expired.",
        404,
      );
    const [accepted] = await c.get("dbDialect").batch([
      db
        .insertInto("emergency_access")
        .columns([
          "id",
          "grantor_id",
          "grantee_id",
          "type",
          "status",
          "wait_time_days",
          "created_at",
          "updated_at",
        ])
        .expression(
          selection.select([
            "invitation.id",
            "invitation.grantor_id",
            "recipient.id",
            "invitation.type",
            sql<number>`1`.as("status"),
            "invitation.wait_time_days",
            "invitation.created_at",
            sql<number>`${timestamp}`.as("updated_at"),
          ]),
        )
        .onConflict((conflict) => conflict.doNothing()),
      db
        .deleteFrom("emergency_access_invitations")
        .where("id", "=", id)
        .where("code", "=", code)
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("emergency_access")
              .select("id")
              .where("id", "=", id)
              .where("grantee_id", "=", recipient.id),
          ),
        ),
      sql`
        INSERT INTO user_revisions (user_id, revision_date)
        SELECT grantor_id, ${timestamp} FROM emergency_access
          WHERE id = ${id} AND grantee_id = ${recipient.id}
        UNION
        SELECT grantee_id, ${timestamp} FROM emergency_access
          WHERE id = ${id} AND grantee_id = ${recipient.id}
        ON CONFLICT(user_id) DO UPDATE SET revision_date =
          MAX(user_revisions.revision_date + 1, excluded.revision_date)
      `.compile(db),
    ]);
    if (accepted.numAffectedRows !== 1n)
      return errorResponse("Emergency access invitation changed.", 409);
    scheduleTransactionalEmail(c.executionCtx, c.env, (settings) =>
      emergencyAccessEmail({
        event: "accepted",
        to: pending.email,
        actorName: recipient.name,
        actorEmail: recipient.email,
        requestUrl: c.req.url,
        privacyMode: settings.privacyMode,
      }),
    );
    return c.body(null, 200);
  },
);
