import { matchesAccountCiphertextFormat } from "../utils/user-decryption";
import { vValidator } from "@hono/valibot-validator";
import { sql, type Updateable } from "kysely";
import { factory } from "../http/factory";
import { BulkIdsSchema } from "../schemas/ciphers";
import {
  CreateTextSendSchema,
  sendDateOrderError,
  UpdateSendSchema,
} from "../schemas/sends";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { textColumnInJson } from "../services/db/json-array";
import * as sendsDb from "../services/db/sends";
import { setSendPassword } from "../services/sends/password";
import {
  parseDateSeconds,
  parseInteger,
  parseSendEmails,
  SEND_PASSWORD_PRESENT,
  sendToResponse,
  serializeSendEmails,
} from "../services/sends/presentation";
import { sendEmailVerificationEnabled } from "../services/sends/recipient-codes";
import type { Sends } from "../types/db";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

// ── Authenticated sends router (private APIs) ───────────────────────────────

function nextAccessPolicyVersion(changes: Updateable<Sends>) {
  const fields = ["auth_type", "emails", "password_hash", "disabled"] as const;
  const predicates = fields.flatMap((field) =>
    changes[field] === undefined
      ? []
      : [sql<boolean>`${sql.ref(field)} IS NOT ${changes[field]}`],
  );
  if (!predicates.length) return undefined;
  return sql<number>`
    CASE WHEN ${sql.join(predicates, sql` OR `)} THEN access_policy_version + 1
         ELSE access_policy_version END
  `;
}

export const listSends = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const user = c.get("user");
  const list = await sendsDb.getSendsByUserId(db, user.id);
  return c.json({
    data: list.map(sendToResponse),
    object: "list",
    continuationToken: null,
  });
});

export const getSend = factory.createHandlers(async (c) => {
  return c.json(sendToResponse(c.get("send")));
});

export const createTextSend = factory.createHandlers(
  vValidator("json", CreateTextSendSchema),
  async (c) => {
    const db = c.get("db");
    const user = c.get("user");

    const body = c.req.valid("json");
    const type = parseInteger(body.type ?? body.Type);
    if (type !== 0 && type !== 1) {
      return errorResponse("Invalid Send type", 400);
    }
    if (type === 1) {
      return errorResponse("File sends should use /api/sends/file/v2", 400);
    }

    const name = String(body.name ?? body.Name ?? "").trim();
    const key = String(body.key ?? body.Key ?? "").trim();
    if (!name || !key) {
      return errorResponse("Name and Key are required", 400);
    }
    if (!matchesAccountCiphertextFormat(user, key))
      return errorResponse("Invalid Send key encryption format", 422);

    const deletionDate = parseDateSeconds(
      body.deletionDate ?? body.DeletionDate,
    );
    if (!deletionDate) {
      return errorResponse("Invalid deletionDate", 400);
    }

    const textData = body.text ?? body.Text;
    if (!textData) {
      return errorResponse("Send data not provided", 400);
    }

    const maxAccess = parseInteger(body.maxAccessCount ?? body.MaxAccessCount);
    const expirationDate = parseDateSeconds(
      body.expirationDate ?? body.ExpirationDate,
    );
    const disabled = (body.disabled ?? body.Disabled) === true ? 1 : 0;
    const hideEmail = (body.hideEmail ?? body.HideEmail) === true ? 1 : 0;
    const notes = body.notes ?? body.Notes ?? null;
    const password = body.password ?? body.Password ?? null;
    const authType = parseInteger(body.authType ?? body.AuthType) ?? 2;
    if (authType === 0 && !(await sendEmailVerificationEnabled(db, c.env)))
      return errorResponse("Send email verification is unavailable.", 400);

    const ts = now();
    const send: any = {
      id: crypto.randomUUID(),
      user_id: user.id,
      org_id: null,
      type,
      name,
      notes,
      data: JSON.stringify(textData),
      key,
      password_hash: null,
      password_salt: null,
      password_iterations: null,
      password_algorithm: null,
      auth_type: authType,
      emails: serializeSendEmails(body.emails ?? body.Emails),
      max_access_count: maxAccess,
      access_count: 0,
      disabled,
      hide_email: hideEmail,
      created_at: ts,
      updated_at: ts,
      expiration_date: expirationDate,
      deletion_date: deletionDate,
    };

    if (typeof password === "string" && password.length > 0) {
      await setSendPassword(send, password);
    }

    if (
      !(await sendsDb.createSend(
        db,
        c.get("dbDialect"),
        c.get("payload"),
        send,
      ))
    )
      return errorResponse("Unauthorized", 401);

    return c.json(sendToResponse(send));
  },
);

export const deleteSends = factory.createHandlers(
  vValidator("json", BulkIdsSchema),
  async (c) => {
    const db = c.get("db");
    const user = c.get("user");
    const body = c.req.valid("json");
    const ids = body.ids;
    if (!Array.isArray(ids)) {
      return errorResponse("ids array is required", 400);
    }

    const ts = now();
    const results = await sendsDb.mutateSends(
      db,
      c.get("dbDialect"),
      {
        session: c.get("payload"),
        ids,
        scope: "active",
        timestamp: ts,
      },
      [
        auditEventInsertQuery(
          db,
          {
            actorUserId: user.id,
            action: "send.delete.bulk",
            category: "vault",
            targetType: "send",
            metadata: auditRequestMetadata(c.req.raw),
          },
          sql<boolean>`EXISTS (
						SELECT 1 FROM sends
						WHERE ${textColumnInJson("id", ids)}
						  AND user_id = ${user.id}
						  AND deletion_date > ${ts}
					)`,
          ts,
        ),
        db
          .updateTable("sends")
          .set({ deletion_date: ts, deletion_synced_at: ts, updated_at: ts })
          .where(textColumnInJson("id", ids))
          .where("user_id", "=", user.id)
          .where("deletion_date", ">", ts),
      ],
    );
    if (!results) return errorResponse("Unauthorized", 401);
    return new Response(null, { status: 200 });
  },
);

export const updateSend = factory.createHandlers(
  vValidator("json", UpdateSendSchema),
  async (c) => {
    const db = c.get("db");
    const user = c.get("user");
    const send = c.get("send");
    const sendId = send.id;

    const body = c.req.valid("json");
    const name = body.name ?? body.Name;
    const key = body.key ?? body.Key;
    if (
      key !== undefined &&
      !matchesAccountCiphertextFormat(user, String(key).trim())
    )
      return errorResponse("Invalid Send key encryption format", 422);
    const deletionDate = parseDateSeconds(
      body.deletionDate ?? body.DeletionDate,
    );
    // Official clients can omit optional values from a full replacement.
    const fullEdit =
      key !== undefined &&
      deletionDate !== null &&
      (body.type ?? body.Type) !== undefined;
    const expirationDate =
      fullEdit ||
      Object.hasOwn(body, "expirationDate") ||
      Object.hasOwn(body, "ExpirationDate")
        ? parseDateSeconds(body.expirationDate ?? body.ExpirationDate)
        : undefined;
    const effectiveExpiration =
      expirationDate === undefined ? send.expiration_date : expirationDate;
    if (
      (deletionDate !== null || expirationDate !== undefined) &&
      effectiveExpiration !== null &&
      effectiveExpiration > (deletionDate ?? send.deletion_date)
    )
      return errorResponse(sendDateOrderError, 400);
    const disabled =
      (body.disabled ?? body.Disabled) !== undefined
        ? (body.disabled ?? body.Disabled) === true
          ? 1
          : 0
        : undefined;
    const hideEmail =
      (body.hideEmail ?? body.HideEmail) !== undefined
        ? (body.hideEmail ?? body.HideEmail) === true
          ? 1
          : 0
        : undefined;
    const notes =
      Object.hasOwn(body, "notes") || Object.hasOwn(body, "Notes")
        ? (body.notes ?? body.Notes ?? null)
        : undefined;
    const password = body.password ?? body.Password;
    const authType = parseInteger(body.authType ?? body.AuthType);
    const newPassword =
      password && password !== SEND_PASSWORD_PRESENT ? password : null;
    const wantsPassword =
      authType === 1 ||
      (authType === null && password === SEND_PASSWORD_PRESENT);
    // An edit can echo the response's password-presence marker. It never
    // represents a password to hash or permission to enable password auth.
    if (
      wantsPassword &&
      !newPassword &&
      (send.auth_type !== 1 || !send.password_hash)
    )
      return errorResponse("Password authentication requires a password", 400);
    const textData = body.text ?? body.Text;
    const requestedMaxAccess =
      body.maxAccessCount === undefined
        ? body.MaxAccessCount
        : body.maxAccessCount;
    const maxAccess =
      requestedMaxAccess === undefined && fullEdit ? null : requestedMaxAccess;

    const updateData: Updateable<Sends> = {};
    if (name !== undefined) updateData.name = String(name).trim();
    if (key !== undefined) updateData.key = String(key).trim();
    if (deletionDate !== null && deletionDate !== undefined) {
      updateData.deletion_date = deletionDate;
      updateData.deletion_synced_at = null;
    }
    if (expirationDate !== undefined)
      updateData.expiration_date = expirationDate;
    if (disabled !== undefined) updateData.disabled = disabled;
    if (hideEmail !== undefined) updateData.hide_email = hideEmail;
    if (notes !== undefined) updateData.notes = notes;
    if (body.emails !== undefined || body.Emails !== undefined) {
      updateData.emails = serializeSendEmails(body.emails ?? body.Emails);
    }
    if ((authType ?? send.auth_type) === 0) {
      const emails =
        updateData.emails === undefined ? send.emails : updateData.emails;
      if (!parseSendEmails(emails)?.length || password)
        return errorResponse(
          "Email verification requires recipients and cannot use a password.",
          400,
        );
      if (
        send.auth_type !== 0 &&
        !(await sendEmailVerificationEnabled(db, c.env))
      )
        return errorResponse("Send email verification is unavailable.", 400);
    }
    if (textData !== undefined) {
      if (send.type !== 0)
        return errorResponse("Only text Sends can update text data", 400);
      updateData.data = JSON.stringify(textData);
    }

    const removesPassword = authType === 0 || authType === 2;
    if (newPassword || removesPassword) {
      const sendCopy = { ...send, auth_type: authType ?? send.auth_type };
      await setSendPassword(sendCopy, removesPassword ? null : newPassword);
      updateData.password_hash = sendCopy.password_hash;
      updateData.password_salt = sendCopy.password_salt;
      updateData.password_iterations = sendCopy.password_iterations;
      updateData.password_algorithm = sendCopy.password_algorithm;
      updateData.auth_type = sendCopy.auth_type;
    }

    const ts = now();
    const results = await sendsDb.mutateSends(
      db,
      c.get("dbDialect"),
      {
        session: c.get("payload"),
        ids: [sendId],
        scope: "unclaimed",
        timestamp: ts,
      },
      [
        db
          .updateTable("sends")
          .set({
            ...updateData,
            access_policy_version: nextAccessPolicyVersion(updateData),
            // Keep the original column compatible with its storage constraint
            // without lowering the actual access count.
            ...(maxAccess !== undefined && {
              max_access_count:
                maxAccess === null
                  ? null
                  : sql<number>`MAX(access_count, ${maxAccess})`,
              max_access_count_override:
                maxAccess === null
                  ? null
                  : sql<number | null>`
                      CASE WHEN access_count > ${maxAccess} THEN ${maxAccess} END
                    `,
            }),
            updated_at: sql<number>`MAX(updated_at + 1, ${ts})`,
          })
          .where("id", "=", sendId)
          .where("user_id", "=", user.id)
          .where("purge_token", "is", null)
          .$call((qb) => {
            // Partial edits must also be valid against the dates at write time.
            if (deletionDate !== null && expirationDate === undefined) {
              return qb.where((eb) =>
                eb.or([
                  eb("expiration_date", "is", null),
                  eb("expiration_date", "<=", deletionDate),
                ]),
              );
            }
            if (deletionDate === null && typeof expirationDate === "number")
              return qb.where("deletion_date", ">=", expirationDate);
            return qb;
          }),
      ],
    );
    if (!results) return errorResponse("Unauthorized", 401);
    if (results[0].numAffectedRows !== 1n) {
      const current = await sendsDb.getSendById(db, sendId);
      return errorResponse(
        current && !current.purge_token
          ? sendDateOrderError
          : "Send is being purged",
        409,
      );
    }

    const updated = await sendsDb.getSendById(db, sendId);
    if (!updated) return errorResponse("Send not found", 404);
    return c.json(sendToResponse(updated));
  },
);

export const deleteSend = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const user = c.get("user");
  const send = c.get("send");
  const sendId = send.id;

  const ts = now();
  const results = await sendsDb.mutateSends(
    db,
    c.get("dbDialect"),
    {
      session: c.get("payload"),
      ids: [sendId],
      scope: "active",
      timestamp: ts,
    },
    [
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: "send.delete",
          category: "vault",
          targetType: "send",
          targetId: sendId,
          metadata: auditRequestMetadata(c.req.raw),
        },
        sql<boolean>`EXISTS (
					SELECT 1 FROM sends
					WHERE id = ${sendId}
					  AND user_id = ${user.id}
					  AND deletion_date > ${ts}
				)`,
        ts,
      ),
      db
        .updateTable("sends")
        .set({ deletion_date: ts, deletion_synced_at: ts, updated_at: ts })
        .where("id", "=", sendId)
        .where("user_id", "=", user.id)
        .where("deletion_date", ">", ts),
    ],
  );
  if (!results) return errorResponse("Unauthorized", 401);
  return new Response(null, { status: 200 });
});

const removeSendAuthentication = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const user = c.get("user");
  const send = c.get("send");
  const sendId = send.id;
  const removedAuth = {
    password_hash: null,
    password_salt: null,
    password_iterations: null,
    password_algorithm: null,
    auth_type: 2,
    emails: null,
  };

  const ts = now();
  const results = await sendsDb.mutateSends(
    db,
    c.get("dbDialect"),
    {
      session: c.get("payload"),
      ids: [sendId],
      scope: "unclaimed",
      timestamp: ts,
    },
    [
      db
        .updateTable("sends")
        .set({
          ...removedAuth,
          access_policy_version: nextAccessPolicyVersion(removedAuth),
          updated_at: ts,
        })
        .where("id", "=", sendId)
        .where("user_id", "=", user.id)
        .where("purge_token", "is", null),
    ],
  );
  if (!results) return errorResponse("Unauthorized", 401);
  if (results[0].numAffectedRows !== 1n)
    return errorResponse("Send is being purged", 409);

  const updated = await sendsDb.getSendById(db, sendId);
  if (!updated) return errorResponse("Send not found", 404);
  return c.json(sendToResponse(updated));
});

// The legacy endpoint is an alias in the official API. Both remove every Send
// authentication mechanism so clients cannot observe an authType that
// disagrees with persisted password or email requirements.
export const removeSendPassword = removeSendAuthentication;
export const removeSendAuth = removeSendAuthentication;

export {
  createFileSend,
  getSendFileUpload,
  uploadSendFile,
} from "./sends-file";
export {
  accessSendFileWithToken,
  accessSendWithToken,
  downloadSendFile,
} from "./sends-public";
