import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import * as v from "valibot";
import { LIMITS } from "../config";
import { factory } from "../http/factory";
import { redactedValidationHook } from "../middleware/validation";
import { CreateAttachmentSchema } from "../schemas/attachments";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import { discardUnpublishedBlob } from "../services/blob-gc";
import {
  createAttachmentUploadObjectKey,
  getBlobObject,
  getBlobStorageMaxBytes,
  putBlobObject,
} from "../services/blob-store";
import {
  getCipherPermissions,
  getVisibleCipherCollectionIds,
} from "../services/ciphers/access";
import { notifyOrganizationCipherChange } from "../services/ciphers/notifications";
import { cipherToResponse } from "../services/ciphers/presentation";
import {
  authorizedAttachmentDownloadQuery,
  authorizedAttachmentMetadataQuery,
  writableAttachmentCipherQuery,
} from "../services/db/attachment-access";
import * as attachmentUploadsDb from "../services/db/attachment-uploads";
import * as attachmentsDb from "../services/db/attachments";
import {
  attachmentCipherUpdateQuery,
  attachmentRevisionQuery,
  completePendingAttachmentUploadQuery,
  deletedAttachmentCipherUpdateQuery,
  deletedAttachmentRevisionQuery,
  executeBatch,
  publishPendingAttachmentQuery,
} from "../services/db/batch";
import {
  logPushRelayFailure,
  publishPushVaultChange,
} from "../services/push-relay";
import { publishVaultChange } from "../services/realtime";
import {
  buildDirectUploadUrl,
  getSafeJwtSecret,
  parseDirectUploadPayload,
} from "../utils/direct-upload";
import {
  attachmentSessionDevice,
  createAttachmentDownloadToken,
  createAttachmentUploadToken,
  verifyAttachmentDownloadToken,
  verifyAttachmentUploadToken,
} from "../utils/jwt";
import { errorResponse } from "../utils/response";
import { now, toIso } from "../utils/time";
import { loadCipherResponse } from "./ciphers/response";

function sizeName(bytes: number): string {
  if (bytes < 1024) return `${bytes} Bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  if (bytes < 1024 * 1024 * 1024)
    return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export const createAttachment = factory.createHandlers(
  vValidator("json", CreateAttachmentSchema, redactedValidationHook),
  async (c) => {
    const cipher = c.get("cipher");
    const user = c.get("user");
    if (cipher.deleted_at !== null)
      return errorResponse("Cipher not found", 404);
    const body = c.req.valid("json");
    const db = c.get("db");
    const timestamp = now();
    const authorized = writableAttachmentCipherQuery(
      db,
      cipher.id,
      user.id,
      timestamp,
      user.security_stamp,
      {
        organizationAdmin: body.adminRequest,
        device: attachmentSessionDevice(c.get("payload")),
      },
    );
    if (body.adminRequest) {
      if (!(await authorized.executeTakeFirst()))
        return errorResponse("Cipher not found", 404);
    }
    if (
      body.lastKnownRevisionDate &&
      Math.floor(Date.parse(body.lastKnownRevisionDate) / 1000) !==
        cipher.updated_at
    ) {
      return errorResponse(
        "Cipher has been modified since it was last retrieved",
        409,
      );
    }
    const secret = getSafeJwtSecret(c.env);
    if (!secret) return errorResponse("Server configuration error", 500);
    const maxBytes = getBlobStorageMaxBytes(
      c.env,
      LIMITS.attachment.maxFileSizeBytes,
    );
    if (body.fileSize > maxBytes)
      return errorResponse("Attachment storage limit exceeded", 413);

    const id = crypto.randomUUID();
    // The client retains this response after sending the file. Plan the item
    // revision here and apply it when the bytes are committed.
    const cipherRevision = Math.max(timestamp, cipher.updated_at + 1);
    const attachments = await attachmentsDb.listByCipherIds(db, [cipher.id]);
    const collectionIds = await getVisibleCipherCollectionIds(
      db,
      cipher.id,
      c.get("orgMember"),
    );
    const permissions = await getCipherPermissions(
      db,
      cipher,
      c.get("orgMember"),
      collectionIds,
    );
    const pendingAttachment = {
      id,
      cipher_id: cipher.id,
      file_name: body.fileName,
      size: body.fileSize,
      size_name: sizeName(body.fileSize),
      key: body.key,
      storage_key: null,
      deleted_at: null,
      deletion_token: null,
      created_at: now(),
    };
    const token = await createAttachmentUploadToken(
      c.get("payload"),
      cipher.id,
      id,
      {
        fileName: body.fileName,
        key: body.key,
        fileSize: body.fileSize,
      },
      secret,
    );
    const staged = await db
      .insertInto("attachment_uploads")
      .columns([
        "id",
        "cipher_id",
        "uploader_id",
        "security_stamp",
        "organization_admin",
        "file_name",
        "size",
        "key",
        "created_at",
        "expires_at",
        "cipher_revision",
      ])
      .expression(
        authorized
          .where("cipher.updated_at", "=", cipher.updated_at)
          .clearSelect()
          .select([
            sql<string>`${id}`.as("id"),
            "cipher.id as cipher_id",
            sql<string>`${user.id}`.as("uploader_id"),
            sql<string>`${user.security_stamp}`.as("security_stamp"),
            sql<number>`${Number(body.adminRequest)}`.as("organization_admin"),
            sql<string>`${body.fileName}`.as("file_name"),
            sql<number>`${body.fileSize}`.as("size"),
            sql<string>`${body.key}`.as("key"),
            sql<number>`${timestamp}`.as("created_at"),
            sql<number>`${timestamp + LIMITS.attachment.pendingUploadTtlSeconds}`.as(
              "expires_at",
            ),
            sql<number>`${cipherRevision}`.as("cipher_revision"),
          ]),
      )
      .executeTakeFirst();
    if (staged.numInsertedOrUpdatedRows !== 1n)
      return errorResponse("Cipher changed while preparing the upload", 409);
    const projected = { ...cipher, updated_at: cipherRevision };
    const response = cipherToResponse(
      body.adminRequest
        ? { ...projected, folder_id: null, favorite: 0, archived_at: null }
        : projected,
      [...attachments, pendingAttachment],
      collectionIds,
      permissions,
      body.adminRequest ? "cipherMini" : "cipher",
    );
    return c.json({
      object: "attachment-fileUpload",
      attachmentId: id,
      fileUploadType: 0,
      cipherResponse: body.adminRequest ? null : response,
      cipherMiniResponse: body.adminRequest ? response : null,
      url: buildDirectUploadUrl(
        c.req.raw,
        `/api/ciphers/${cipher.id}/attachment/${id}`,
        token,
      ),
    });
  },
);

export const uploadAttachment = factory.createHandlers(async (c, next) => {
  const secret = getSafeJwtSecret(c.env);
  if (!secret) return errorResponse("Server configuration error", 500);
  const token = c.req.query("token");
  const authenticatedUser = c.get("user");
  if (!token && !authenticatedUser && c.req.method === "POST") return next();
  if (!token && !authenticatedUser)
    return errorResponse("Upload token required", 401);
  const db = c.get("db");
  const pendingWithoutToken = token
    ? null
    : await attachmentUploadsDb.getPendingAttachmentUpload(
        db,
        String(c.req.param("attachmentId") ?? ""),
        String(c.req.param("id") ?? ""),
        now(),
      );
  if (!token && authenticatedUser && !pendingWithoutToken) {
    // Native clients post directly with their session token. A completed
    // upload removes its reservation, so acknowledge an authorized retry
    // from the published row without reading or replacing its bytes.
    const completed = await writableAttachmentCipherQuery(
      db,
      c.req.param("id") ?? "",
      authenticatedUser.id,
      now(),
      authenticatedUser.security_stamp,
      { device: attachmentSessionDevice(c.get("payload")) },
    )
      .innerJoin(
        "attachments as attachment",
        "attachment.cipher_id",
        "cipher.id",
      )
      .where("attachment.id", "=", c.req.param("attachmentId") ?? "")
      .where("attachment.deleted_at", "is", null)
      .executeTakeFirst();
    return completed
      ? new Response(null, { status: 201 })
      : errorResponse("Attachment not found", 404);
  }
  const claims = token
    ? await verifyAttachmentUploadToken(token, secret)
    : pendingWithoutToken && authenticatedUser
      ? {
          userId: authenticatedUser.id,
          securityStamp: authenticatedUser.security_stamp,
          device: attachmentSessionDevice(c.get("payload")),
          cipherId: pendingWithoutToken.cipher_id,
          attachmentId: pendingWithoutToken.id,
          fileName: pendingWithoutToken.file_name,
          key: pendingWithoutToken.key,
          fileSize: pendingWithoutToken.size,
          typ: "attachment_upload" as const,
          exp: now() + LIMITS.attachment.pendingUploadTtlSeconds,
        }
      : null;
  if (
    !claims ||
    claims.cipherId !== c.req.param("id") ||
    claims.attachmentId !== c.req.param("attachmentId")
  )
    return errorResponse("Invalid or expired upload token", 401);
  const timestamp = now();
  const pending =
    pendingWithoutToken ??
    (await attachmentUploadsDb.getPendingAttachmentUpload(
      db,
      claims.attachmentId,
      claims.cipherId,
      timestamp,
    ));
  const organizationAdmin = Boolean(pending?.organization_admin);
  const authorized = writableAttachmentCipherQuery(
    db,
    claims.cipherId,
    claims.userId,
    timestamp,
    claims.securityStamp,
    { organizationAdmin, device: claims.device },
  );
  const [cipher, attachment] = await Promise.all([
    authorized
      .select(["cipher.org_id", "cipher.updated_at"])
      .executeTakeFirst(),
    attachmentsDb.getByIdIncludingDeleted(db, claims.attachmentId),
  ]);
  if (!cipher) return errorResponse("Attachment not found", 404);
  if (attachment) {
    return attachment.cipher_id === cipher.id && attachment.deleted_at === null
      ? new Response(null, { status: 201 })
      : errorResponse("Attachment not found", 404);
  }
  if (
    !pending ||
    (pending.uploader_id !== null && pending.uploader_id !== claims.userId) ||
    (pending.security_stamp !== null &&
      pending.security_stamp !== claims.securityStamp) ||
    pending.file_name !== claims.fileName ||
    pending.key !== claims.key ||
    pending.size !== claims.fileSize
  ) {
    return errorResponse("Attachment upload is no longer available", 409);
  }
  const upload = await parseDirectUploadPayload(c.req.raw, {
    expectedSize: claims.fileSize,
    maxFileSize: getBlobStorageMaxBytes(
      c.env,
      LIMITS.attachment.maxFileSizeBytes,
    ),
    tooLargeMessage: "Attachment storage limit exceeded",
    sizeMismatchMessage: "Attachment size does not match metadata",
  });
  if (upload instanceof Response) return upload;
  const objectKey = createAttachmentUploadObjectKey(
    cipher.id,
    claims.attachmentId,
  );
  const publicationTimestamp = Math.max(now(), cipher.updated_at + 1);
  try {
    await putBlobObject(c.env, objectKey, upload.body, {
      size: upload.size,
      contentType: "application/octet-stream",
      customMetadata: {
        cipherId: cipher.id,
        attachmentId: claims.attachmentId,
      },
    });
    await executeBatch(c.get("dbDialect"), [
      publishPendingAttachmentQuery(c.get("db"), {
        attachmentId: claims.attachmentId,
        cipherId: cipher.id,
        userId: claims.userId,
        securityStamp: claims.securityStamp,
        device: claims.device,
        organizationAdmin,
        fileName: claims.fileName,
        key: claims.key,
        fileSize: claims.fileSize,
        sizeName: sizeName(claims.fileSize),
        storageKey: objectKey,
        timestamp: publicationTimestamp,
        authorizationTime: now(),
      }),
      completePendingAttachmentUploadQuery(
        c.get("db"),
        claims.attachmentId,
        objectKey,
      ),
      attachmentCipherUpdateQuery(
        c.get("db"),
        cipher.id,
        claims.attachmentId,
        objectKey,
        pending.cipher_revision ?? publicationTimestamp,
      ),
      attachmentRevisionQuery(
        c.get("db"),
        claims.attachmentId,
        objectKey,
        publicationTimestamp,
      ),
    ]);
  } catch (error) {
    await discardUnpublishedBlob(c.env, objectKey).catch(() => undefined);
    throw error;
  }
  const published = await db
    .selectFrom("attachments as attachment")
    .innerJoin("ciphers as cipher", "cipher.id", "attachment.cipher_id")
    .select([
      "attachment.storage_key",
      "attachment.deleted_at",
      "cipher.updated_at",
    ])
    .where("attachment.id", "=", claims.attachmentId)
    .executeTakeFirst();
  if (published?.storage_key !== objectKey) {
    await discardUnpublishedBlob(c.env, objectKey);
    if (!published || published.deleted_at !== null)
      return errorResponse("Attachment upload is no longer available", 409);
    return new Response(null, { status: 201 });
  }
  const contextId = c.req.header("X-Device-Identifier") ?? null;
  const resource = {
    resource: "cipher",
    action: "upsert",
    operation: "update",
    id: cipher.id,
    contextId,
    resourceRevisionDate: toIso(published.updated_at),
  } as const;
  if (cipher.org_id) {
    c.executionCtx.waitUntil(
      notifyOrganizationCipherChange(c.env, {
        actorId: claims.userId,
        organizationId: cipher.org_id,
        revision: publicationTimestamp,
        change: resource,
        actorOnly: false,
      }).catch((error) =>
        logPushRelayFailure("organization.cipher.realtime.failed", error),
      ),
    );
    return new Response(null, { status: 201 });
  }
  c.executionCtx.waitUntil(
    Promise.all([
      publishVaultChange(
        c.env,
        [claims.userId],
        publicationTimestamp,
        resource,
      ).catch((error) => logPushRelayFailure("realtime.publish.failed", error)),
      publishPushVaultChange(
        c.env,
        claims.userId,
        null,
        contextId,
        publicationTimestamp,
        { resource },
      ).catch((error) => logPushRelayFailure("push.publish.failed", error)),
    ]),
  );
  return new Response(null, { status: 201 });
});

export const renewAttachmentUpload = factory.createHandlers(async (c) => {
  const cipher = c.get("cipher");
  const user = c.get("user");
  const attachmentId = c.req.param("attachmentId");
  if (!attachmentId) return errorResponse("Attachment id required", 400);
  if (cipher.deleted_at !== null) return errorResponse("Cipher not found", 404);
  const pending = await attachmentUploadsDb.getPendingAttachmentUpload(
    c.get("db"),
    attachmentId,
    cipher.id,
    now(),
  );
  if (
    !pending ||
    (pending.uploader_id !== null && pending.uploader_id !== user.id) ||
    (pending.security_stamp !== null &&
      pending.security_stamp !== user.security_stamp)
  )
    return errorResponse("Attachment upload not found", 404);
  if (pending.organization_admin) {
    const authorized = await writableAttachmentCipherQuery(
      c.get("db"),
      cipher.id,
      user.id,
      now(),
      user.security_stamp,
      { organizationAdmin: true },
    ).executeTakeFirst();
    if (!authorized) return errorResponse("Attachment upload not found", 404);
  }
  const secret = getSafeJwtSecret(c.env);
  if (!secret) return errorResponse("Server configuration error", 500);
  const token = await createAttachmentUploadToken(
    c.get("payload"),
    cipher.id,
    pending.id,
    {
      fileName: pending.file_name,
      key: pending.key,
      fileSize: pending.size,
    },
    secret,
  );
  return c.json({
    object: "attachment-fileUpload",
    fileUploadType: 0,
    url: buildDirectUploadUrl(
      c.req.raw,
      `/api/ciphers/${cipher.id}/attachment/${pending.id}`,
      token,
    ),
  });
});

export const getAttachment = factory.createHandlers(async (c) => {
  const cipher = c.get("cipher");
  const attachmentId = c.req.param("attachmentId");
  if (!attachmentId) return errorResponse("Attachment id required", 400);
  const session = c.get("payload");
  const organizationAdmin = Boolean(c.get("organizationCipherAdminGuard"));
  const attachment = await authorizedAttachmentMetadataQuery(
    c.get("db"),
    {
      userId: session.sub,
      securityStamp: session.sstamp,
      device: attachmentSessionDevice(session),
    },
    cipher.id,
    attachmentId,
    now(),
    organizationAdmin,
  ).executeTakeFirst();
  if (!attachment) return errorResponse("Attachment not found", 404);
  const secret = getSafeJwtSecret(c.env);
  if (!secret || !attachment.storage_key)
    return errorResponse("Attachment content not found", 404);
  const token = await createAttachmentDownloadToken(
    session,
    cipher.id,
    attachment.id,
    attachment.storage_key,
    secret,
    organizationAdmin ? { organizationAdmin: true } : undefined,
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
});

export const downloadAttachment = factory.createHandlers(async (c) => {
  const secret = getSafeJwtSecret(c.env);
  const token = c.req.query("token");
  if (!secret || !token) return errorResponse("Download token required", 401);
  const claims = await verifyAttachmentDownloadToken(token, secret);
  if (!claims) return errorResponse("Invalid or expired download token", 401);
  const stored = await getBlobObject(c.env, claims.storageKey).then(
    (object) => ({ object }),
    (error: unknown) => ({ error }),
  );
  const object = "object" in stored ? stored.object : null;
  let body = object?.body;
  try {
    // Storage reads can wait on I/O. Check current grants before releasing bytes.
    const allowed = await authorizedAttachmentDownloadQuery(
      c.get("db"),
      claims,
      now(),
    ).executeTakeFirst();
    if (claims.exp <= now())
      return errorResponse("Invalid or expired download token", 401);
    if (!allowed && claims.emergencyAccessId)
      return errorResponse("Emergency access is no longer approved.", 403);
    if (!allowed?.attachment_id)
      return errorResponse("Attachment not found", 404);
    if ("error" in stored) throw stored.error;
    if (!object || !body)
      return errorResponse("Attachment content not found", 404);
    const response = new Response(body, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(object.size),
        "Cache-Control": "private, no-store",
      },
    });
    body = null;
    return response;
  } finally {
    if (body) c.executionCtx.waitUntil(body.cancel().catch(() => undefined));
  }
});

export const deleteAttachment = factory.createHandlers(
  vValidator(
    "query",
    v.object({ replacementId: v.optional(v.pipe(v.string(), v.uuid())) }),
  ),
  async (c) => {
    const cipher = c.get("cipher");
    const user = c.get("user");
    const id = c.req.param("attachmentId");
    if (!id) return errorResponse("Attachment id required", 400);
    const { replacementId } = c.req.valid("query");
    const db = c.get("db");
    const organizationAdmin = Boolean(c.get("organizationCipherAdminGuard"));
    const ts = Math.max(now(), cipher.updated_at + 1);
    const deletionToken = crypto.randomUUID();
    const authorized = writableAttachmentCipherQuery(
      db,
      cipher.id,
      user.id,
      now(),
      user.security_stamp,
      {
        allowTrashed: true,
        organizationAdmin,
        device: attachmentSessionDevice(c.get("payload")),
      },
    );
    // The official client cancels a failed direct upload through the ordinary
    // attachment delete endpoint. Pending and published rows cannot coexist.
    const [cancelled, deleted] = await c.get("dbDialect").batch([
      db
        .deleteFrom("attachment_uploads")
        .where("id", "=", id)
        .where("cipher_id", "=", cipher.id)
        .where("uploader_id", "=", user.id)
        .where("security_stamp", "=", user.security_stamp)
        .where("organization_admin", "=", Number(organizationAdmin))
        .$if(Boolean(replacementId), (query) =>
          query.where(sql<boolean>`false`),
        )
        .where(({ exists }) => exists(authorized)),
      db
        .updateTable("attachments")
        .set({ deleted_at: ts, deletion_token: deletionToken })
        .where("id", "=", id)
        .where("cipher_id", "=", cipher.id)
        .where("deleted_at", "is", null)
        .where(({ eb, exists }) =>
          replacementId
            ? eb.and([
                eb("key", "is", null),
                exists(
                  db
                    .selectFrom("attachments as replacement")
                    .select("replacement.id")
                    .where("replacement.id", "=", replacementId)
                    .where("replacement.cipher_id", "=", cipher.id)
                    .where("replacement.key", "is not", null)
                    .where("replacement.storage_key", "is not", null)
                    .where("replacement.deleted_at", "is", null),
                ),
              ])
            : sql<boolean>`true`,
        )
        .where(({ exists }) => exists(authorized))
        .where(c.get("organizationCipherAdminGuard") ?? sql<boolean>`true`),
      deletedAttachmentCipherUpdateQuery(
        c.get("db"),
        cipher.id,
        id,
        deletionToken,
        ts,
      ),
      deletedAttachmentRevisionQuery(c.get("db"), id, deletionToken, ts),
      auditEventInsertQuery(
        c.get("db"),
        {
          actorUserId: c.get("user").id,
          action: "attachment.delete",
          category: "vault",
          targetType: "attachment",
          targetId: id,
          metadata: {
            ...auditRequestMetadata(c.req.raw),
            cipherId: cipher.id,
          },
        },
        sql<boolean>`EXISTS (
					SELECT 1 FROM attachments
					WHERE id = ${id} AND deletion_token = ${deletionToken}
				)`,
        ts,
      ),
    ]);
    if (cancelled.numAffectedRows !== 1n && deleted.numAffectedRows !== 1n)
      return replacementId
        ? errorResponse("Attachment or its replacement changed", 409)
        : errorResponse("Attachment not found", 404);
    const updated = await loadCipherResponse(c, cipher.id);
    return updated
      ? c.json({
          cipher: { ...updated, object: "cipherMini" },
          object: "deleteAttachment",
        })
      : errorResponse("Cipher access changed after attachment deletion", 409);
  },
);
