import { matchesAccountCiphertextFormat } from "../utils/user-decryption";
import { vValidator } from "@hono/valibot-validator";
import { LIMITS } from "../config";
import { factory } from "../http/factory";
import { CreateFileSendSchema } from "../schemas/sends";
import { discardUnpublishedBlob } from "../services/blob-gc";
import {
  createSendFileUploadObjectKey,
  getBlobStorageMaxBytes,
  getSendFileObjectKey,
  putBlobObject,
} from "../services/blob-store";
import { executeBatch, revisionQuery } from "../services/db/batch";
import {
  isSendFilePublished,
  publishSendFileObject,
} from "../services/sends/file-storage";
import { setSendPassword } from "../services/sends/password";
import { sendEmailVerificationEnabled } from "../services/sends/recipient-codes";
import {
  parseDateSeconds,
  parseInteger,
  parseStoredSendData,
  sendToResponse,
  serializeSendEmails,
} from "../services/sends/presentation";
import { parseDirectUploadPayload } from "../utils/direct-upload";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

export const createFileSend = factory.createHandlers(
  vValidator("json", CreateFileSendSchema),
  async (c) => {
    const db = c.get("db");
    const user = c.get("user");
    const body = c.req.valid("json");
    const type = parseInteger(body.type ?? body.Type);
    if (type !== 1) {
      return errorResponse("Send content is not a file", 400);
    }

    const fileLength = parseInteger(body.fileLength ?? body.FileLength);
    if (fileLength === null || fileLength < 1) {
      return errorResponse("Invalid send length", 400);
    }
    const maxFileSize = getBlobStorageMaxBytes(
      c.env,
      LIMITS.send.maxFileSizeBytes,
    );
    if (fileLength > maxFileSize) {
      return errorResponse("Send storage limit exceeded with this file", 400);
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

    const fileRaw = body.file ?? body.File;
    if (!fileRaw) {
      return errorResponse("Send data not provided", 400);
    }

    const fileId = crypto.randomUUID();
    const fileData = {
      id: fileId,
      size: fileLength,
      sizeName:
        fileRaw.sizeName || `${(fileLength / 1024 / 1024).toFixed(2)} MB`,
      fileName: fileRaw.fileName || name,
      validated: false,
    };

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
    const sendId = crypto.randomUUID();
    const send: any = {
      id: sendId,
      user_id: user.id,
      org_id: null,
      type: 1,
      name,
      notes,
      data: JSON.stringify(fileData),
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
      storage_key: getSendFileObjectKey(sendId, fileId),
    };

    if (typeof password === "string" && password.length > 0) {
      await setSendPassword(send, password);
    }

    await executeBatch(c.get("dbDialect"), [
      db.insertInto("sends").values(send),
      revisionQuery(db, user.id, ts),
    ]);

    return c.json({
      fileUploadType: 0,
      object: "send-fileUpload",
      url: new URL(
        `/api/sends/${send.id}/file/${fileId}`,
        c.req.url,
      ).toString(),
      sendResponse: sendToResponse(send),
    });
  },
);

export const getSendFileUpload = factory.createHandlers(async (c) => {
  const send = c.get("send");
  const fileId = c.get("sendFileId");

  if (await isSendFilePublished(c.env, send, fileId))
    return errorResponse("Send file not found", 404);

  return c.json({
    fileUploadType: 0,
    object: "send-fileUpload",
    url: new URL(`/api/sends/${send.id}/file/${fileId}`, c.req.url).toString(),
    sendResponse: sendToResponse(send),
  });
});

export const uploadSendFile = factory.createHandlers(async (c) => {
  const send = c.get("send");
  const fileId = c.get("sendFileId");
  if (await isSendFilePublished(c.env, send, fileId))
    return errorResponse("File has already been uploaded.", 400);
  const maxFileSize = getBlobStorageMaxBytes(
    c.env,
    LIMITS.send.maxFileSizeBytes,
  );
  const upload = await parseDirectUploadPayload(c.req.raw, {
    expectedSize: parseInteger(parseStoredSendData(send).size),
    maxFileSize,
    tooLargeMessage: "Send storage limit exceeded with this file",
  });
  if (upload instanceof Response) return upload;

  const candidateKey = createSendFileUploadObjectKey(send.id, fileId);
  try {
    await putBlobObject(c.env, candidateKey, upload.body, {
      size: upload.size,
      contentType: upload.contentType,
      customMetadata: { sendId: send.id, fileId },
    });
    const publication = await publishSendFileObject(
      c.get("db"),
      c.get("dbDialect"),
      {
        sendId: send.id,
        session: c.get("payload"),
        fileId,
        storageKey: candidateKey,
        expectedStorageKey: send.storage_key,
      },
    );
    if (publication !== "published") {
      await discardUnpublishedBlob(c.env, candidateKey);
      if (publication === "unauthorized")
        return errorResponse("Unauthorized", 401);
      return publication === "conflict"
        ? errorResponse("Send file changed during upload.", 409)
        : errorResponse("Send not found. Unable to save the file.", 404);
    }
  } catch (error) {
    await discardUnpublishedBlob(c.env, candidateKey).catch(() => undefined);
    throw error;
  }
  return new Response(null, { status: 201 });
});
