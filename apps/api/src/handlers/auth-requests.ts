import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import * as v from "valibot";
import { factory } from "../http/factory";
import { checkIpRateLimit } from "../middleware/rate-limit";
import {
  AuthRequestCreateSchema,
  AuthRequestResponseQuerySchema,
  AuthRequestUpdateSchema,
} from "../schemas/requests";
import { sessionIdentityQuery } from "../services/auth";
import * as authRequestsDb from "../services/db/auth-requests";
import * as devicesDb from "../services/db/devices";
import * as usersDb from "../services/db/users";
import {
  constantTimeCredentialEqual,
  hashCredential,
} from "../services/credential-protection";
import { parseDeviceTypeHeader } from "../services/auth-requests/device-type";
import { authRequestToResponse } from "../services/auth-requests/presentation";
import {
  logPushRelayFailure,
  publishPushAuthRequest,
} from "../services/push-relay";
import { publishAuthRequestNotification } from "../services/realtime";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";
import type { Context } from "hono";
import type { HonoEnv } from "../env";

async function notifyAuthRequest(
  c: Context<HonoEnv>,
  userId: string,
  requestId: string,
  deviceIdentifier: string,
) {
  const device = await devicesDb.getDevice(
    c.get("db"),
    userId,
    deviceIdentifier,
  );
  c.executionCtx.waitUntil(
    Promise.all([
      publishPushAuthRequest(
        c.env,
        userId,
        requestId,
        deviceIdentifier,
        device?.push_uuid ?? null,
      ).catch((error) =>
        logPushRelayFailure("push.auth-request.failed", error),
      ),
      publishAuthRequestNotification(
        c.env,
        userId,
        requestId,
        deviceIdentifier,
      ).catch((error) =>
        logPushRelayFailure("realtime.auth-request.failed", error),
      ),
    ]).then(() => undefined),
  );
}

export const createAuthRequest = factory.createHandlers(
  vValidator("json", AuthRequestCreateSchema),
  async (c) => {
    // Rate-limit only creation. The requester polls every few seconds while it
    // waits, so applying the shared IP quota to reads would break valid logins.
    if (!(await checkIpRateLimit(c, "auth-request"))) {
      return errorResponse("Too many auth requests. Try again later.", 429);
    }
    const db = c.get("db");
    const body = c.req.valid("json");
    const deviceTypeHeader = c.req.header("Device-Type");
    const headerDeviceType = parseDeviceTypeHeader(deviceTypeHeader);
    if (deviceTypeHeader !== undefined && headerDeviceType === null) {
      return errorResponse("Invalid device type", 400);
    }
    const requestDeviceType = headerDeviceType ?? body.deviceType;
    if (requestDeviceType === undefined) {
      return errorResponse("Device type not provided", 400);
    }
    if (body.type === 2)
      return errorResponse("Admin approval requires authentication", 400);
    const user = await usersDb.getUserByEmail(db, body.email);
    if (!user) return errorResponse("User not found", 404);

    const id = crypto.randomUUID();
    await authRequestsDb.createAuthRequest(db, {
      id,
      userId: user.id,
      type: body.type ?? 0,
      requestDeviceIdentifier: body.deviceIdentifier,
      requestDeviceType,
      requestIpAddress: c.req.header("CF-Connecting-IP") ?? null,
      accessCodeHash: await hashCredential(body.accessCode),
      publicKey: body.publicKey,
    });
    const authRequest = await authRequestsDb.getAuthRequestById(db, id);
    if (!authRequest)
      return errorResponse("Failed to create auth request", 500);
    await notifyAuthRequest(c, user.id, id, body.deviceIdentifier);
    return c.json(authRequestToResponse(authRequest, new URL(c.req.url).host));
  },
);

export const getAuthRequest = factory.createHandlers(async (c) =>
  c.json(authRequestToResponse(c.get("authRequest"), new URL(c.req.url).host)),
);

export const getAuthRequestResponse = factory.createHandlers(
  vValidator("query", AuthRequestResponseQuerySchema),
  async (c) => {
    const id = c.req.param("id");
    const { code } = c.req.valid("query");
    if (!id) return errorResponse("Not found", 404);
    const request = await authRequestsDb.getAuthRequestById(c.get("db"), id);
    if (
      !request ||
      request.unlock_session_binding ||
      authRequestsDb.isAuthRequestExpired(request) ||
      !constantTimeCredentialEqual(
        request.access_code_hash,
        await hashCredential(code),
      )
    )
      return errorResponse("Not found", 404);
    return c.json(authRequestToResponse(request, new URL(c.req.url).host));
  },
);

export const updateAuthRequest = factory.createHandlers(
  vValidator("json", AuthRequestUpdateSchema),
  async (c) => {
    const db = c.get("db");
    const authRequest = c.get("authRequest");
    if (authRequestsDb.isAuthRequestExpired(authRequest)) {
      return errorResponse("Auth request has expired", 400);
    }
    const body = c.req.valid("json");
    const responseDevice = await devicesDb.getDevice(
      db,
      c.get("user").id,
      body.deviceIdentifier,
    );
    if (!responseDevice) return errorResponse("Invalid device", 400);
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const device = db
      .selectFrom("devices")
      .select("id")
      .where("id", "=", responseDevice.id)
      .where("user_id", "=", responseDevice.user_id)
      .where("device_identifier", "=", body.deviceIdentifier)
      .where(sql<boolean>`session_stamp IS ${responseDevice.session_stamp}`);
    const payload = c.get("payload");
    if (
      authRequest.unlock_session_binding &&
      (payload.did !== body.deviceIdentifier ||
        !payload.dstamp ||
        body.deviceIdentifier === authRequest.request_device_identifier)
    )
      return errorResponse("Approve this request on another device", 403);
    const unlockRequester = authRequest.unlock_session_binding
      ? sql<boolean>`EXISTS ${authRequestsDb.activeDeviceUnlockRequester(db, authRequest)}
        AND creation_date >= ${now() - authRequestsDb.DEVICE_UNLOCK_TTL_SECONDS}`
      : sql<boolean>`true`;
    const decided = await authRequestsDb.approveAuthRequest(
      db,
      authRequest.id,
      body.approved,
      body.deviceIdentifier,
      body.approved ? body.key : null,
      body.approved ? body.masterPasswordHash : null,
      sql<boolean>`EXISTS ${session} AND EXISTS ${device} AND (${unlockRequester})`,
    );
    if (!decided)
      return errorResponse(
        "This login request or its approving device is no longer valid",
        409,
      );
    const updated = await authRequestsDb.getAuthRequestById(db, authRequest.id);
    if (!updated) return errorResponse("Failed to update auth request", 500);
    return c.json(authRequestToResponse(updated, new URL(c.req.url).host));
  },
);

export const listAuthRequests = factory.createHandlers(async (c) => {
  const requests = await authRequestsDb.getAuthRequestsByUserId(
    c.get("db"),
    c.get("user").id,
  );
  return c.json({
    data: requests.map((request) =>
      authRequestToResponse(request, new URL(c.req.url).host),
    ),
    object: "list",
    continuationToken: null,
  });
});

export const listPendingAuthRequests = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const userId = c.get("user").id;
  const requests = await authRequestsDb.getPendingAuthRequestsByUserId(
    db,
    userId,
  );
  return c.json({
    data: requests
      .filter(
        (request) =>
          !request.unlock_session_binding ||
          request.request_device_identifier !== c.get("payload").did,
      )
      .map((request) => ({
        ...authRequestToResponse(request, new URL(c.req.url).host),
        requestDeviceId: request.request_device_id,
      })),
    object: "list",
    continuationToken: null,
  });
});

function deviceUnlockSession(c: Context<HonoEnv>) {
  const db = c.get("db");
  const payload = c.get("payload");
  const rotationId = c.get("user").account_key_rotation_id;
  if (!payload.did || !payload.dstamp) return null;
  return {
    device: payload.did,
    binding: JSON.stringify([payload.sstamp, payload.dstamp, rotationId]),
    active: sessionIdentityQuery(db, payload)
      .where("account_key_rotation_id", "is", rotationId)
      .select("id"),
  };
}

export const createDeviceUnlockRequest = factory.createHandlers(
  vValidator(
    "json",
    v.object({
      publicKey: v.pipe(v.string(), v.minLength(1), v.maxLength(4096)),
    }),
  ),
  async (c) => {
    const session = deviceUnlockSession(c);
    if (!session) return errorResponse("Device session required", 401);
    if (!(await checkIpRateLimit(c, "auth-request")))
      return errorResponse("Too many auth requests. Try again later.", 429);
    const db = c.get("db");
    const id = crypto.randomUUID();
    const user = c.get("user");
    const timestamp = now();
    const proof = await hashCredential(crypto.randomUUID());
    const created = await db
      .insertInto("auth_requests")
      .columns([
        "id",
        "user_id",
        "type",
        "request_device_identifier",
        "request_device_type",
        "request_ip_address",
        "access_code_hash",
        "public_key",
        "creation_date",
        "unlock_session_binding",
      ])
      .expression(
        db
          .selectFrom("devices")
          .select([
            sql<string>`${id}`.as("id"),
            "user_id",
            sql<number>`1`.as("type"),
            "device_identifier",
            "type as request_device_type",
            sql<string | null>`${c.req.header("CF-Connecting-IP") ?? null}`.as(
              "request_ip_address",
            ),
            sql<string>`${proof}`.as("access_code_hash"),
            sql<string>`${c.req.valid("json").publicKey}`.as("public_key"),
            sql<number>`${timestamp}`.as("creation_date"),
            sql<string>`${session.binding}`.as("unlock_session_binding"),
          ])
          .where("user_id", "=", user.id)
          .where("device_identifier", "=", session.device)
          .where(({ exists }) => exists(session.active)),
      )
      .returningAll()
      .executeTakeFirst();
    if (!created) return errorResponse("Device session expired", 401);
    await notifyAuthRequest(c, user.id, id, session.device);
    return c.json(
      {
        id,
        expiresAt:
          (timestamp + authRequestsDb.DEVICE_UNLOCK_TTL_SECONDS) * 1000,
      },
      201,
    );
  },
);

function ownDeviceUnlockRequest(c: Context<HonoEnv>) {
  const session = deviceUnlockSession(c);
  if (!session) return null;
  const id = c.req.param("id");
  if (!id) return null;
  const db = c.get("db");
  const target = db
    .selectFrom("auth_requests")
    .select("id")
    .where("id", "=", id)
    .where("user_id", "=", c.get("user").id)
    .where("type", "=", 1)
    .where("request_device_identifier", "=", session.device)
    .where("unlock_session_binding", "=", session.binding)
    .where("authentication_date", "is", null)
    .where(({ exists }) => exists(session.active));
  return { db, target };
}

export const redeemDeviceUnlockRequest = factory.createHandlers(async (c) => {
  const request = ownDeviceUnlockRequest(c);
  if (!request) return errorResponse("Device session required", 401);
  const { db, target } = request;
  const timestamp = now();
  const fresh = target
    .where(
      "creation_date",
      ">=",
      timestamp - authRequestsDb.DEVICE_UNLOCK_TTL_SECONDS,
    )
    .where(
      "id",
      "=",
      authRequestsDb.latestUserAuthRequestId(
        db,
        sql.ref<string>("auth_requests.user_id"),
        sql.ref<string>("auth_requests.request_device_identifier"),
        timestamp - authRequestsDb.AUTH_REQUEST_TTL_SECONDS,
      ),
    );
  // Claim the approval and obtain the encrypted key in the same statement.
  const approved = await db
    .updateTable("auth_requests")
    .set({ authentication_date: timestamp })
    .where("id", "in", fresh)
    .where("approved", "=", 1)
    .where("key", "is not", null)
    .returning(["key", "master_password_hash"])
    .executeTakeFirst();
  if (approved?.key)
    return c.json({
      status: "approved" as const,
      key: approved.key,
      masterKey: !!approved.master_password_hash,
    });
  const waiting = await fresh.select("approved").executeTakeFirst();
  if (!waiting)
    return errorResponse("Device unlock request is no longer available", 404);
  return c.json({
    status:
      waiting.approved === 0 ? ("declined" as const) : ("pending" as const),
  });
});

export const cancelDeviceUnlockRequest = factory.createHandlers(async (c) => {
  const request = ownDeviceUnlockRequest(c);
  if (!request) return errorResponse("Device session required", 401);
  await request.db
    .updateTable("auth_requests")
    .set({ authentication_date: now(), key: null, master_password_hash: null })
    .where("id", "in", request.target)
    .execute();
  return c.body(null, 204);
});
