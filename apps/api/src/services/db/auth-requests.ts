import { type Expression, type Kysely, type Selectable, sql } from "kysely";
import type { AuthRequests, DB } from "../../types/db";
import { now } from "../../utils/time";

// Bitwarden user device-approval requests expire after 15 minutes.
export const AUTH_REQUEST_TTL_SECONDS = 15 * 60;
export const DEVICE_UNLOCK_TTL_SECONDS = 2 * 60;

export function isAuthRequestExpired(req: Selectable<AuthRequests>): boolean {
  const ttl = req.unlock_session_binding
    ? DEVICE_UNLOCK_TTL_SECONDS
    : AUTH_REQUEST_TTL_SECONDS;
  return req.creation_date + ttl < now();
}

export function activeDeviceUnlockRequester(
  db: Kysely<DB>,
  request: Selectable<AuthRequests>,
) {
  return db
    .selectFrom("users as requester")
    .innerJoin(
      "devices as requested_device",
      "requested_device.user_id",
      "requester.id",
    )
    .select("requester.id")
    .where("requester.id", "=", request.user_id)
    .where("requester.status", "=", "active")
    .where("requester.deletion_requested_at", "is", null)
    .where(
      "requested_device.device_identifier",
      "=",
      request.request_device_identifier,
    )
    .where(sql<boolean>`json_array(requester.security_stamp, requested_device.session_stamp,
      requester.account_key_rotation_id) = ${request.unlock_session_binding}`);
}

export function latestUserAuthRequestId(
  db: Kysely<DB>,
  userId: Expression<string>,
  deviceIdentifier: Expression<string>,
  cutoff: number,
) {
  // Choose the latest user-driven request before filtering by approval state.
  // rowid breaks ties between requests made in the same Unix second.
  return db
    .selectFrom("auth_requests as newest")
    .select("newest.id")
    .where("newest.user_id", "=", userId)
    .where("newest.request_device_identifier", "=", deviceIdentifier)
    .where("newest.type", "in", [0, 1])
    .where("newest.creation_date", ">=", cutoff)
    .orderBy("newest.creation_date", "desc")
    .orderBy(sql`newest.rowid`, "desc")
    .limit(1);
}

export async function createAuthRequest(
  db: Kysely<DB>,
  data: {
    id: string;
    userId: string;
    type: number;
    requestDeviceIdentifier: string;
    requestDeviceType: number;
    requestIpAddress: string | null;
    accessCodeHash: string;
    publicKey: string;
  },
): Promise<void> {
  await db
    .insertInto("auth_requests")
    .values({
      id: data.id,
      user_id: data.userId,
      type: data.type,
      request_device_identifier: data.requestDeviceIdentifier,
      request_device_type: data.requestDeviceType,
      request_ip_address: data.requestIpAddress,
      access_code_hash: data.accessCodeHash,
      public_key: data.publicKey,
      creation_date: now(),
    })
    .execute();
}

export async function getAuthRequestById(
  db: Kysely<DB>,
  id: string,
): Promise<Selectable<AuthRequests> | null> {
  return (
    (await db
      .selectFrom("auth_requests")
      .selectAll()
      .where("id", "=", id)
      .executeTakeFirst()) ?? null
  );
}

export function unconsumedApprovedLoginRequestQuery(
  db: Kysely<DB>,
  userId: string,
  id: string,
  timestamp = now(),
) {
  return db
    .selectFrom("auth_requests")
    .where("id", "=", id)
    .where("user_id", "=", userId)
    .where("type", "=", 0)
    .where("approved", "=", 1)
    .where("response_date", "is not", null)
    .where("authentication_date", "is", null)
    .where("consumption_token", "is", null)
    .where("creation_date", ">=", timestamp - AUTH_REQUEST_TTL_SECONDS);
}

export async function getPendingAuthRequestsForDevice(
  db: Kysely<DB>,
  userId: string,
  deviceIdentifier: string,
): Promise<Selectable<AuthRequests>[]> {
  const cutoff = now() - AUTH_REQUEST_TTL_SECONDS;
  return db
    .selectFrom("auth_requests")
    .selectAll()
    .where("user_id", "=", userId)
    .where("request_device_identifier", "=", deviceIdentifier)
    .where("approved", "is", null)
    .where("creation_date", ">=", cutoff)
    .orderBy("creation_date", "desc")
    .execute();
}

export async function getAuthRequestsByUserId(
  db: Kysely<DB>,
  userId: string,
): Promise<Selectable<AuthRequests>[]> {
  return db
    .selectFrom("auth_requests")
    .selectAll()
    .where("user_id", "=", userId)
    .orderBy("creation_date", "desc")
    .execute();
}

export async function getPendingAuthRequestsByUserId(
  db: Kysely<DB>,
  userId: string,
) {
  const cutoff = now() - AUTH_REQUEST_TTL_SECONDS;
  return db
    .selectFrom("auth_requests as request")
    .leftJoin("devices as device", (join) =>
      join
        .onRef("device.user_id", "=", "request.user_id")
        .onRef(
          "device.device_identifier",
          "=",
          "request.request_device_identifier",
        ),
    )
    .selectAll("request")
    .select("device.id as request_device_id")
    .where("request.user_id", "=", userId)
    .where("request.approved", "is", null)
    .where("request.response_date", "is", null)
    .where("request.authentication_date", "is", null)
    .where("request.creation_date", ">=", cutoff)
    .where(({ eb, or }) =>
      or([
        eb("request.unlock_session_binding", "is", null),
        eb("request.creation_date", ">=", now() - DEVICE_UNLOCK_TTL_SECONDS),
      ]),
    )
    .where(
      "request.id",
      "=",
      latestUserAuthRequestId(
        db,
        sql.ref<string>("request.user_id"),
        sql.ref<string>("request.request_device_identifier"),
        cutoff,
      ),
    )
    .orderBy("request.creation_date", "desc")
    .orderBy(sql`request.rowid`, "desc")
    .execute();
}

export async function approveAuthRequest(
  db: Kysely<DB>,
  id: string,
  approved: boolean,
  responseDeviceIdentifier: string,
  key: string | null,
  masterPasswordHash: string | null,
  requires?: Expression<boolean>,
): Promise<boolean> {
  const timestamp = now();
  const cutoff = timestamp - AUTH_REQUEST_TTL_SECONDS;
  let query = db
    .updateTable("auth_requests")
    .set({
      approved: approved ? 1 : 0,
      response_device_identifier: responseDeviceIdentifier,
      key,
      master_password_hash: masterPasswordHash,
      response_date: timestamp,
    })
    .where("id", "=", id)
    .where("approved", "is", null)
    .where("response_date", "is", null)
    .where("authentication_date", "is", null)
    .where("consumption_token", "is", null)
    .where("creation_date", ">=", cutoff);
  if (requires) query = query.where(requires);

  // An older prompt may still be rejected to dismiss it safely.
  if (approved) {
    query = query.where(
      "id",
      "=",
      latestUserAuthRequestId(
        db,
        sql.ref<string>("auth_requests.user_id"),
        sql.ref<string>("auth_requests.request_device_identifier"),
        cutoff,
      ),
    );
  }

  const result = await query.executeTakeFirst();
  return result.numUpdatedRows === 1n;
}
