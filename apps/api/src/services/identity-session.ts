import { type Kysely, type Selectable, sql } from "kysely";
import { LIMITS } from "../config";
import type { DB, Users } from "../types/db";
import { createRefreshToken, hashRefreshToken } from "../utils/jwt";
import { now } from "../utils/time";
import { generateAccessToken } from "./auth";
import { AUTH_REQUEST_TTL_SECONDS } from "./db/auth-requests";
import type { D1Dialect } from "./db/d1-dialect";
import * as devicesDb from "./db/devices";
import { liveRememberedDeviceQuery } from "./remembered-two-factor";

export interface LoginDeviceInfo {
  identifier: string;
  name: string;
  type: number;
  pushToken?: string | null;
}

export interface LoginDeviceSession {
  identifier: string;
  sessionStamp: string;
}

export interface IssuedIdentitySession {
  accessToken: string;
  refreshToken: string;
  deviceSession: LoginDeviceSession | null;
  registeredDevice: boolean;
}

export interface AuthRequestConsumption {
  id: string;
  token: string;
}

function sessionEligibility(
  userId: string,
  expectedSecurityStamp: string,
  deviceSession: LoginDeviceSession | null,
) {
  return sql<boolean>`
		${userEligibility(userId, expectedSecurityStamp)}
		AND (
		  (
		    ${deviceSession?.identifier ?? null} IS NULL
		    AND ${deviceSession?.sessionStamp ?? null} IS NULL
		  )
		  OR EXISTS (
		    SELECT 1 FROM devices current_device
		    WHERE current_device.user_id = current_user.id
		      AND current_device.device_identifier = ${deviceSession?.identifier ?? null}
		      AND current_device.session_stamp = ${deviceSession?.sessionStamp ?? null}
		      AND current_device.banned = 0
		  )
		)
	`;
}

function userEligibility(userId: string, expectedSecurityStamp: string) {
  return sql<boolean>`
		current_user.id = ${userId}
		AND current_user.status = 'active'
		AND current_user.deletion_requested_at IS NULL
		AND current_user.security_stamp = ${expectedSecurityStamp}
	`;
}

function rememberedDeviceEligibility(
  db: Kysely<DB>,
  userId: string,
  deviceIdentifier: string | undefined,
  proof: string | undefined,
  timestamp: number,
) {
  if (!proof) return sql<boolean>`TRUE`;
  if (!deviceIdentifier) return sql<boolean>`FALSE`;
  return sql<boolean>`EXISTS ${liveRememberedDeviceQuery(db, userId, deviceIdentifier, proof, timestamp)}`;
}

function loginPasskeyEligibility(userId: string, passkeyId?: string) {
  return passkeyId
    ? sql<boolean>`EXISTS (
        SELECT 1 FROM webauthn_credentials
        WHERE id = ${passkeyId} AND user_id = ${userId} AND purpose = 'login'
      )`
    : sql<boolean>`TRUE`;
}

export function loginDeviceUpsertQuery(
  db: Kysely<DB>,
  args: {
    userId: string;
    expectedSecurityStamp: string;
    newDeviceId: string;
    device: LoginDeviceInfo;
    deviceSession: LoginDeviceSession;
    sessionTime: number;
    authRequest?: AuthRequestConsumption | null;
    rememberedDeviceProof?: string;
    apiKeyHash?: string;
    loginPasskeyId?: string;
  },
) {
  return sql<{ id: string; session_stamp: string; banned: number }>`
		INSERT INTO devices (
			id, user_id, device_identifier, name, type, session_stamp,
			push_token, push_uuid, created_at, updated_at
		)
		SELECT
			${args.newDeviceId}, current_user.id, ${args.device.identifier}, ${args.device.name},
			${args.device.type}, ${args.deviceSession.sessionStamp},
			${args.device.pushToken ?? null},
			${args.device.pushToken ? crypto.randomUUID() : null},
			${args.sessionTime}, ${args.sessionTime}
		FROM users current_user
		WHERE ${userEligibility(args.userId, args.expectedSecurityStamp)}
		  ${args.apiKeyHash ? sql`AND current_user.api_key_hash = ${args.apiKeyHash}` : sql``}
		  AND ${rememberedDeviceEligibility(db, args.userId, args.device.identifier, args.rememberedDeviceProof, args.sessionTime)}
		  AND ${loginPasskeyEligibility(args.userId, args.loginPasskeyId)}
		  AND ${
        args.authRequest
          ? sql<boolean>`EXISTS (
						SELECT 1 FROM auth_requests request
						WHERE request.id = ${args.authRequest.id}
						  AND request.user_id = ${args.userId}
						  AND request.consumption_token = ${args.authRequest.token}
					)`
          : sql<boolean>`TRUE`
      }
		ON CONFLICT(user_id, device_identifier) DO UPDATE SET
			name = excluded.name,
			type = excluded.type,
			push_token = COALESCE(excluded.push_token, devices.push_token),
			push_uuid = CASE
				WHEN excluded.push_token IS NULL THEN devices.push_uuid
				ELSE COALESCE(devices.push_uuid, excluded.push_uuid)
			END,
			session_stamp = COALESCE(devices.session_stamp, excluded.session_stamp),
			last_seen_at = excluded.updated_at,
			updated_at = excluded.updated_at
		RETURNING id, session_stamp, banned
	`.compile(db);
}

export function identitySessionInsertQuery(
  db: Kysely<DB>,
  args: {
    refreshTokenHash: string;
    userId: string;
    expectedSecurityStamp: string;
    deviceSession: LoginDeviceSession | null;
    sessionTime: number;
    authRequest?: AuthRequestConsumption | null;
    rememberedDeviceProof?: string;
    loginPasskeyId?: string;
  },
) {
  return sql`
		INSERT INTO refresh_tokens (
			token, user_id, expires_at, device_identifier, device_session_stamp
		)
		SELECT
			${args.refreshTokenHash}, current_user.id,
			${args.sessionTime + LIMITS.auth.refreshTokenTtlSeconds},
			${args.deviceSession?.identifier ?? null},
			${args.deviceSession?.sessionStamp ?? null}
		FROM users current_user
		WHERE ${sessionEligibility(
      args.userId,
      args.expectedSecurityStamp,
      args.deviceSession,
    )}
		  AND ${rememberedDeviceEligibility(db, args.userId, args.deviceSession?.identifier, args.rememberedDeviceProof, args.sessionTime)}
		  AND ${loginPasskeyEligibility(args.userId, args.loginPasskeyId)}
		  AND ${
        args.authRequest
          ? sql<boolean>`EXISTS (
						SELECT 1 FROM auth_requests request
						WHERE request.id = ${args.authRequest.id}
						  AND request.user_id = ${args.userId}
						  AND request.consumption_token = ${args.authRequest.token}
					)`
          : sql<boolean>`TRUE`
      }
	`.compile(db);
}

export function refreshTokenRevisionQuery(
  db: Kysely<DB>,
  userId: string,
  refreshTokenHash: string,
  timestamp: number,
) {
  return sql`
		INSERT INTO user_revisions (user_id, revision_date)
		SELECT user_id, ${timestamp}
		FROM refresh_tokens
		WHERE token = ${refreshTokenHash} AND user_id = ${userId}
		ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
			user_revisions.revision_date + 1,
			excluded.revision_date
		)
	`.compile(db);
}

export function successfulLoginFailureClearQuery(
  db: Kysely<DB>,
  args: {
    identifierHash: string;
    refreshTokenHash: string;
    userId: string;
  },
) {
  return sql`
		DELETE FROM login_attempts
		WHERE identifier_hash = ${args.identifierHash}
		  AND EXISTS (
		    SELECT 1 FROM refresh_tokens
		    WHERE token = ${args.refreshTokenHash}
		      AND user_id = ${args.userId}
		  )
	`.compile(db);
}

export function authRequestConsumptionClaimQuery(
  db: Kysely<DB>,
  args: {
    request: AuthRequestConsumption;
    userId: string;
    expectedSecurityStamp: string;
    deviceSession: LoginDeviceSession | null;
    timestamp: number;
    rememberedDeviceProof?: string;
  },
) {
  return sql`
		UPDATE auth_requests
		SET authentication_date = ${args.timestamp},
		    consumption_token = ${args.request.token}
		WHERE id = ${args.request.id}
		  AND user_id = ${args.userId}
		  AND type = 0
		  AND approved = 1
		  AND response_date IS NOT NULL
		  AND authentication_date IS NULL
		  AND consumption_token IS NULL
		  AND creation_date >= ${args.timestamp - AUTH_REQUEST_TTL_SECONDS}
		  AND ${rememberedDeviceEligibility(db, args.userId, args.deviceSession?.identifier, args.rememberedDeviceProof, args.timestamp)}
		  AND EXISTS (
		    SELECT 1 FROM users current_user
		    WHERE ${userEligibility(args.userId, args.expectedSecurityStamp)}
		  )
		  AND ${
        args.deviceSession
          ? sql<boolean>`(
		      NOT EXISTS (
		        SELECT 1 FROM devices claim_device
		        WHERE claim_device.user_id = ${args.userId}
		          AND claim_device.device_identifier = ${args.deviceSession.identifier}
		      )
		      OR EXISTS (
		        SELECT 1 FROM devices claim_device
		        WHERE claim_device.user_id = ${args.userId}
		          AND claim_device.device_identifier = ${args.deviceSession.identifier}
		          AND claim_device.banned = 0
		          AND (
		            claim_device.session_stamp IS NULL
		            OR claim_device.session_stamp = ${args.deviceSession.sessionStamp}
		          )
		      )
		    )`
          : sql<boolean>`TRUE`
      }
	`.compile(db);
}

async function prepareLoginDevice(
  db: Kysely<DB>,
  userId: string,
  device: LoginDeviceInfo,
): Promise<LoginDeviceSession | null> {
  if (!device.identifier) return null;
  const stored = await devicesDb.getDevice(db, userId, device.identifier);
  return {
    identifier: device.identifier,
    sessionStamp: stored?.session_stamp ?? crypto.randomUUID(),
  };
}

export async function issueIdentitySession(
  args: {
    db: Kysely<DB>;
    dialect: D1Dialect;
    user: Selectable<Users>;
    device: LoginDeviceInfo;
    jwtSecret: string;
    clientId?: string;
    loginFailureIdentifierHash?: string | null;
    authRequest?: AuthRequestConsumption | null;
    rememberedDeviceProof?: string;
    newRememberedDeviceProof?: string;
    loginPasskeyId?: string;
  },
  deviceConflictRetries = 1,
): Promise<IssuedIdentitySession | null> {
  const deviceSession = await prepareLoginDevice(
    args.db,
    args.user.id,
    args.device,
  );
  const accessToken = await generateAccessToken(
    args.user,
    deviceSession,
    args.jwtSecret,
    args.clientId,
  );
  const refreshToken = createRefreshToken();
  const sessionTime = now();
  const refreshTokenHash = await hashRefreshToken(refreshToken);
  const session = {
    userId: args.user.id,
    expectedSecurityStamp: args.user.security_stamp,
    sessionTime,
    authRequest: args.authRequest,
    rememberedDeviceProof: args.rememberedDeviceProof,
    loginPasskeyId: args.loginPasskeyId,
  };
  const claims = args.authRequest
    ? [
        authRequestConsumptionClaimQuery(args.db, {
          ...session,
          request: args.authRequest,
          deviceSession,
          timestamp: sessionTime,
        }),
      ]
    : [];
  const newDeviceId = deviceSession ? crypto.randomUUID() : null;
  const devices =
    deviceSession && newDeviceId
      ? [
          loginDeviceUpsertQuery(args.db, {
            ...session,
            newDeviceId,
            device: args.device,
            deviceSession,
          }),
        ]
      : [];
  const queries = [
    ...claims,
    ...devices,
    identitySessionInsertQuery(args.db, {
      ...session,
      refreshTokenHash,
      deviceSession,
    }),
    refreshTokenRevisionQuery(
      args.db,
      args.user.id,
      refreshTokenHash,
      sessionTime,
    ),
    ...(args.loginFailureIdentifierHash
      ? [
          successfulLoginFailureClearQuery(args.db, {
            identifierHash: args.loginFailureIdentifierHash,
            refreshTokenHash,
            userId: args.user.id,
          }),
        ]
      : []),
  ];
  if (deviceSession && args.newRememberedDeviceProof) {
    const issuedSession = args.db
      .selectFrom("refresh_tokens")
      .select("token")
      .where("token", "=", refreshTokenHash)
      .where("user_id", "=", args.user.id)
      .where("device_identifier", "=", deviceSession.identifier);
    queries.push(
      args.db
        .deleteFrom("device_trust_tokens")
        .where("user_id", "=", args.user.id)
        .where("device_identifier", "=", deviceSession.identifier)
        .where((eb) => eb.exists(issuedSession))
        .compile(),
      sql`
        INSERT INTO device_trust_tokens (token, user_id, device_identifier, expires_at)
        SELECT ${args.newRememberedDeviceProof}, ${args.user.id}, ${deviceSession.identifier},
          ${sessionTime + LIMITS.auth.twoFactorRememberTtlSeconds}
        WHERE EXISTS ${issuedSession}
      `.compile(args.db),
    );
  }
  const results = await args.dialect.batch(queries);
  const inserted = results[claims.length + devices.length];
  if (
    inserted.numAffectedRows !== 1n ||
    (args.authRequest && results[0].numAffectedRows !== 1n)
  )
    return retryAfterDeviceConflict(args, deviceSession, deviceConflictRetries);
  // An upsert on a known device returns its existing ID. Only the login
  // that inserted the row can return the newly generated ID.
  const deviceRow = devices.length ? results[claims.length].rows[0] : null;
  const registeredDevice =
    !!deviceRow &&
    typeof deviceRow === "object" &&
    "id" in deviceRow &&
    deviceRow.id === newDeviceId;
  return { accessToken, refreshToken, deviceSession, registeredDevice };
}

async function retryAfterDeviceConflict(
  args: Parameters<typeof issueIdentitySession>[0],
  expectedDevice: LoginDeviceSession | null,
  retriesRemaining: number,
): Promise<IssuedIdentitySession | null> {
  if (!expectedDevice || retriesRemaining < 1) return null;
  const stored = await devicesDb.getDevice(
    args.db,
    args.user.id,
    expectedDevice.identifier,
  );
  if (
    !stored?.session_stamp ||
    stored.session_stamp === expectedDevice.sessionStamp
  )
    return null;
  return issueIdentitySession(args, retriesRemaining - 1);
}
