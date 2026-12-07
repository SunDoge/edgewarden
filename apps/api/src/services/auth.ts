import { type Kysely, type Selectable, sql } from "kysely";
import { LIMITS } from "../config";
import type { DB, Users } from "../types/db";
import type { JWTPayload } from "../utils/jwt";
import {
  createJWT,
  createRefreshToken,
  hashRefreshToken,
  verifyJWT,
} from "../utils/jwt";
import { now } from "../utils/time";
import * as refreshTokensDb from "./db/refresh-tokens";

const SERVER_HASH_ITERATIONS = 100_000;
const SERVER_HASH_PREFIX = "$s$";

/** Authentication state is deliberately not isolate-cached. Password changes,
 * account bans, deletion, and device revocation must take effect across every
 * Worker isolate on the next request. Keep these hooks so mutation handlers do
 * not need environment-specific cache knowledge. */
export function invalidateUserCache(_userId: string): void {}

/** A full instance restore replaces users and devices outside the request's
 * Kysely connection. Clear isolate-local authentication state immediately so
 * pre-restore access tokens cannot survive until the normal cache TTL. */
export function invalidateAllAuthCaches(): void {}

/** Server-side second layer: PBKDF2-SHA256(clientHash, email, 100k iterations) */
export async function hashPasswordServer(
  clientHash: string,
  email: string,
): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(clientHash),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const salt = new TextEncoder().encode(email.toLowerCase().trim());
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations: SERVER_HASH_ITERATIONS,
    },
    keyMaterial,
    256,
  );
  let binary = "";
  for (const b of new Uint8Array(bits)) binary += String.fromCharCode(b);
  return SERVER_HASH_PREFIX + btoa(binary);
}

function constantTimeEquals(a: string, b: string): boolean {
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

export async function verifyPassword(
  inputHash: string,
  storedHash: string,
  email: string,
): Promise<boolean> {
  if (!storedHash.startsWith(SERVER_HASH_PREFIX)) {
    return constantTimeEquals(inputHash, storedHash);
  }
  const serverHash = await hashPasswordServer(inputHash, email);
  return constantTimeEquals(serverHash, storedHash);
}

export async function generateAccessToken(
  user: Selectable<Users>,
  device?: { identifier: string; sessionStamp: string } | null,
  secret?: string,
  clientId?: string,
): Promise<string> {
  // secret passed in so this function works without env coupling
  return createJWT(
    {
      sub: user.id,
      email: user.email,
      email_verified: user.email_verified === 1,
      name: user.name,
      sstamp: user.security_stamp,
      ...(clientId && { client_id: clientId }),
      ...(device
        ? { did: device.identifier, dstamp: device.sessionStamp }
        : {}),
    },
    secret!,
  );
}

export async function saveRefreshToken(
  db: Kysely<DB>,
  token: string,
  userId: string,
  deviceIdentifier: string | null,
  deviceSessionStamp: string | null,
): Promise<void> {
  const hashed = await hashRefreshToken(token);
  const expiresAt = now() + LIMITS.auth.refreshTokenTtlSeconds;
  await refreshTokensDb.saveRefreshToken(
    db,
    hashed,
    userId,
    expiresAt,
    deviceIdentifier,
    deviceSessionStamp,
  );
}

export interface VerifiedContext {
  payload: JWTPayload;
  user: Selectable<Users>;
}

export type SessionIdentity = Pick<
  JWTPayload,
  "sub" | "sstamp" | "did" | "dstamp"
>;

export function sessionIdentityQuery(db: Kysely<DB>, session: SessionIdentity) {
  const { sub, sstamp, did, dstamp } = session;
  const account = db
    .selectFrom("users")
    .where("id", "=", sub)
    .where("security_stamp", "=", sstamp)
    .where("status", "=", "active")
    .where("deletion_requested_at", "is", null);
  if (!did) return account;
  if (!dstamp) return account.where(sql<boolean>`false`);
  return account.where(({ exists }) =>
    exists(
      db
        .selectFrom("devices")
        .select("id")
        .where("user_id", "=", sub)
        .where("device_identifier", "=", did)
        .where("session_stamp", "=", dstamp),
    ),
  );
}

export async function verifySessionIdentity(
  db: Kysely<DB>,
  session: SessionIdentity,
): Promise<Selectable<Users> | null> {
  if (session.did && !session.dstamp) return null;
  return (
    (await sessionIdentityQuery(db, session).selectAll().executeTakeFirst()) ??
    null
  );
}

export async function verifyAccessToken(
  authHeader: string | null,
  db: Kysely<DB>,
  secret: string,
): Promise<VerifiedContext | null> {
  if (!authHeader) return null;
  const parts = authHeader.split(" ");
  if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer") return null;

  const payload = await verifyJWT(parts[1], secret);
  if (!payload) return null;

  const user = await verifySessionIdentity(db, payload);
  return user ? { payload, user } : null;
}

export { createRefreshToken };
