import type { Kysely } from "kysely";
import type { DB } from "../types/db";
import { encodeBase64Url } from "../utils/base64-url";
import { keyedCredentialHash } from "./credential-protection";

export function newRememberedDeviceToken() {
  return encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

export function rememberedDeviceProof(
  secret: string,
  user: { id: string; security_stamp: string },
  deviceIdentifier: string,
  token: string,
) {
  return keyedCredentialHash(secret, [
    "two-factor-remember",
    user.id,
    user.security_stamp,
    deviceIdentifier,
    token,
  ]);
}

export function liveRememberedDeviceQuery(
  db: Kysely<DB>,
  userId: string,
  deviceIdentifier: string,
  proof: string,
  timestamp: number,
) {
  return db
    .selectFrom("device_trust_tokens as trust")
    .select("trust.token")
    .where("trust.token", "=", proof)
    .where("trust.user_id", "=", userId)
    .where("trust.device_identifier", "=", deviceIdentifier)
    .where("trust.expires_at", ">", timestamp);
}
