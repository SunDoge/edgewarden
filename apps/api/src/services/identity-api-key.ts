import type { Kysely, Selectable } from "kysely";
import type { DB, Users } from "../types/db";
import { now } from "../utils/time";
import { generateAccessToken } from "./auth";
import {
  constantTimeCredentialEqual,
  hashCredential,
} from "./credential-protection";
import * as usersDb from "./db/users";
import {
  type LoginDeviceInfo,
  loginDeviceUpsertQuery,
} from "./identity-session";

export type ApiKeyAuthenticationResult =
  | {
      ok: true;
      user: Selectable<Users>;
      accessToken: string;
      registeredDevice: boolean;
    }
  | { ok: false; reason: "invalid_client_id" | "invalid_credentials" };

export async function authenticateApiKey(args: {
  db: Kysely<DB>;
  clientId: string;
  clientSecret: string;
  jwtSecret: string;
  device: LoginDeviceInfo;
}): Promise<ApiKeyAuthenticationResult> {
  const match = args.clientId.trim().match(/^user\.(.+)$/);
  if (!match) return { ok: false, reason: "invalid_client_id" };

  const user = await usersDb.getUserById(args.db, match[1]);
  const suppliedHash = args.clientSecret
    ? await hashCredential(args.clientSecret.trim())
    : "";
  if (
    user?.status !== "active" ||
    user.deletion_requested_at !== null ||
    !user.api_key_hash ||
    !constantTimeCredentialEqual(user.api_key_hash, suppliedHash)
  ) {
    return { ok: false, reason: "invalid_credentials" };
  }
  const identifier = args.device.identifier;
  let sessionStamp: string | null = null;
  let registeredDevice = false;
  if (identifier) {
    const newDeviceId = crypto.randomUUID();
    const result = await args.db.executeQuery(
      loginDeviceUpsertQuery(args.db, {
        userId: user.id,
        expectedSecurityStamp: user.security_stamp,
        newDeviceId,
        device: args.device,
        deviceSession: { identifier, sessionStamp: crypto.randomUUID() },
        sessionTime: now(),
        apiKeyHash: user.api_key_hash,
      }),
    );
    const row = result.rows[0];
    if (!row?.session_stamp || row.banned)
      return { ok: false, reason: "invalid_credentials" };
    sessionStamp = row.session_stamp;
    registeredDevice = row.id === newDeviceId;
  }
  return {
    ok: true,
    user,
    accessToken: await generateAccessToken(
      user,
      sessionStamp ? { identifier, sessionStamp } : null,
      args.jwtSecret,
      args.clientId.trim(),
    ),
    registeredDevice,
  };
}
