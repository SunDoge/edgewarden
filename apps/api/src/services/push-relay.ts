import { createDatabase } from "../middleware/db";
import type { Kysely } from "kysely";
import type { DB } from "../types/db";
import type { WorkerBindings } from "../worker-bindings";
import { keyedCredentialHash } from "./credential-protection";
import type { VaultResourceMessage } from "./realtime";
import {
  SIGNALR_SYNC_SETTINGS,
  SIGNALR_SYNC_VAULT,
  vaultResourceNotification,
} from "./signalr";
import { textColumnInJson } from "./db/json-array";
import { loadSystemSetting, saveSystemSetting } from "./system-settings";

type PushRegion = "US" | "EU";

export interface PushRelayStatus {
  enabled: boolean;
  region: PushRegion;
  installationIdConfigured: boolean;
  installationKeyConfigured: boolean;
  reason: "ready" | "missing_credentials" | "invalid_region";
  environmentOverrides: string[];
}

export interface StoredPushRelaySettings {
  region: PushRegion;
  installationId: string | null;
  installationKey: string | null;
}

interface PushRelayConfig extends PushRelayStatus {
  installationId: string;
  installationKey: string;
  identityUrl: string;
  relayUrl: string;
}

interface RelayDevice {
  deviceId: string;
  pushToken: string;
  userId: string;
  type: number;
  identifier: string;
  organizationIds: string[];
}

const ENDPOINTS = {
  US: {
    identityUrl: "https://identity.bitwarden.com",
    relayUrl: "https://push.bitwarden.com",
  },
  EU: {
    identityUrl: "https://identity.bitwarden.eu",
    relayUrl: "https://push.bitwarden.eu",
  },
} as const;

export const PUSH_RELAY_SETTINGS_KEY = "system.push-relay.settings.v1";
export const DEFAULT_PUSH_RELAY_SETTINGS: StoredPushRelaySettings = {
  region: "US",
  installationId: null,
  installationKey: null,
};

function validateStoredSettings(value: unknown): StoredPushRelaySettings {
  if (!value || typeof value !== "object")
    throw new Error("Push relay settings are invalid");
  const input = value as Partial<StoredPushRelaySettings>;
  if (
    (input.region !== "US" && input.region !== "EU") ||
    (input.installationId !== null &&
      typeof input.installationId !== "string") ||
    (input.installationKey !== null &&
      typeof input.installationKey !== "string")
  )
    throw new Error("Push relay settings are invalid");
  return input as StoredPushRelaySettings;
}

export async function loadStoredPushRelaySettings(
  db: Kysely<DB>,
  secret: string,
): Promise<StoredPushRelaySettings> {
  return (
    (await loadSystemSetting(
      db,
      secret,
      PUSH_RELAY_SETTINGS_KEY,
      validateStoredSettings,
    )) ?? structuredClone(DEFAULT_PUSH_RELAY_SETTINGS)
  );
}

export async function saveStoredPushRelaySettings(
  db: Kysely<DB>,
  secret: string,
  settings: StoredPushRelaySettings,
): Promise<void> {
  await saveSystemSetting(
    db,
    secret,
    PUSH_RELAY_SETTINGS_KEY,
    validateStoredSettings(settings),
  );
}

function relayConfig(
  env: Pick<
    WorkerBindings,
    "PUSH_REGION" | "PUSH_INSTALLATION_ID" | "PUSH_INSTALLATION_KEY"
  >,
  stored: StoredPushRelaySettings,
): PushRelayConfig {
  const environmentOverrides: string[] = [];
  const envValue = (name: string, value: string | undefined) => {
    const normalized = value?.trim();
    if (normalized) environmentOverrides.push(name);
    return normalized || undefined;
  };
  const requestedRegion = String(
    envValue("region", env.PUSH_REGION) ?? stored.region,
  )
    .trim()
    .toUpperCase();
  const validRegion = requestedRegion === "US" || requestedRegion === "EU";
  const region: PushRegion = requestedRegion === "EU" ? "EU" : "US";
  const installationId = String(
    envValue("installationId", env.PUSH_INSTALLATION_ID) ??
      stored.installationId ??
      "",
  ).trim();
  const installationKey = String(
    envValue("installationKey", env.PUSH_INSTALLATION_KEY) ??
      stored.installationKey ??
      "",
  ).trim();
  const installationIdConfigured = Boolean(installationId);
  const installationKeyConfigured = Boolean(installationKey);
  const enabled =
    validRegion && installationIdConfigured && installationKeyConfigured;
  return {
    enabled,
    region,
    installationIdConfigured,
    installationKeyConfigured,
    reason: !validRegion
      ? "invalid_region"
      : enabled
        ? "ready"
        : "missing_credentials",
    installationId,
    installationKey,
    environmentOverrides,
    ...ENDPOINTS[region],
  };
}

export async function resolvePushRelayConfig(
  db: Kysely<DB>,
  env: WorkerBindings,
  storedOnly = false,
): Promise<PushRelayConfig> {
  let stored = structuredClone(DEFAULT_PUSH_RELAY_SETTINGS);
  try {
    stored = await loadStoredPushRelaySettings(db, env.DATA_ENCRYPTION_SECRET);
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "push.settings.load_failed",
        error: error instanceof Error ? error.message : String(error),
      }),
    );
  }
  return relayConfig(storedOnly ? {} : env, stored);
}

function statusFromConfig(config: PushRelayConfig): PushRelayStatus {
  const {
    enabled,
    region,
    installationIdConfigured,
    installationKeyConfigured,
    reason,
    environmentOverrides,
  } = config;
  return {
    enabled,
    region,
    installationIdConfigured,
    installationKeyConfigured,
    reason,
    environmentOverrides,
  };
}

/** Synchronous environment-only status retained for diagnostics and unit tests. */
export function getPushRelayStatus(env: WorkerBindings): PushRelayStatus {
  return statusFromConfig(relayConfig(env, DEFAULT_PUSH_RELAY_SETTINGS));
}

export async function resolvePushRelayStatus(
  db: Kysely<DB>,
  env: WorkerBindings,
): Promise<PushRelayStatus> {
  return statusFromConfig(await resolvePushRelayConfig(db, env));
}

async function requestRelayConfig(
  env: WorkerBindings,
): Promise<PushRelayConfig> {
  // All three overrides are needed to resolve the settings without D1.
  if (
    env.PUSH_INSTALLATION_ID?.trim() &&
    env.PUSH_INSTALLATION_KEY?.trim() &&
    env.PUSH_REGION?.trim()
  )
    return relayConfig(env, DEFAULT_PUSH_RELAY_SETTINGS);
  const { db } = await createDatabase(env.DB);
  try {
    return await resolvePushRelayConfig(db, env);
  } finally {
    await db.destroy();
  }
}

async function tokenCacheKey(config: PushRelayConfig): Promise<Request> {
  const key = await keyedCredentialHash(config.installationKey, [
    "push-relay-access-token",
    config.region,
    config.installationId,
  ]);
  return new Request(
    `https://push-token.edgewarden.invalid/${encodeURIComponent(key)}`,
  );
}

async function accessToken(
  config: PushRelayConfig,
  fetcher: typeof fetch,
  cache: Cache | null,
  forceRefresh = false,
): Promise<{ value: string; cached: boolean }> {
  const cacheKey = cache && (await tokenCacheKey(config));
  if (cache && cacheKey && !forceRefresh) {
    const cached = await cache.match(cacheKey);
    const value = (await cached?.json<{ accessToken?: unknown }>())
      ?.accessToken;
    if (typeof value === "string" && value) return { value, cached: true };
  }
  const form = new URLSearchParams({
    grant_type: "client_credentials",
    scope: "api.push",
    client_id: `installation.${config.installationId}`,
    client_secret: config.installationKey,
  });
  const response = await fetcher(`${config.identityUrl}/connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form,
    signal: AbortSignal.timeout(8_000),
  });
  if (!response.ok)
    throw new Error(`Push identity returned ${response.status}`);
  const body = await response.json<{
    access_token?: unknown;
    expires_in?: unknown;
  }>();
  if (typeof body.access_token !== "string" || !body.access_token)
    throw new Error("Push identity returned an invalid access token");
  const expiresIn =
    typeof body.expires_in === "number" && Number.isFinite(body.expires_in)
      ? Math.floor(body.expires_in / 2)
      : 0;
  if (cache && cacheKey && expiresIn > 0) {
    await cache.put(
      cacheKey,
      new Response(JSON.stringify({ accessToken: body.access_token }), {
        headers: {
          "content-type": "application/json",
          "cache-control": `max-age=${expiresIn}`,
        },
      }),
    );
  }
  return { value: body.access_token, cached: false };
}

export async function testPushRelayConnection(
  db: Kysely<DB>,
  env: WorkerBindings,
  {
    storedOnly = false,
    fetcher = fetch,
  }: {
    storedOnly?: boolean;
    fetcher?: typeof fetch;
  } = {},
): Promise<void> {
  const config = await resolvePushRelayConfig(db, env, storedOnly);
  if (!config.enabled)
    throw new Error(
      storedOnly
        ? "Save both Push Relay credentials in Edgewarden before testing them."
        : "Push relay credentials are incomplete",
    );
  await accessToken(config, fetcher, null);
}

async function relayRequest(
  env: WorkerBindings,
  path: string,
  body:
    | Record<string, unknown>
    | ((config: PushRelayConfig) => Record<string, unknown>),
  options: { fetcher?: typeof fetch; cache?: Cache | null } = {},
): Promise<boolean> {
  const send = await connectPushRelay(env, options);
  if (!send) return false;
  await send(path, body);
  return true;
}

async function connectPushRelay(
  env: WorkerBindings,
  options: { fetcher?: typeof fetch; cache?: Cache | null } = {},
) {
  const config = await requestRelayConfig(env);
  if (!config.enabled) return null;
  const fetcher = options.fetcher ?? fetch;
  const cache = options.cache === undefined ? caches.default : options.cache;
  let pendingToken = accessToken(config, fetcher, cache);
  await pendingToken;
  return async (
    path: string,
    body:
      | Record<string, unknown>
      | ((config: PushRelayConfig) => Record<string, unknown>),
    { method = "POST", allowMissingRoute = false } = {},
  ) => {
    const payload = JSON.stringify(
      typeof body === "function" ? body(config) : body,
    );
    const send = (token: string) =>
      fetcher(`${config.relayUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: payload,
        signal: AbortSignal.timeout(8_000),
      });
    const originalToken = pendingToken;
    const token = await originalToken;
    let response = await send(token.value);
    if (response.status === 401 && token.cached) {
      await response.body?.cancel().catch(() => undefined);
      // Requests in the same batch share a single authentication attempt.
      if (pendingToken === originalToken)
        pendingToken = accessToken(config, fetcher, cache, true);
      response = await send((await pendingToken).value);
    }
    if (response.ok) return true;
    if (
      allowMissingRoute &&
      (response.status === 404 || response.status === 405)
    )
      return false;
    throw new Error(`Push relay returned ${response.status}`);
  };
}

export async function registerPushDevice(
  env: WorkerBindings,
  device: RelayDevice,
  options?: { fetcher?: typeof fetch; cache?: Cache | null },
): Promise<boolean> {
  return relayRequest(
    env,
    "/push/register",
    (config) => ({
      ...device,
      installationId: config.installationId,
    }),
    options,
  );
}

export async function unregisterPushDevice(
  env: WorkerBindings,
  pushUuid: string,
  options?: { fetcher?: typeof fetch; cache?: Cache | null },
): Promise<boolean> {
  const send = await connectPushRelay(env, options);
  if (!send) return false;
  await deletePushRegistration(send, pushUuid);
  return true;
}

async function deletePushRegistration(
  send: NonNullable<Awaited<ReturnType<typeof connectPushRelay>>>,
  pushUuid: string,
) {
  // The current server reads the registration ID from the JSON body. Some
  // relays still expose the older path used by Vaultwarden.
  if (
    !(await send("/push/delete", { id: pushUuid }, { allowMissingRoute: true }))
  ) {
    await send(`/push/delete/${encodeURIComponent(pushUuid)}`, {});
  }
}

export async function unregisterPushDevices(
  env: WorkerBindings,
  pushUuids: readonly (string | null)[],
) {
  const ids = [...new Set(pushUuids.filter((id): id is string => Boolean(id)))];
  if (!ids.length) return;
  const send = await connectPushRelay(env);
  if (!send) return;
  const batchSize = 4;
  for (let index = 0; index < ids.length; index += batchSize) {
    await Promise.all(
      ids
        .slice(index, index + batchSize)
        .map((id) =>
          deletePushRegistration(send, id).catch((error) =>
            logPushRelayFailure("push.device.unregister.failed", error),
          ),
        ),
    );
  }
}

export async function syncPushOrganizationRegistrations(
  env: WorkerBindings,
  organizationId: string,
  userIds?: readonly string[],
): Promise<void> {
  if (userIds?.length === 0) return;
  const { db } = await createDatabase(env.DB);
  try {
    const query = db
      .selectFrom("devices as device")
      .innerJoin("users as account", "account.id", "device.user_id")
      .innerJoin("organizations as org", (join) =>
        join.on("org.id", "=", organizationId),
      )
      .leftJoin("org_members as member", (join) =>
        join
          .onRef("member.org_id", "=", "org.id")
          .onRef("member.user_id", "=", "device.user_id"),
      )
      .select("device.push_uuid as id")
      .select((eb) =>
        eb
          .and([
            eb("member.status", "=", "confirmed"),
            eb("org.deletion_requested_at", "is", null),
            eb("account.status", "=", "active"),
            eb("account.deletion_requested_at", "is", null),
          ])
          .as("subscribed"),
      )
      .where("device.push_uuid", "is not", null)
      .where("device.push_token", "is not", null)
      .$call((query) =>
        userIds
          ? query.where(textColumnInJson("device.user_id", userIds))
          : query.where("member.id", "is not", null),
      )
      .orderBy("device.push_uuid");
    const readAssignments = async () =>
      (await query.execute()).flatMap(({ id, subscribed }) =>
        id ? [{ id, subscribed: Boolean(subscribed) }] : [],
      );
    let observed = await readAssignments();
    let assignments = observed;
    if (!assignments.length) return;
    const send = await connectPushRelay(env);
    if (!send) return;

    for (let attempt = 0; attempt < 3; attempt++) {
      const groups = Map.groupBy(assignments, ({ subscribed }) => subscribed);
      const deliveries = await Promise.allSettled(
        Array.from(groups, ([subscribed, devices]) =>
          send(
            subscribed ? "/push/add-organization" : "/push/delete-organization",
            { organizationId, devices: devices.map(({ id }) => ({ id })) },
            { method: "PUT" },
          ),
        ),
      );
      const failure = deliveries.find((result) => result.status === "rejected");
      if (failure) throw failure.reason;
      const current = await readAssignments();
      const previous = new Map(
        observed.map(({ id, subscribed }) => [id, subscribed]),
      );
      // A delayed Relay response may otherwise overwrite a later membership change.
      assignments = current.filter(
        ({ id, subscribed }) => previous.get(id) !== subscribed,
      );
      if (!assignments.length) return;
      observed = current;
    }
    throw new Error(
      "Organization push registrations kept changing during delivery",
    );
  } finally {
    await db.destroy();
  }
}

export function publishPushLogout(
  env: WorkerBindings,
  userId: string,
  deviceIdentifier: string | null,
  options?: { fetcher?: typeof fetch; cache?: Cache | null; reason?: 0 | 1 },
): Promise<boolean> {
  return relayRequest(
    env,
    "/push/send",
    {
      userId,
      organizationId: null,
      deviceId: null,
      identifier: deviceIdentifier,
      type: 11,
      payload: { userId, reason: options?.reason ?? null },
      clientType: null,
      installationId: null,
    },
    options,
  );
}

export async function publishPushVaultChange(
  env: WorkerBindings,
  userId: string,
  organizationId: string | null,
  deviceIdentifier: string | null,
  revisionDate = Math.floor(Date.now() / 1000),
  options?: {
    fetcher?: typeof fetch;
    cache?: Cache | null;
    resource?: PushVaultResource | null;
    syncSettings?: true;
  },
): Promise<boolean> {
  return relayRequest(
    env,
    "/push/send",
    vaultChangePushBody({
      userId,
      organizationId,
      deviceIdentifier,
      revisionDate,
      resource: options?.resource,
      syncSettings: options?.syncSettings,
    }),
    options,
  );
}

type PushVaultResource = Pick<
  VaultResourceMessage,
  | "resource"
  | "id"
  | "operation"
  | "resourceRevisionDate"
  | "organizationId"
  | "collectionIds"
>;

interface UserVaultPush {
  userId: string;
  deviceIdentifier: string | null;
  revisionDate: number;
  resource?: PushVaultResource | null;
  syncSettings?: true;
}

function vaultChangePushBody({
  userId,
  organizationId,
  deviceIdentifier,
  revisionDate,
  resource,
  syncSettings,
}: UserVaultPush & {
  organizationId: string | null;
}) {
  const notification =
    resource && !organizationId
      ? vaultResourceNotification(resource, userId, revisionDate)
      : null;
  return {
    userId: organizationId ? null : userId,
    organizationId,
    deviceId: null,
    identifier: deviceIdentifier,
    type:
      notification?.type ??
      (syncSettings ? SIGNALR_SYNC_SETTINGS : SIGNALR_SYNC_VAULT),
    payload: notification?.payload ?? {
      userId,
      date: new Date(revisionDate * 1000).toISOString(),
    },
    clientType: null,
    installationId: null,
  };
}

export async function publishUserVaultPushes(
  env: WorkerBindings,
  notifications: readonly UserVaultPush[],
  options?: { fetcher?: typeof fetch; cache?: Cache | null },
) {
  if (!notifications.length) return;
  const send = await connectPushRelay(env, options);
  if (!send) return;
  const batchSize = 4;
  for (let index = 0; index < notifications.length; index += batchSize) {
    const results = await Promise.allSettled(
      notifications
        .slice(index, index + batchSize)
        .map((notification) =>
          send(
            "/push/send",
            vaultChangePushBody({ ...notification, organizationId: null }),
          ),
        ),
    );
    for (const result of results) {
      if (result.status === "rejected")
        logPushRelayFailure("organization.cipher.push.failed", result.reason);
    }
  }
}

/** Refreshes organization membership/keys on every device, including removed members. */
export async function publishPushOrganizationKeys(
  env: WorkerBindings,
  userId: string,
  options?: { fetcher?: typeof fetch; cache?: Cache | null },
): Promise<boolean> {
  return relayRequest(
    env,
    "/push/send",
    {
      userId,
      organizationId: null,
      deviceId: null,
      identifier: null,
      type: 6,
      payload: { userId, date: new Date().toISOString() },
      clientType: null,
      installationId: null,
    },
    options,
  );
}

/** Notifies the user's other native clients that a passwordless login needs review. */
export async function publishPushAuthRequest(
  env: WorkerBindings,
  userId: string,
  authRequestId: string,
  requestDeviceIdentifier: string,
  requestDevicePushId: string | null,
  options?: { fetcher?: typeof fetch; cache?: Cache | null },
): Promise<boolean> {
  return relayRequest(
    env,
    "/push/send",
    {
      userId,
      organizationId: null,
      // Bitwarden uses both values to identify the client that originated the
      // request. The relay can then exclude that installation while notifying
      // the account owner's other registered devices.
      deviceId: requestDevicePushId,
      identifier: requestDeviceIdentifier,
      type: 15,
      payload: { userId, id: authRequestId },
      clientType: null,
      installationId: null,
    },
    options,
  );
}

/** Notifies the requesting native client that its passwordless login was approved. */
export async function publishPushAuthRequestResponse(
  env: WorkerBindings,
  userId: string,
  authRequestId: string,
  responseDeviceIdentifier: string | null,
  responseDevicePushId: string | null,
  options?: { fetcher?: typeof fetch; cache?: Cache | null },
): Promise<boolean> {
  return relayRequest(
    env,
    "/push/send",
    {
      userId,
      organizationId: null,
      // Identify the approving installation so the relay can deliver the
      // response to the requesting device without echoing it to the approver.
      deviceId: responseDevicePushId,
      identifier: responseDeviceIdentifier,
      type: 16,
      payload: { userId, id: authRequestId },
      clientType: null,
      installationId: null,
    },
    options,
  );
}

export async function pushDeviceRegistrationFromDatabase(
  env: WorkerBindings,
  userId: string,
  deviceIdentifier: string,
): Promise<boolean> {
  const { db, dialect } = await createDatabase(env.DB);
  try {
    const deviceQuery = db
      .selectFrom("devices")
      .select(["push_uuid", "push_token", "type"])
      .where("user_id", "=", userId)
      .where("device_identifier", "=", deviceIdentifier);
    const membershipsQuery = db
      .selectFrom("org_members as member")
      .innerJoin("organizations as org", "org.id", "member.org_id")
      .select("member.org_id")
      .where("member.user_id", "=", userId)
      .where("member.status", "=", "confirmed")
      .where("org.deletion_requested_at", "is", null)
      .orderBy("member.org_id");
    const readRegistration = async () => {
      const [devices, memberships] = await dialect.batch([
        deviceQuery,
        membershipsQuery,
      ]);
      const device = devices.rows[0];
      if (!device?.push_uuid || !device.push_token) return null;
      return {
        deviceId: device.push_uuid,
        pushToken: device.push_token,
        type: device.type,
        userId,
        identifier: deviceIdentifier,
        organizationIds: memberships.rows.map(({ org_id }) => org_id),
      };
    };

    // The relay can apply an older request after a token or membership changes.
    // Reconcile with the current registration and let clients retry if it keeps changing.
    let device = await readRegistration();
    for (let attempt = 0; attempt < 3; attempt++) {
      if (!device || !(await registerPushDevice(env, device))) return false;
      const { deviceId, pushToken, type, organizationIds } = device;
      const current = await readRegistration();
      if (!current || current.deviceId !== deviceId) {
        // Clearing or removal may have completed before the relay wrote
        // this registration. Remove only the superseded ID.
        await unregisterPushDevice(env, deviceId);
        return false;
      }
      if (
        current.pushToken === pushToken &&
        current.type === type &&
        current.organizationIds.length === organizationIds.length &&
        current.organizationIds.every(
          (id, index) => id === organizationIds[index],
        )
      ) {
        return true;
      }
      device = current;
    }
    return false;
  } finally {
    await db.destroy();
  }
}

export function logPushRelayFailure(event: string, error: unknown): void {
  console.error(
    JSON.stringify({
      event,
      error: error instanceof Error ? error.message : String(error),
    }),
  );
}
