export interface VaultChangeMessage {
  type: "vault-revision";
  revisionDate: number;
  userId: string;
  syncSettings?: true;
}

export type VaultResourceKind = "cipher" | "folder" | "send";
export type VaultResourceAction = "upsert" | "delete";

export interface VaultResourceMessage {
  type: "vault-resource";
  resource: VaultResourceKind;
  action: VaultResourceAction;
  id: string;
  revisionDate: number;
  operation?: "create" | "update" | "delete";
  resourceRevisionDate?: string;
  organizationId?: string | null;
  collectionIds?: string[];
  contextId?: string | null;
  /** Personal account watermark in the same units as /api/accounts/revision-date. */
  accountRevision?: number;
  userId: string;
}

export interface AuthRequestMessage {
  type: "auth-request";
  authRequestId: string;
  userId: string;
  requestDeviceIdentifier: string;
}

export interface LogoutMessage {
  type: "logout";
  userId: string;
  revokedSecurityStamp: string;
  contextId: string | null;
}

export interface RevokedRealtimeDevice {
  identifier: string;
  stamp: string;
}

export interface DeviceLogoutMessage {
  type: "device-logout";
  userId: string;
  devices: RevokedRealtimeDevice[];
}

export const REALTIME_SESSION_HEADERS = {
  userId: "X-Edgewarden-Realtime-User",
  securityStamp: "X-Edgewarden-Realtime-Stamp",
  deviceIdentifier: "X-Edgewarden-Realtime-Device",
  deviceStamp: "X-Edgewarden-Realtime-Device-Stamp",
};

export const KEY_ROTATION_LOGOUT_REASON = 1;

export function authRequestRealtimeRoom(id: string) {
  return `auth-request:${id}`;
}

export async function publishAuthRequestApproval(
  env: CloudflareBindings,
  id: string,
) {
  const response = await env.REALTIME.getByName(
    authRequestRealtimeRoom(id),
  ).fetch(`https://realtime.internal/auth-request/${id}/approval`, {
    method: "POST",
  });
  if (!response.ok)
    throw new Error(`Auth request notification returned ${response.status}`);
}

export interface AccountKeyUpgradeMessage {
  type: "account-key-upgrade";
  userId: string;
  revisionDate: number;
  contextId: string | null;
}

export type RealtimeMessage =
  | VaultChangeMessage
  | VaultResourceMessage
  | AuthRequestMessage
  | LogoutMessage
  | DeviceLogoutMessage
  | AccountKeyUpgradeMessage;

export interface RealtimePublishResult {
  delivered: number;
  failed: number;
}

export async function publishVaultChange(
  env: CloudflareBindings,
  userIds: Iterable<string>,
  revisionDate = Math.floor(Date.now() / 1000),
  resourceChange?: Omit<
    VaultResourceMessage,
    "type" | "revisionDate" | "userId"
  >,
): Promise<RealtimePublishResult> {
  const recipients = [...new Set(userIds)];
  return publishRealtimeMessages(
    env,
    recipients.map((userId) => ({
      recipient: userId,
      message: resourceChange
        ? ({
            type: "vault-resource",
            ...resourceChange,
            revisionDate,
            userId,
          } satisfies VaultResourceMessage)
        : ({
            type: "vault-revision",
            revisionDate,
            userId,
          } satisfies VaultChangeMessage),
    })),
  );
}

export async function publishAuthRequestNotification(
  env: CloudflareBindings,
  userId: string,
  authRequestId: string,
  requestDeviceIdentifier: string,
): Promise<RealtimePublishResult> {
  return publishRealtimeMessages(env, [
    {
      recipient: userId,
      message: {
        type: "auth-request",
        authRequestId,
        userId,
        requestDeviceIdentifier,
      },
    },
  ]);
}

export function publishAccountSettingsChange(
  env: CloudflareBindings,
  userId: string,
  revisionDate: number,
): Promise<RealtimePublishResult> {
  return publishRealtimeMessages(env, [
    {
      recipient: userId,
      message: {
        type: "vault-revision",
        revisionDate,
        userId,
        syncSettings: true,
      },
    },
  ]);
}

export function publishLogoutNotification(
  env: CloudflareBindings,
  userId: string,
  revokedSecurityStamp: string,
  contextId: string | null,
): Promise<RealtimePublishResult> {
  return publishRealtimeMessages(env, [
    {
      recipient: userId,
      message: { type: "logout", userId, revokedSecurityStamp, contextId },
    },
  ]);
}

export function publishAccountKeyUpgradeNotification(
  env: CloudflareBindings,
  userId: string,
  revisionDate: number,
  contextId: string | null,
): Promise<RealtimePublishResult> {
  return publishRealtimeMessages(env, [
    {
      recipient: userId,
      message: { type: "account-key-upgrade", userId, revisionDate, contextId },
    },
  ]);
}

export function publishDeviceLogoutNotification(
  env: CloudflareBindings,
  userId: string,
  devices: RevokedRealtimeDevice[],
): Promise<RealtimePublishResult> {
  return publishRealtimeMessages(env, [
    { recipient: userId, message: { type: "device-logout", userId, devices } },
  ]);
}
async function publishRealtimeMessages(
  env: CloudflareBindings,
  notifications: Array<{ recipient: string; message: RealtimeMessage }>,
): Promise<RealtimePublishResult> {
  const deliveries = await Promise.allSettled(
    notifications.map(async ({ recipient, message }) => {
      const response = await env.REALTIME.getByName(recipient).fetch(
        "https://realtime.internal/broadcast",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(message),
        },
      );
      if (!response.ok) {
        throw new Error(`Realtime broadcast returned ${response.status}`);
      }
    }),
  );
  let failed = 0;
  for (const [index, delivery] of deliveries.entries()) {
    if (delivery.status === "fulfilled") continue;
    failed += 1;
    console.error(
      JSON.stringify({
        event: "realtime.broadcast.failed",
        userId: notifications[index]?.recipient,
        error:
          delivery.reason instanceof Error
            ? delivery.reason.message
            : String(delivery.reason),
      }),
    );
  }
  return { delivered: notifications.length - failed, failed };
}
