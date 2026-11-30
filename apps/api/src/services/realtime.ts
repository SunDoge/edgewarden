import { createDatabase } from "../middleware/db";

export interface VaultChangeMessage {
  type: "vault-revision";
  revisionDate: number;
  userId: string;
}

export type VaultResourceKind = "cipher" | "folder" | "send";
export type VaultResourceAction = "upsert" | "delete";

export interface VaultResourceMessage {
  type: "vault-resource";
  resource: VaultResourceKind;
  action: VaultResourceAction;
  id: string;
  revisionDate: number;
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

export type RealtimeMessage =
  | VaultChangeMessage
  | VaultResourceMessage
  | AuthRequestMessage;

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

export async function publishMutationVaultChange(
  env: CloudflareBindings,
  userId: string,
  organizationId: string | null,
  resourceChange?: Omit<
    VaultResourceMessage,
    "type" | "revisionDate" | "userId"
  >,
  revisionDate = Math.floor(Date.now() / 1000),
): Promise<RealtimePublishResult> {
  const audience = new Set<string>([userId]);
  if (organizationId) {
    const { db } = await createDatabase(env.DB);
    try {
      const members = await db
        .selectFrom("org_members")
        .select("user_id")
        .where("org_id", "=", organizationId)
        .where("status", "=", "confirmed")
        .where("user_id", "is not", null)
        .execute();
      for (const member of members) {
        if (member.user_id) audience.add(member.user_id);
      }
    } finally {
      await db.destroy();
    }
  }
  return publishVaultChange(env, audience, revisionDate, resourceChange);
}
