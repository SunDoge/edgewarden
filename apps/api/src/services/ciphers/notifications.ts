import type { Kysely } from "kysely";
import { createDatabase } from "../../middleware/db";
import type { DB } from "../../types/db";
import { now, toIso } from "../../utils/time";
import { notifyOrganizationVaultChange } from "../organizations/notifications";
import {
  logPushRelayFailure,
  publishPushVaultChange,
  publishUserVaultPushes,
} from "../push-relay";
import { publishVaultChange, type VaultResourceMessage } from "../realtime";

export async function readCipherAudience(
  db: Kysely<DB>,
  cipherId: string,
  options: {
    includePurged?: boolean;
    userId?: string;
    organizationId?: string;
  } = {},
) {
  const rows = await db
    .selectFrom("ciphers as cipher")
    .innerJoin("organizations as org", "org.id", "cipher.org_id")
    .innerJoin("org_members as member", "member.org_id", "org.id")
    .innerJoin("users as user", "user.id", "member.user_id")
    .leftJoin("cipher_collections as link", "link.cipher_id", "cipher.id")
    .leftJoin("collection_members as grant", (join) =>
      join
        .onRef("grant.collection_id", "=", "link.collection_id")
        .onRef("grant.org_member_id", "=", "member.id"),
    )
    .select(["cipher.updated_at", "user.id as user_id", "link.collection_id"])
    .where("cipher.id", "=", cipherId)
    .where("member.status", "=", "confirmed")
    .where("org.deletion_requested_at", "is", null)
    .where("user.status", "=", "active")
    .where("user.deletion_requested_at", "is", null)
    .where((eb) =>
      eb.or([
        eb("member.access_all", "=", 1),
        eb("grant.collection_id", "is not", null),
      ]),
    )
    .$if(!options.includePurged, (query) =>
      query.where((eb) =>
        eb.or([
          eb("cipher.purge_after", "is", null),
          eb("cipher.purge_after", ">", now()),
        ]),
      ),
    )
    .$if(options.organizationId !== undefined, (query) =>
      query.where("org.id", "=", options.organizationId!),
    )
    .$if(options.userId !== undefined, (query) =>
      query.where("user.id", "=", options.userId!),
    )
    .orderBy("user.id")
    .orderBy("link.collection_id")
    .execute();

  const recipients = new Map<string, string[]>();
  for (const { user_id, collection_id } of rows) {
    const collectionIds = recipients.get(user_id) ?? [];
    if (collection_id) collectionIds.push(collection_id);
    recipients.set(user_id, collectionIds);
  }
  return { recipients, updatedAt: rows[0]?.updated_at };
}

type ResourceChange = Omit<
  VaultResourceMessage,
  "type" | "userId" | "revisionDate"
>;

export async function notifyOrganizationCipherChange(
  env: CloudflareBindings,
  args: {
    actorId: string;
    organizationId: string;
    revision: number;
    change: ResourceChange;
    actorOnly: boolean;
    previousRecipients?: string[];
  },
) {
  const {
    actorId,
    organizationId,
    revision,
    change,
    actorOnly,
    previousRecipients,
  } = args;
  const { db } = await createDatabase(env.DB);
  let audience: Awaited<ReturnType<typeof readCipherAudience>>;
  try {
    audience = await readCipherAudience(db, change.id, {
      organizationId,
      includePurged: change.action === "delete",
      ...(actorOnly ? { userId: actorId } : {}),
    });
  } catch (error) {
    logPushRelayFailure("organization.cipher.audience.failed", error);
    if (actorOnly) {
      await Promise.all([
        publishVaultChange(env, [actorId], revision),
        publishPushVaultChange(
          env,
          actorId,
          null,
          change.contextId ?? null,
          revision,
        ),
      ]);
    } else {
      await notifyOrganizationVaultChange(
        env,
        actorId,
        organizationId,
        revision,
        change.contextId ?? null,
      );
    }
    return;
  } finally {
    await db.destroy();
  }

  const date = actorOnly
    ? toIso(revision)
    : audience.updatedAt !== undefined
      ? toIso(audience.updatedAt)
      : change.resourceRevisionDate;
  const lostAccess =
    previousRecipients?.filter((userId) => !audience.recipients.has(userId)) ??
    [];
  if (actorOnly && !audience.recipients.has(actorId)) lostAccess.push(actorId);

  const deliveries: Array<{ userId: string; resource?: ResourceChange }> = [
    ...Array.from(audience.recipients, ([userId, collectionIds]) => ({
      userId,
      resource: {
        ...change,
        organizationId,
        collectionIds,
        resourceRevisionDate: date,
      },
    })),
    // An opaque refresh clears entries that are no longer visible. Reading the
    // current vault also makes this safe if a delayed message arrives after
    // the user has already regained access.
    ...lostAccess.map((userId) => ({ userId })),
  ];
  await Promise.all([
    ...deliveries.map(({ userId, resource }) =>
      publishVaultChange(env, [userId], revision, resource),
    ),
    publishUserVaultPushes(
      env,
      deliveries.map(({ userId, resource }) => ({
        userId,
        deviceIdentifier: resource?.contextId ?? null,
        revisionDate: revision,
        resource,
      })),
    ).catch((error) =>
      logPushRelayFailure("organization.cipher.push.failed", error),
    ),
  ]);
}
