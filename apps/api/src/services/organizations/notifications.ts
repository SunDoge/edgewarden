import type { Context } from "hono";
import type { HonoEnv } from "../../env";
import { createDatabase } from "../../middleware/db";
import { textColumnInJson } from "../db/json-array";
import {
  logPushRelayFailure,
  publishPushOrganizationKeys,
  publishUserVaultPushes,
  syncPushOrganizationRegistrations,
} from "../push-relay";
import { publishVaultChange } from "../realtime";

/** Call only after committing membership changes, including member removal. */
export function notifyOrganizationMemberChange(
  c: Context<HonoEnv>,
  affectedUsers: readonly (string | null)[],
) {
  const userIds = [...new Set(affectedUsers.filter((id) => id !== null))];
  if (!userIds.length) return;
  scheduleOrganizationPushRegistrationSync(
    c,
    c.get("orgMember").org_id,
    userIds,
  );
  // Address the affected account directly: removed members are no longer in
  // organization fan-out, and newly added members may not be registered there yet.
  c.executionCtx.waitUntil(
    Promise.all([
      publishVaultChange(c.env, userIds).catch((error) =>
        logPushRelayFailure("organization.realtime.failed", error),
      ),
      ...userIds.map((userId) =>
        publishPushOrganizationKeys(c.env, userId).catch((error) =>
          logPushRelayFailure("organization.push.failed", error),
        ),
      ),
    ]),
  );
}

export function scheduleOrganizationPushRegistrationSync(
  c: Context<HonoEnv>,
  organizationId: string,
  userIds?: readonly string[],
) {
  c.executionCtx.waitUntil(
    syncPushOrganizationRegistrations(c.env, organizationId, userIds).catch(
      (error) =>
        logPushRelayFailure("organization.push-registration.failed", error),
    ),
  );
}

export async function notifyOrganizationVaultChange(
  env: CloudflareBindings,
  actorId: string,
  organizations: string | string[],
  revisionDate: number,
  deviceIdentifier: string | null,
) {
  const audience = new Set([actorId]);
  const { db } = await createDatabase(env.DB);
  try {
    const members = await db
      .selectFrom("org_members as member")
      .innerJoin("users as user", "user.id", "member.user_id")
      .select("user.id")
      .distinct()
      .where(
        typeof organizations === "string"
          ? (eb) => eb("member.org_id", "=", organizations)
          : textColumnInJson("member.org_id", organizations),
      )
      .where("member.status", "=", "confirmed")
      .where("user.status", "=", "active")
      .where("user.deletion_requested_at", "is", null)
      .execute();
    for (const { id } of members) audience.add(id);
  } finally {
    await db.destroy();
  }
  await Promise.all([
    publishVaultChange(env, audience, revisionDate),
    // Official clients ignore payloads addressed to a different user ID.
    publishUserVaultPushes(
      env,
      Array.from(audience, (userId) => ({
        userId,
        deviceIdentifier,
        revisionDate,
      })),
    ).catch((error) => logPushRelayFailure("organization.push.failed", error)),
  ]);
}
