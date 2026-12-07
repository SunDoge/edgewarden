import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import { factory } from "../../http/factory";
import { redactedValidationHook } from "../../middleware/validation";
import { AccountActionVerificationSchema } from "../../schemas/accounts";
import { CipherPurgeQuerySchema } from "../../schemas/ciphers";
import { verifyAccountActionSecret } from "../../services/account-action-verification";
import {
  auditEventInsertQuery,
  auditRequestMetadata,
} from "../../services/audit";
import {
  conditionalCipherRevisionQuery,
  organizationCipherMembership,
} from "../../services/ciphers/access";
import { errorResponse } from "../../utils/response";
import { now } from "../../utils/time";

export const purgeCiphers = factory.createHandlers(
  vValidator("query", CipherPurgeQuerySchema),
  vValidator("json", AccountActionVerificationSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    const { organizationId } = c.req.valid("query");
    const db = c.get("db");
    const authorization = organizationId
      ? organizationCipherMembership(db, user, organizationId, true).select(
          "member.id",
        )
      : db
          .selectFrom("users")
          .select("id")
          .where("id", "=", user.id)
          .where("security_stamp", "=", user.security_stamp)
          .where("status", "=", "active")
          .where("deletion_requested_at", "is", null);
    if (organizationId && !(await authorization.executeTakeFirst()))
      return errorResponse("Organization not found", 404);
    if (!(await verifyAccountActionSecret(c, c.req.valid("json"))))
      return errorResponse("User verification failed", 400);

    const timestamp = now();
    const mutationToken = crypto.randomUUID();
    // Tombstones immediately hide purged ciphers and attachments from clients.
    const committed = sql<string>`(SELECT id FROM ciphers WHERE mutation_token = ${mutationToken} LIMIT 1)`;
    const purgeBaseQuery = db
      .updateTable("ciphers")
      .set({
        deleted_at: timestamp,
        purge_after: timestamp,
        updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
        mutation_token: mutationToken,
      })
      .where((eb) =>
        eb.or([
          eb("purge_after", "is", null),
          eb("purge_after", ">", timestamp),
        ]),
      );
    const purgeQuery = organizationId
      ? purgeBaseQuery.where("org_id", "=", organizationId)
      : purgeBaseQuery.where("user_id", "=", user.id);
    const [authorized] = await c.get("dbDialect").batch([
      authorization,
      purgeQuery.where(({ exists }) => exists(authorization)),
      conditionalCipherRevisionQuery(db, committed, mutationToken, timestamp),
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: organizationId
            ? "cipher.purge.organization"
            : "cipher.purge.personal",
          category: "vault",
          level: "warning",
          targetType: organizationId ? "organization" : "user",
          targetId: organizationId ?? user.id,
          metadata: {
            ...auditRequestMetadata(c.req.raw),
            authorization: c.req.valid("json").masterPasswordHash
              ? "password"
              : "email-otp",
          },
        },
        sql<boolean>`EXISTS (
          SELECT 1 FROM ciphers WHERE mutation_token = ${mutationToken}
        )`,
        timestamp,
      ),
    ]);
    if (!authorized.rows.length)
      return errorResponse("Account or organization access changed.", 409);
    if (organizationId) c.set("organizationVaultMutation", organizationId);
    return new Response(null, { status: 200 });
  },
);
