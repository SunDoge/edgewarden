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
import { sessionIdentityQuery } from "../../services/auth";
import {
  conditionalCipherRevisionQuery,
  organizationCipherMembership,
} from "../../services/ciphers/access";
import { isRevisionGuardFailure, revisionQuery } from "../../services/db/batch";
import { errorResponse } from "../../utils/response";
import { now } from "../../utils/time";

export const purgeCiphers = factory.createHandlers(
  vValidator("query", CipherPurgeQuerySchema),
  vValidator("json", AccountActionVerificationSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    const { organizationId } = c.req.valid("query");
    const db = c.get("db");
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const authorization = organizationId
      ? organizationCipherMembership(db, user, organizationId, true)
          .select("member.id")
          .where(({ exists }) => exists(session))
      : session;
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
    const authorized = sql<boolean>`EXISTS ${authorization}`;
    const batch = c.get("dbDialect").batch([
      authorization,
      purgeQuery.where(authorized),
      ...(organizationId
        ? [
            conditionalCipherRevisionQuery(
              db,
              committed,
              mutationToken,
              timestamp,
            ),
          ]
        : [
            revisionQuery(db, user.id, timestamp, authorized),
            // Detach folder references from retained tombstones and shared views.
            db
              .updateTable("ciphers")
              .set({ folder_id: null })
              .where("user_id", "=", user.id)
              .where("folder_id", "is not", null),
            db
              .updateTable("cipher_user_settings")
              .set({ folder_id: null, updated_at: timestamp })
              .where("user_id", "=", user.id)
              .where("folder_id", "is not", null),
            db.deleteFrom("folders").where("user_id", "=", user.id),
          ]),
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
        organizationId ? sql<boolean>`${committed} IS NOT NULL` : authorized,
        timestamp,
      ),
    ]);
    const result = await batch.catch((error) => {
      if (isRevisionGuardFailure(error)) return null;
      throw error;
    });
    if (!result?.[0].rows.length)
      return errorResponse("Account or organization access changed.", 409);
    if (organizationId) c.set("organizationVaultMutation", organizationId);
    return new Response(null, { status: 200 });
  },
);
