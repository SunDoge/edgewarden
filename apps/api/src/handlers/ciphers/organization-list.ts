import { vValidator } from "@hono/valibot-validator";
import { sql } from "kysely";
import * as v from "valibot";
import { factory } from "../../http/factory";
import { organizationCipherMembership } from "../../services/ciphers/access";
import { cipherToResponse } from "../../services/ciphers/presentation";
import { errorResponse } from "../../utils/response";
import { now } from "../../utils/time";

const organizationQuery = v.object({
  organizationId: v.pipe(v.string(), v.uuid()),
  // Accepted for official clients. Edgewarden has no organization-owned
  // default collections for individual members.
  includeMemberItems: v.optional(
    v.pipe(v.string(), v.toLowerCase(), v.picklist(["true", "false"])),
  ),
});

function organizationCipherList(assigned: boolean) {
  return factory.createHandlers(
    vValidator("query", organizationQuery),
    async (c) => {
      const { organizationId } = c.req.valid("query");
      const { id: userId } = c.get("user");
      const db = c.get("db");
      const timestamp = now();
      const membership = organizationCipherMembership(
        db,
        c.get("user"),
        organizationId,
        !assigned,
      ).select(["member.id", "member.access_all"]);
      const visibleLinks = db
        .selectFrom("cipher_collections as link")
        .innerJoin(membership.as("member"), (join) => join.onTrue())
        .leftJoin("collection_members as grant", (join) =>
          join
            .onRef("grant.collection_id", "=", "link.collection_id")
            .onRef("grant.org_member_id", "=", "member.id"),
        )
        .select([
          "link.cipher_id",
          "link.collection_id",
          "grant.read_only",
          "grant.hide_passwords",
        ])
        .where("link.org_id", "=", organizationId)
        .where((eb) =>
          eb.or([
            eb("member.access_all", "=", 1),
            eb("grant.org_member_id", "is not", null),
          ]),
        );
      const visibleCiphers = db
        .selectFrom("ciphers as cipher")
        .innerJoin(membership.as("member"), (join) => join.onTrue())
        .where("cipher.org_id", "=", organizationId)
        .where("cipher.user_id", "is", null)
        .where((eb) =>
          eb.or([
            eb("member.access_all", "=", 1),
            eb(
              "cipher.id",
              "in",
              visibleLinks.clearSelect().select("link.cipher_id"),
            ),
          ]),
        )
        .where((eb) =>
          eb.or([
            eb("cipher.purge_after", "is", null),
            eb("cipher.purge_after", ">", timestamp),
          ]),
        );
      const visibleIds = visibleCiphers.select("cipher.id");
      const cipherQuery = visibleCiphers
        .leftJoin("cipher_user_settings as view", (join) =>
          join
            .onRef("view.cipher_id", "=", "cipher.id")
            .on("view.user_id", "=", userId)
            .on(sql<boolean>`${assigned}`),
        )
        .selectAll("cipher")
        .select([
          "view.folder_id as folder_id",
          "view.favorite as favorite",
          "view.archived_at as archived_at",
        ])
        .orderBy("cipher.id");
      const [memberResult, ciphers, links, attachments] = await c
        .get("dbDialect")
        .batch([
          membership,
          cipherQuery,
          visibleLinks.where("link.cipher_id", "in", visibleIds),
          db
            .selectFrom("attachments")
            .selectAll()
            .where("deleted_at", "is", null)
            .where("cipher_id", "in", visibleIds)
            .orderBy("created_at"),
        ]);
      const member = memberResult.rows[0];
      if (!member) return errorResponse("Organization not found", 404);

      const linksByCipher = Map.groupBy(links.rows, (row) => row.cipher_id);
      const attachmentsByCipher = Map.groupBy(
        attachments.rows,
        (row) => row.cipher_id,
      );
      const unrestricted = member.access_all === 1;
      c.header("Cache-Control", "private, no-store");
      return c.json({
        data: ciphers.rows.map((cipher) => {
          const access = linksByCipher.get(cipher.id) ?? [];
          return cipherToResponse(
            cipher,
            attachmentsByCipher.get(cipher.id),
            access.map((row) => row.collection_id),
            {
              edit: unrestricted || access.some((row) => row.read_only === 0),
              viewPassword:
                unrestricted || access.some((row) => row.hide_passwords === 0),
            },
            assigned ? "cipherDetails" : "cipherMiniDetails",
          );
        }),
        object: "list",
        continuationToken: null,
      });
    },
  );
}

export const listOrganizationCiphers = organizationCipherList(false);
export const listAssignedOrganizationCiphers = organizationCipherList(true);
