import type { Context } from "hono";
import type { Selectable } from "kysely";
import type { HonoEnv } from "../../env";
import {
  confirmedOrganizationMemberships,
  getCipherPermissions,
  getVisibleCipherCollectionIds,
  organizationCipherMembership,
} from "../../services/ciphers/access";
import { cipherToResponse } from "../../services/ciphers/presentation";
import * as attachmentsDb from "../../services/db/attachments";
import * as ciphersDb from "../../services/db/ciphers";
import { textColumnInJson } from "../../services/db/json-array";
import type { OrgMembers } from "../../types/db";
import { now } from "../../utils/time";

export async function loadCipherResponse(
  c: Context<HonoEnv>,
  cipherId: string,
  member: Selectable<OrgMembers> | undefined = c.get("orgMember"),
  adminObject: "cipherMini" | "cipherMiniDetails" = "cipherMini",
) {
  const db = c.get("db");
  const admin = Boolean(c.get("organizationCipherAdminGuard"));
  const cipher = await ciphersDb.getCipherById(db, cipherId, c.get("user").id);
  if (!cipher) return null;
  if (cipher.org_id) {
    // Re-read membership after mutations, including initial sharing and
    // collection changes. Never default an organization response to full access.
    member = await organizationCipherMembership(
      db,
      c.get("user"),
      cipher.org_id,
      admin,
    )
      .selectAll("member")
      .executeTakeFirst();
    if (!member) return null;
  } else if (admin || cipher.user_id !== c.get("user").id) return null;
  const collectionIds = await getVisibleCipherCollectionIds(
    db,
    cipher.id,
    member,
  );
  const permissions = await getCipherPermissions(
    db,
    cipher,
    member,
    collectionIds,
  );
  if (cipher.org_id && !member?.access_all && !collectionIds.length)
    return null;
  return cipherToResponse(
    admin
      ? { ...cipher, folder_id: null, favorite: 0, archived_at: null }
      : cipher,
    await attachmentsDb.listByCipherIds(db, [cipher.id]),
    collectionIds,
    permissions,
    admin ? adminObject : "cipherDetails",
  );
}

export async function loadCipherResponses(
  c: Context<HonoEnv>,
  ids: string[],
  object: "cipher" | "cipherDetails" | "cipherMini" = "cipher",
  { includeTrash = false } = {},
) {
  if (!ids.length) return [];
  const user = c.get("user");
  const db = c.get("db");
  const memberships = confirmedOrganizationMemberships(db, user).select([
    "member.id",
    "member.org_id",
    "member.access_all",
  ]);
  const [ciphers, links, attachments] = await c.get("dbDialect").batch([
    ciphersDb
      .selectCipherView(db, user.id)
      .leftJoin(
        memberships.as("membership"),
        "membership.org_id",
        "ciphers.org_id",
      )
      .select("membership.access_all")
      .where(textColumnInJson("ciphers.id", ids))
      .$if(!includeTrash, (query) =>
        query.where("ciphers.deleted_at", "is", null),
      )
      .where(({ eb, or }) =>
        or([
          eb("ciphers.purge_after", "is", null),
          eb("ciphers.purge_after", ">", now()),
        ]),
      )
      .where((eb) =>
        eb.or([
          eb("ciphers.user_id", "=", user.id),
          eb("membership.id", "is not", null),
        ]),
      ),
    db
      .selectFrom("cipher_collections as link")
      .innerJoin(
        memberships.as("membership"),
        "membership.org_id",
        "link.org_id",
      )
      .leftJoin("collection_members as grant", (join) =>
        join
          .onRef("grant.collection_id", "=", "link.collection_id")
          .onRef("grant.org_member_id", "=", "membership.id"),
      )
      .select([
        "link.cipher_id",
        "link.collection_id",
        "grant.read_only",
        "grant.hide_passwords",
      ])
      .where(textColumnInJson("link.cipher_id", ids))
      .where((eb) =>
        eb.or([
          eb("membership.access_all", "=", 1),
          eb("grant.org_member_id", "is not", null),
        ]),
      ),
    db
      .selectFrom("attachments")
      .selectAll()
      .where(textColumnInJson("cipher_id", ids))
      .where("deleted_at", "is", null)
      .orderBy("created_at"),
  ]);
  const linksByCipher = Map.groupBy(links.rows, (row) => row.cipher_id);
  const attachmentsByCipher = Map.groupBy(
    attachments.rows,
    (row) => row.cipher_id,
  );
  return ciphers.rows.flatMap(({ access_all, ...row }) => {
    const access = linksByCipher.get(row.id) ?? [];
    const unrestricted = !row.org_id || access_all === 1;
    if (!unrestricted && !access.length) return [];
    return [
      cipherToResponse(
        ciphersDb.toCipherView(row),
        attachmentsByCipher.get(row.id),
        access.map(({ collection_id }) => collection_id),
        {
          edit: unrestricted || access.some(({ read_only }) => read_only === 0),
          viewPassword:
            unrestricted ||
            access.some(({ hide_passwords }) => hide_passwords === 0),
        },
        object,
      ),
    ];
  });
}
