import type { Kysely } from "kysely";
import type { DB } from "../../types/db";

interface AttachmentActor {
  userId: string;
  securityStamp?: string;
  device?: { identifier: string; stamp: string };
}

function activeAttachmentActor(db: Kysely<DB>, actor: AttachmentActor) {
  const { userId, securityStamp, device } = actor;
  const account = db
    .selectFrom("users as actor")
    .select("actor.id")
    .where("actor.id", "=", userId)
    .where("actor.status", "=", "active")
    .where("actor.deletion_requested_at", "is", null);
  const session = securityStamp
    ? account.where("actor.security_stamp", "=", securityStamp)
    : account;
  return device
    ? session.where(({ exists }) =>
        exists(
          db
            .selectFrom("devices")
            .select("id")
            .where("user_id", "=", userId)
            .where("device_identifier", "=", device.identifier)
            .where("session_stamp", "=", device.stamp),
        ),
      )
    : session;
}

function attachmentCipherScope(
  db: Kysely<DB>,
  actor: AttachmentActor,
  cipherId: string,
  timestamp: number,
  allowTrashed: boolean,
) {
  return db
    .selectFrom("ciphers as cipher")
    .select("cipher.id")
    .where("cipher.id", "=", cipherId)
    .where(({ exists }) => exists(activeAttachmentActor(db, actor)))
    .where((eb) =>
      allowTrashed
        ? eb.or([
            eb("cipher.purge_after", "is", null),
            eb("cipher.purge_after", ">", timestamp),
          ])
        : eb("cipher.deleted_at", "is", null),
    );
}

function attachmentCipherAccessQuery(
  db: Kysely<DB>,
  actor: AttachmentActor,
  cipherId: string,
  timestamp: number,
  access: "read" | "write" | "admin",
  allowTrashed: boolean,
) {
  return attachmentCipherScope(db, actor, cipherId, timestamp, allowTrashed)
    .leftJoin("organizations as org", "org.id", "cipher.org_id")
    .leftJoin("org_members as member", (join) =>
      join
        .onRef("member.org_id", "=", "cipher.org_id")
        .on("member.user_id", "=", actor.userId),
    )
    .where((eb) => {
      const confirmed = eb.and([
        eb("org.id", "is not", null),
        eb("org.deletion_requested_at", "is", null),
        eb("member.status", "=", "confirmed"),
      ]);
      const fullAccess = eb("member.access_all", "=", 1);
      if (access === "admin")
        return eb.and([
          confirmed,
          fullAccess,
          eb("member.role", "in", ["admin", "owner"]),
        ]);
      const grantedCollection = eb
        .selectFrom("cipher_collections as link")
        .innerJoin(
          "collection_members as grant",
          "grant.collection_id",
          "link.collection_id",
        )
        .select("link.cipher_id")
        .whereRef("link.cipher_id", "=", "cipher.id")
        .whereRef("grant.org_member_id", "=", "member.id")
        .$if(access === "write", (query) =>
          query.where("grant.read_only", "=", 0),
        );
      return eb.or([
        eb("cipher.user_id", "=", actor.userId),
        eb.and([confirmed, eb.or([fullAccess, eb.exists(grantedCollection)])]),
      ]);
    });
}

export function writableAttachmentCipherQuery(
  db: Kysely<DB>,
  cipherId: string,
  userId: string,
  timestamp: number,
  securityStamp?: string,
  options: {
    allowTrashed?: boolean;
    organizationAdmin?: boolean;
    device?: AttachmentActor["device"];
  } = {},
) {
  return attachmentCipherAccessQuery(
    db,
    { userId, securityStamp, device: options.device },
    cipherId,
    timestamp,
    options.organizationAdmin ? "admin" : "write",
    options.allowTrashed ?? false,
  );
}

export function authorizedAttachmentMetadataQuery(
  db: Kysely<DB>,
  actor: AttachmentActor,
  cipherId: string,
  attachmentId: string,
  timestamp: number,
  organizationAdmin: boolean,
) {
  return attachmentCipherAccessQuery(
    db,
    actor,
    cipherId,
    timestamp,
    organizationAdmin ? "admin" : "read",
    true,
  )
    .innerJoin("attachments as attachment", "attachment.cipher_id", "cipher.id")
    .where("attachment.id", "=", attachmentId)
    .where("attachment.deleted_at", "is", null)
    .clearSelect()
    .selectAll("attachment");
}

export function authorizedAttachmentDownloadQuery(
  db: Kysely<DB>,
  claims: AttachmentActor & {
    cipherId: string;
    attachmentId: string;
    storageKey: string;
    emergencyAccessId?: string;
    emergencyAccessRevision?: number;
    organizationAdmin?: boolean;
  },
  timestamp: number,
) {
  const { cipherId, attachmentId, storageKey, emergencyAccessId } = claims;
  const authorized = emergencyAccessId
    ? attachmentCipherScope(db, claims, cipherId, timestamp, true)
        .innerJoin(
          "emergency_access as access",
          "access.grantor_id",
          "cipher.user_id",
        )
        .innerJoin("users as grantor", "grantor.id", "access.grantor_id")
        .where("cipher.org_id", "is", null)
        .where("grantor.status", "=", "active")
        .where("grantor.deletion_requested_at", "is", null)
        .where("access.id", "=", emergencyAccessId)
        .where("access.grantee_id", "=", claims.userId)
        .where("access.type", "=", 0)
        .where("access.status", "=", 4)
        .where(
          "access.updated_at",
          "is",
          claims.emergencyAccessRevision ?? null,
        )
    : attachmentCipherAccessQuery(
        db,
        claims,
        cipherId,
        timestamp,
        claims.organizationAdmin ? "admin" : "read",
        true,
      );
  // Check permission and the selected object in the same D1 snapshot.
  return db
    .selectFrom(authorized.as("allowed"))
    .leftJoin("attachments as attachment", (join) =>
      join
        .onRef("attachment.cipher_id", "=", "allowed.id")
        .on("attachment.id", "=", attachmentId)
        .on("attachment.storage_key", "=", storageKey)
        .on("attachment.deleted_at", "is", null),
    )
    .select("attachment.id as attachment_id");
}
