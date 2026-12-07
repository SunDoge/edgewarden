import { type Kysely, sql } from "kysely";
import type { DB } from "../../../types/db";
import { now } from "../../../utils/time";
import type { AttachmentUploadClaims } from "../../../utils/jwt";
import { writableAttachmentCipherQuery } from "../attachment-access";

export function publishPendingAttachmentQuery(
  db: Kysely<DB>,
  args: {
    attachmentId: string;
    cipherId: string;
    userId: string;
    securityStamp?: string;
    device?: AttachmentUploadClaims["device"];
    organizationAdmin: boolean;
    fileName: string;
    key: string;
    fileSize: number;
    sizeName: string;
    storageKey: string;
    timestamp: number;
    authorizationTime: number;
  },
) {
  const authorized = writableAttachmentCipherQuery(
    db,
    args.cipherId,
    args.userId,
    args.authorizationTime,
    args.securityStamp,
    { organizationAdmin: args.organizationAdmin, device: args.device },
  );
  return sql`
		INSERT OR IGNORE INTO attachments (
			id, cipher_id, file_name, size, size_name, key, storage_key, created_at
		)
		SELECT
			upload.id, upload.cipher_id, upload.file_name, upload.size,
			${args.sizeName}, upload.key, ${args.storageKey}, ${args.timestamp}
		FROM attachment_uploads upload
		WHERE upload.id = ${args.attachmentId}
		  AND upload.cipher_id = ${args.cipherId}
		  AND upload.file_name = ${args.fileName}
		  AND upload.key = ${args.key}
		  AND upload.size = ${args.fileSize}
		  AND upload.expires_at > ${args.authorizationTime}
		  AND upload.organization_admin = ${Number(args.organizationAdmin)}
		  AND (upload.uploader_id IS NULL OR upload.uploader_id = ${args.userId})
		  AND (upload.security_stamp IS NULL OR upload.security_stamp = ${args.securityStamp ?? null})
		  AND EXISTS ${authorized}
	`.compile(db);
}

export function completePendingAttachmentUploadQuery(
  db: Kysely<DB>,
  attachmentId: string,
  storageKey: string,
) {
  return sql`
		DELETE FROM attachment_uploads
		WHERE id = ${attachmentId}
		  AND EXISTS (
			SELECT 1 FROM attachments published
			WHERE published.id = attachment_uploads.id
			  AND published.storage_key = ${storageKey}
		  )
	`.compile(db);
}

// Advance both the sync revision and the compare-and-swap token so an edit
// based on the earlier cipher cannot commit with a stale revision.
export function attachmentCipherUpdateQuery(
  db: Kysely<DB>,
  cipherId: string,
  attachmentId: string,
  storageKey: string,
  timestamp = now(),
) {
  return sql`
		UPDATE ciphers
		SET updated_at = MAX(updated_at + 1, ${timestamp}),
		    mutation_token = ${crypto.randomUUID()}
		WHERE id = ${cipherId}
		  AND EXISTS (
			SELECT 1 FROM attachments
			WHERE id = ${attachmentId}
			  AND cipher_id = ${cipherId}
			  AND storage_key = ${storageKey}
			  AND deleted_at IS NULL
		  )
	`.compile(db);
}

export function attachmentRevisionQuery(
  db: Kysely<DB>,
  attachmentId: string,
  storageKey: string,
  timestamp = now(),
) {
  return sql`
		INSERT INTO user_revisions (user_id, revision_date)
		SELECT DISTINCT recipients.user_id, ${timestamp}
		FROM (
			SELECT cipher.user_id
			FROM attachments attachment
			INNER JOIN ciphers cipher ON cipher.id = attachment.cipher_id
			WHERE attachment.id = ${attachmentId}
			  AND attachment.storage_key = ${storageKey}
			  AND attachment.deleted_at IS NULL
			  AND cipher.user_id IS NOT NULL
			UNION
			SELECT member.user_id
			FROM attachments attachment
			INNER JOIN ciphers cipher ON cipher.id = attachment.cipher_id
			INNER JOIN org_members member ON member.org_id = cipher.org_id
			WHERE attachment.id = ${attachmentId}
			  AND attachment.storage_key = ${storageKey}
			  AND attachment.deleted_at IS NULL
			  AND member.status = 'confirmed'
			  AND member.user_id IS NOT NULL
		) recipients
		WHERE true
		ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
			user_revisions.revision_date + 1,
			excluded.revision_date
		)
	`.compile(db);
}

export function deletedAttachmentCipherUpdateQuery(
  db: Kysely<DB>,
  cipherId: string,
  attachmentId: string,
  deletionToken: string,
  timestamp = now(),
) {
  return sql`
		UPDATE ciphers
		SET updated_at = MAX(updated_at + 1, ${timestamp}),
		    mutation_token = ${deletionToken}
		WHERE id = ${cipherId}
		  AND EXISTS (
			SELECT 1 FROM attachments
			WHERE id = ${attachmentId}
			  AND cipher_id = ${cipherId}
			  AND deletion_token = ${deletionToken}
			  AND deleted_at IS NOT NULL
		  )
	`.compile(db);
}

export function deletedAttachmentRevisionQuery(
  db: Kysely<DB>,
  attachmentId: string,
  deletionToken: string,
  timestamp = now(),
) {
  return sql`
		INSERT INTO user_revisions (user_id, revision_date)
		SELECT DISTINCT recipients.user_id, ${timestamp}
		FROM (
			SELECT cipher.user_id
			FROM attachments attachment
			INNER JOIN ciphers cipher ON cipher.id = attachment.cipher_id
			WHERE attachment.id = ${attachmentId}
			  AND attachment.deletion_token = ${deletionToken}
			  AND attachment.deleted_at IS NOT NULL
			  AND cipher.user_id IS NOT NULL
			UNION
			SELECT member.user_id
			FROM attachments attachment
			INNER JOIN ciphers cipher ON cipher.id = attachment.cipher_id
			INNER JOIN org_members member ON member.org_id = cipher.org_id
			WHERE attachment.id = ${attachmentId}
			  AND attachment.deletion_token = ${deletionToken}
			  AND attachment.deleted_at IS NOT NULL
			  AND member.status = 'confirmed'
			  AND member.user_id IS NOT NULL
		) recipients
		WHERE true
		ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
			user_revisions.revision_date + 1,
			excluded.revision_date
		)
	`.compile(db);
}
