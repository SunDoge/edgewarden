import { type Kysely, sql } from "kysely";
import type { DB } from "../../types/db";
import { now } from "../../utils/time";
import { type SessionIdentity, sessionIdentityQuery } from "../auth";
import { getBlobObject, getSendFileObjectKey } from "../blob-store";
import type { D1Dialect } from "../db/d1-dialect";
import { parseStoredSendData } from "./presentation";

export async function isSendFilePublished(
  env: CloudflareBindings,
  send: { id: string; storage_key: string | null; data: string },
  fileId: string,
): Promise<boolean> {
  const initialKey = getSendFileObjectKey(send.id, fileId);
  if (send.storage_key && send.storage_key !== initialKey) return true;
  const { validated } = parseStoredSendData(send);
  if (typeof validated === "boolean") return validated;
  // Old rows may use the initial key both before and after uploading.
  const object = await getBlobObject(env, initialKey);
  if (!object) return false;
  await object.body?.cancel();
  return true;
}

export async function publishSendFileObject(
  db: Kysely<DB>,
  dialect: D1Dialect,
  args: {
    sendId: string;
    session: SessionIdentity;
    fileId: string;
    storageKey: string;
    expectedStorageKey: string | null;
  },
  timestamp = now(),
): Promise<"published" | "conflict" | "missing" | "unauthorized"> {
  const session = sessionIdentityQuery(db, args.session).select("id");
  const available = db
    .selectFrom("sends")
    .select("id")
    .where("id", "=", args.sendId)
    .where("user_id", "=", args.session.sub)
    .where("type", "=", 1)
    .where(sql<boolean>`json_valid(data)`)
    .where(
      sql<boolean>`COALESCE(json_extract(data, '$.id'), json_extract(data, '$.Id')) = ${args.fileId}`,
    )
    .where("deletion_date", ">", timestamp)
    .where("purge_token", "is", null);
  const [changed] = await dialect.batch([
    sql`
				UPDATE sends SET storage_key = ${args.storageKey}, updated_at = ${timestamp},
				  data = json_set(data, '$.validated', json('true'))
				WHERE id = ${args.sendId}
				  AND EXISTS ${available}
				  AND EXISTS ${session}
				  AND storage_key IS ${args.expectedStorageKey}
				  AND (storage_key IS NULL OR storage_key = ${getSendFileObjectKey(args.sendId, args.fileId)})
				  AND COALESCE(json_extract(data, '$.validated'), 0) = 0
			`.compile(db),
    sql`
				INSERT OR IGNORE INTO blob_gc_queue (
					object_key, attempts, next_attempt_at, last_error, created_at
				)
				SELECT ${args.expectedStorageKey}, 0, ${timestamp}, NULL, ${timestamp} FROM sends
				WHERE id = ${args.sendId} AND storage_key = ${args.storageKey}
				  AND ${args.expectedStorageKey} IS NOT NULL
			`.compile(db),
    sql`
				INSERT INTO user_revisions (user_id, revision_date)
				SELECT user_id, ${timestamp} FROM sends
				WHERE id = ${args.sendId} AND storage_key = ${args.storageKey} AND purge_token IS NULL
				ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
					user_revisions.revision_date + 1,
					excluded.revision_date
				)
			`.compile(db),
  ]);
  if (changed.numAffectedRows === 1n) return "published";
  const state = await db
    .selectNoFrom([
      sql<number>`EXISTS ${session}`.as("authorized"),
      sql<number>`EXISTS ${available}`.as("available"),
    ])
    .executeTakeFirstOrThrow();
  if (!state.authorized) return "unauthorized";
  return state.available ? "conflict" : "missing";
}
