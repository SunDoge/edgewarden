import type { CipherInput } from "@edgewarden/shared";
import { type Kysely, type RawBuilder, type Selectable, sql } from "kysely";
import type { Ciphers, DB } from "../../types/db";
import type { EdgewardenBatchQuery } from "../db/d1-dialect";
import { textColumnInJson } from "../db/json-array";

/** Plan metadata changes without ever trusting a client-supplied attachment ID. */
export async function prepareCipherAttachmentMutations(
  db: Kysely<DB>,
  changes: readonly { cipher: Selectable<Ciphers>; body: CipherInput }[],
  mutationToken: string,
  sharing: boolean,
): Promise<
  | { error: string }
  | { guard: RawBuilder<boolean>; queries: EdgewardenBatchQuery[] }
> {
  const affected = changes
    .map(({ cipher, body }) => ({
      cipher,
      body,
      needsCompletedUploads: sharing || (body.key ?? null) !== cipher.key,
      updates: Object.entries(body.attachments2 ?? {}),
    }))
    .filter(
      ({ needsCompletedUploads, updates }) =>
        needsCompletedUploads || updates.length > 0,
    );
  if (!affected.length) return { guard: sql<boolean>`true`, queries: [] };

  const attachments = await db
    .selectFrom("attachments")
    .select(["cipher_id", "id", "file_name", "key"])
    .where(
      textColumnInJson(
        "cipher_id",
        affected.map(({ cipher }) => cipher.id),
      ),
    )
    .where("deleted_at", "is", null)
    .execute();
  const attachmentsByCipher = Map.groupBy(
    attachments,
    (attachment) => attachment.cipher_id,
  );
  const snapshot = [];
  const queries: EdgewardenBatchQuery[] = [];
  for (const { cipher, body, needsCompletedUploads, updates } of affected) {
    const published = attachmentsByCipher.get(cipher.id) ?? [];
    const ids = new Set(published.map(({ id }) => id));
    if (updates.some(([id]) => !ids.has(id)))
      return { error: "Attachment not found on this cipher" };
    if (sharing && published.some(({ key }) => key === null))
      return { error: "Upgrade legacy attachments before sharing this item" };
    // Sharing a keyed item rewraps its item key and can retain its attachments.
    const needsRewrap = sharing
      ? !cipher.key || !body.key
      : needsCompletedUploads;
    if (needsRewrap && published.some(({ id }) => !body.attachments2?.[id]))
      return {
        error: sharing
          ? "Sharing this cipher requires re-encrypted attachment metadata"
          : "Changing the item key requires re-encrypted attachment metadata",
      };

    snapshot.push({
      id: cipher.id,
      needsCompletedUploads,
      attachments: published.map(({ id, file_name, key }) => ({
        id,
        file_name,
        key,
      })),
    });
    const committed = db
      .selectFrom("ciphers")
      .select("id")
      .where("id", "=", cipher.id)
      .where("mutation_token", "=", mutationToken);
    for (const [id, metadata] of updates) {
      queries.push(
        db
          .updateTable("attachments")
          .set({ file_name: metadata.fileName, key: metadata.key })
          .where("id", "=", id)
          .where("cipher_id", "=", cipher.id)
          .where("deleted_at", "is", null)
          .where(({ exists }) => exists(committed)),
      );
    }
  }

  // Check the entire snapshot while claiming the item writes. A JSON parameter
  // keeps the guard within D1's statement limits even when sharing many items.
  const guard = sql<boolean>`NOT EXISTS (
    SELECT 1 FROM json_each(${JSON.stringify(snapshot)}) item
    WHERE (
      SELECT COUNT(*) FROM attachments current
      WHERE current.cipher_id = json_extract(item.value, '$.id')
        AND current.deleted_at IS NULL
    ) <> json_array_length(item.value, '$.attachments')
    OR EXISTS (
      SELECT 1 FROM json_each(item.value, '$.attachments') expected
      WHERE NOT EXISTS (
        SELECT 1 FROM attachments current
        WHERE current.id = json_extract(expected.value, '$.id')
          AND current.cipher_id = json_extract(item.value, '$.id')
          AND current.deleted_at IS NULL
          AND current.file_name = json_extract(expected.value, '$.file_name')
          AND current.key IS json_extract(expected.value, '$.key')
      )
    )
    OR (json_extract(item.value, '$.needsCompletedUploads') AND EXISTS (
      SELECT 1 FROM attachment_uploads
      WHERE cipher_id = json_extract(item.value, '$.id') AND expires_at > unixepoch()
    ))
  )`;
  return { guard, queries };
}
