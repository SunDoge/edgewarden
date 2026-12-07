import {
  type Insertable,
  type Kysely,
  type NotNull,
  type Selectable,
  sql,
} from "kysely";
import type { DB, Sends } from "../../types/db";
import { now } from "../../utils/time";
import { sessionIdentityQuery, type SessionIdentity } from "../auth";
import {
  isRevisionGuardFailure,
  revisionQuery,
  sendMutationRevisionQuery,
} from "./batch";
import type { D1Dialect, EdgewardenBatchQuery } from "./d1-dialect";

export async function getSendsByUserId(
  db: Kysely<DB>,
  userId: string,
): Promise<Selectable<Sends>[]> {
  return getSendsByUserIdQuery(db, userId).execute();
}

export function getSendsByUserIdQuery(
  db: Kysely<DB>,
  userId: string,
  timestamp = now(),
) {
  return db
    .selectFrom("sends")
    .selectAll()
    .where("user_id", "=", userId)
    .where("deletion_date", ">", timestamp);
}

export async function getSendById(
  db: Kysely<DB>,
  id: string,
): Promise<Selectable<Sends> | null> {
  return (
    (await db
      .selectFrom("sends")
      .selectAll()
      .where("id", "=", id)
      .where("deletion_date", ">", now())
      .executeTakeFirst()) ?? null
  );
}

export async function createSend(
  db: Kysely<DB>,
  dialect: D1Dialect,
  session: SessionIdentity,
  send: Insertable<Sends>,
): Promise<boolean> {
  const activeSession = sessionIdentityQuery(db, session).select("id");
  try {
    await dialect.batch([
      revisionQuery(
        db,
        session.sub,
        send.created_at,
        sql<boolean>`EXISTS ${activeSession}`,
      ),
      db.insertInto("sends").values(send),
    ]);
    return true;
  } catch (error) {
    if (isRevisionGuardFailure(error)) return false;
    throw error;
  }
}

export async function mutateSends(
  db: Kysely<DB>,
  dialect: D1Dialect,
  args: Parameters<typeof sendMutationRevisionQuery>[1],
  queries: readonly EdgewardenBatchQuery[],
) {
  try {
    const [, ...results] = await dialect.batch([
      sendMutationRevisionQuery(db, args),
      ...queries,
    ]);
    return results;
  } catch (error) {
    if (isRevisionGuardFailure(error)) return null;
    throw error;
  }
}

export async function updateSend(
  db: Kysely<DB>,
  id: string,
  data: Partial<Omit<Insertable<Sends>, "id" | "created_at" | "user_id">>,
): Promise<void> {
  await db
    .updateTable("sends")
    .set({ ...data, updated_at: now() })
    .where("id", "=", id)
    .execute();
}

export async function deleteSend(
  db: Kysely<DB>,
  id: string,
  userId: string,
): Promise<boolean> {
  const result = await db
    .deleteFrom("sends")
    .where("id", "=", id)
    .where("user_id", "=", userId)
    .executeTakeFirst();
  return Number(result.numDeletedRows) > 0;
}

export function availableSendQuery(
  db: Kysely<DB>,
  id: string,
  timestamp = now(),
) {
  const maxAccess = sql<number | null>`
    COALESCE(max_access_count_override, max_access_count)
  `;
  return db
    .selectFrom("sends")
    .where("id", "=", id)
    .where("disabled", "=", 0)
    .where("deletion_date", ">", timestamp)
    .where((eb) =>
      eb.or([
        eb("expiration_date", "is", null),
        eb("expiration_date", ">", timestamp),
      ]),
    )
    .where((eb) =>
      eb.or([eb(maxAccess, "is", null), eb("access_count", "<", maxAccess)]),
    )
    .where("purge_token", "is", null);
}

export function getAvailableSendById(db: Kysely<DB>, id: string) {
  return availableSendQuery(db, id).selectAll().executeTakeFirst();
}

export async function consumeAccess(
  db: Kysely<DB>,
  dialect: D1Dialect,
  id: string,
  timestamp = now(),
  expected?: Pick<
    Selectable<Sends>,
    | "auth_type"
    | "emails"
    | "password_hash"
    | "storage_key"
    | "access_policy_version"
  >,
) {
  let eligible = availableSendQuery(db, id, timestamp);
  if (expected)
    eligible = eligible
      .where("auth_type", "=", expected.auth_type)
      .where("emails", "is", expected.emails)
      .where("password_hash", "is", expected.password_hash)
      .where("access_policy_version", "=", expected.access_policy_version)
      .where("storage_key", "is", expected.storage_key);
  // Both writes use the same eligibility snapshot within the D1 transaction.
  const [revision, accessed] = await dialect.batch([
    db
      .insertInto("user_revisions")
      .columns(["user_id", "revision_date"])
      .expression(
        eligible
          .where("user_id", "is not", null)
          .select(["user_id", sql<number>`${timestamp}`.as("revision_date")])
          .$narrowType<{ user_id: NotNull }>(),
      )
      .onConflict((oc) =>
        oc.column("user_id").doUpdateSet({
          revision_date: sql<number>`MAX(user_revisions.revision_date + 1, excluded.revision_date)`,
        }),
      )
      .returning("revision_date"),
    db
      .updateTable("sends")
      .set((eb) => ({
        access_count: eb("access_count", "+", 1),
        updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
      }))
      .where("id", "in", eligible.select("id"))
      .returning(["id", "user_id", "updated_at"]),
  ]);
  const send = accessed.rows[0];
  return send
    ? { ...send, accountRevision: revision.rows[0]?.revision_date ?? null }
    : null;
}
