import type { Kysely, Selectable, Updateable } from "kysely";
import type { DB, DomainSettings } from "../../types/db";
import { now } from "../../utils/time";

export async function getDomainSettings(
  db: Kysely<DB>,
  userId: string,
): Promise<Selectable<DomainSettings> | null> {
  return (await getDomainSettingsQuery(db, userId).executeTakeFirst()) ?? null;
}

export function getDomainSettingsQuery(db: Kysely<DB>, userId: string) {
  return db
    .selectFrom("domain_settings")
    .selectAll()
    .where("user_id", "=", userId);
}

export type DomainSettingsPatch = Partial<
  Pick<
    Updateable<DomainSettings>,
    | "equivalent_domains"
    | "custom_equivalent_domains"
    | "excluded_global_equivalent_domains"
  >
>;

export function upsertDomainSettingsQuery(
  db: Kysely<DB>,
  userId: string,
  patch: DomainSettingsPatch,
  timestamp = now(),
) {
  return db
    .insertInto("domain_settings")
    .values({
      user_id: userId,
      ...patch,
      updated_at: timestamp,
    })
    .onConflict((oc) =>
      oc.column("user_id").doUpdateSet({
        ...patch,
        updated_at: timestamp,
      }),
    )
    .returningAll();
}
