import { type Kysely, type Selectable, type Updateable, sql } from "kysely";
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

function preserveExcludedCustomDomains(activeGroups: string[][]) {
  const activeKeys = JSON.stringify(
    activeGroups.map((domains) => JSON.stringify(domains.slice().sort())),
  );
  // Read excluded rules during the upsert so a change from the Edgewarden
  // settings page committed just before this write is preserved too.
  return sql<string>`(
    WITH stored_rules AS (
      SELECT key, CASE WHEN type = 'object' THEN value ELSE '{}' END AS rule
      FROM json_each(domain_settings.custom_equivalent_domains)
    )
    SELECT json_group_array(json(rule)) FROM (
      SELECT 0 AS source, key, value AS rule
      FROM json_each(excluded.custom_equivalent_domains)
      UNION ALL
      SELECT 1 AS source, stored.key, stored.rule
      FROM stored_rules stored
      WHERE COALESCE(
        json_extract(stored.rule, '$.excluded'),
        json_extract(stored.rule, '$.Excluded')
      ) = 1
        AND (
          SELECT json_group_array(domain) FROM (
            SELECT DISTINCT value AS domain
            FROM json_each(
              stored.rule,
              CASE WHEN json_type(stored.rule, '$.domains') = 'array'
                THEN '$.domains' ELSE '$.Domains' END
            )
            ORDER BY domain
          )
        ) NOT IN (SELECT value FROM json_each(${activeKeys}))
      ORDER BY source, key
    )
  )`;
}

export function upsertDomainSettingsQuery(
  db: Kysely<DB>,
  userId: string,
  patch: DomainSettingsPatch,
  timestamp = now(),
  activeGroups?: string[][],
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
        custom_equivalent_domains:
          activeGroups !== undefined
            ? preserveExcludedCustomDomains(activeGroups)
            : patch.custom_equivalent_domains,
        updated_at: timestamp,
      }),
    )
    .returningAll();
}
