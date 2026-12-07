import type { Kysely } from "kysely";
import type { DB } from "../types/db";
import { getConfigValue } from "./db/config";

export const V2_AUTO_UPGRADE_CONFIG_KEY = "account.v2-auto-upgrade.v1";

export async function loadV2AutoUpgradePolicy(
  db: Kysely<DB>,
): Promise<boolean> {
  return (await getConfigValue(db, V2_AUTO_UPGRADE_CONFIG_KEY)) === "true";
}
