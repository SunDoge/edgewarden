import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { type Selectable, sql } from "kysely";
import type { InferOutput } from "valibot";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import { DomainSettingsSchema } from "../schemas/requests";
import { sessionIdentityQuery } from "../services/auth";
import { isRevisionGuardFailure, revisionQuery } from "../services/db/batch";
import * as domainSettingsDb from "../services/db/domain-settings";
import {
  buildDomainsResponse,
  customRulesToActiveEquivalentDomains,
  normalizeCustomEquivalentDomains,
  normalizeEquivalentDomains,
  normalizeExcludedGlobalTypes,
  parseStoredDomainSettings,
} from "../services/domain-rules";
import type { DomainSettings } from "../types/db";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

function firstPresent(
  payload: Record<string, unknown>,
  keys: string[],
): unknown {
  for (const key of keys) {
    if (Object.hasOwn(payload, key)) return payload[key];
  }
  return undefined;
}

function domainsResponse(
  settings: Selectable<DomainSettings> | null,
  omitExcludedGlobals = false,
) {
  const {
    equivalentDomains,
    customEquivalentDomains,
    excludedGlobalEquivalentDomains,
  } = settings
    ? parseStoredDomainSettings(settings)
    : {
        equivalentDomains: [],
        customEquivalentDomains: [],
        excludedGlobalEquivalentDomains: [],
      };

  return buildDomainsResponse(
    equivalentDomains,
    customEquivalentDomains,
    excludedGlobalEquivalentDomains,
    { omitExcludedGlobals },
  );
}

// GET /api/settings/domains
export const getDomains = factory.createHandlers(async (c) => {
  const settings = await domainSettingsDb.getDomainSettings(
    c.get("db"),
    c.get("user").id,
  );
  return c.json(
    domainsResponse(
      settings,
      c.req.query("excluded")?.toLowerCase() === "false",
    ),
  );
});

// PUT /api/settings/domains
const updateDomainsHandler = async (
  c: Context<HonoEnv>,
  payload: InferOutput<typeof DomainSettingsSchema>,
) => {
  const user = c.get("user");
  const db = c.get("db");

  const equivalentDomainsRaw = firstPresent(payload, [
    "equivalentDomains",
    "EquivalentDomains",
  ]);
  const customEquivalentDomainsRaw = firstPresent(payload, [
    "customEquivalentDomains",
    "CustomEquivalentDomain",
    "CustomEquivalentDomains",
  ]);
  const excludedGlobalEquivalentDomainsRaw = firstPresent(payload, [
    "excludedGlobalEquivalentDomains",
    "ExcludedGlobalEquivalentDomains",
    "globalEquivalentDomains",
    "GlobalEquivalentDomains",
  ]);

  const patch: domainSettingsDb.DomainSettingsPatch = {};
  let activeGroups: string[][] | undefined;
  if (
    customEquivalentDomainsRaw !== undefined ||
    equivalentDomainsRaw !== undefined
  ) {
    const rules = normalizeCustomEquivalentDomains(
      customEquivalentDomainsRaw === undefined
        ? normalizeEquivalentDomains(equivalentDomainsRaw)
        : customEquivalentDomainsRaw,
    );
    patch.custom_equivalent_domains = JSON.stringify(rules);
    patch.equivalent_domains = JSON.stringify(
      customRulesToActiveEquivalentDomains(rules),
    );
    if (customEquivalentDomainsRaw === undefined)
      activeGroups = rules.map(({ domains }) => domains);
  }
  if (excludedGlobalEquivalentDomainsRaw !== undefined) {
    patch.excluded_global_equivalent_domains = JSON.stringify(
      normalizeExcludedGlobalTypes(excludedGlobalEquivalentDomainsRaw),
    );
  }
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const timestamp = now();
  try {
    const [, saved] = await c
      .get("dbDialect")
      .batch([
        revisionQuery(db, user.id, timestamp, sql<boolean>`EXISTS ${session}`),
        domainSettingsDb.upsertDomainSettingsQuery(
          db,
          user.id,
          patch,
          timestamp,
          activeGroups,
        ),
      ]);
    return c.json(domainsResponse(saved.rows[0] ?? null));
  } catch (error) {
    if (isRevisionGuardFailure(error))
      return errorResponse("Invalid or expired session", 401);
    throw error;
  }
};

export const updateDomains = factory.createHandlers(
  vValidator("json", DomainSettingsSchema),
  (c) => updateDomainsHandler(c, c.req.valid("json")),
);
