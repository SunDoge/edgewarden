import { rpc, rpcJson, rpcVoid } from "./rpc";
import type {
  AdminInvite,
  AdminUser,
  ApiList,
  AuditLogEntry,
} from "./admin-types";

export interface AdminRegistrationPolicy {
  signupsAllowed: boolean;
  invitationsAllowed: boolean;
}

export interface AdminPushRelayStatus {
  enabled: boolean;
  region: "US" | "EU";
  installationIdConfigured: boolean;
  installationKeyConfigured: boolean;
  reason: "ready" | "missing_credentials" | "invalid_region";
  environmentOverrides: string[];
}

export interface AdminEmailSettings {
  enabled: boolean;
  provider: "auto" | "cloudflare" | "resend";
  activeProvider: "cloudflare" | "resend" | null;
  from: string;
  replyTo: string | null;
  privacyMode: "minimal" | "detailed";
  newDeviceVerification: boolean;
  resendApiKeyConfigured: boolean;
  environmentOverrides: string[];
}

export async function listAdminUsersApi(): Promise<ApiList<AdminUser>> {
  return (await rpcJson(
    await rpc.api.admin.users.$get(),
  )) as ApiList<AdminUser>;
}

export async function getAdminRegistrationPolicyApi(): Promise<AdminRegistrationPolicy> {
  return rpcJson(await rpc.api.admin.registration.$get());
}

export async function getAdminV2AutoUpgradeApi(): Promise<{
  enabled: boolean;
}> {
  return rpcJson(await rpc.api.admin["v2-upgrade"].$get());
}

export async function updateAdminV2AutoUpgradeApi(
  masterPasswordHash: string,
  enabled: boolean,
): Promise<void> {
  rpcVoid(
    await rpc.api.admin["v2-upgrade"].$put({
      json: { masterPasswordHash, enabled },
    }),
  );
}

export async function getAdminPushRelayStatusApi(): Promise<AdminPushRelayStatus> {
  return rpcJson(await rpc.api.admin["push-relay"].$get());
}

export async function updateAdminPushRelaySettingsApi(
  masterPasswordHash: string,
  settings: {
    region: "US" | "EU";
    installationId?: string;
    installationKey?: string;
    clearInstallationId?: boolean;
    clearInstallationKey?: boolean;
  },
): Promise<AdminPushRelayStatus> {
  return rpcJson(
    await rpc.api.admin["push-relay"].$put({
      json: { masterPasswordHash, ...settings },
    }),
  ) as Promise<AdminPushRelayStatus>;
}

export async function testAdminPushRelaySettingsApi(
  masterPasswordHash: string,
  storedOnly = false,
): Promise<void> {
  rpcVoid(
    await rpc.api.admin["push-relay"].test.$post({
      json: { masterPasswordHash, storedOnly },
    }),
  );
}

export async function getAdminEmailSettingsApi(): Promise<AdminEmailSettings> {
  return rpcJson(
    await rpc.api.admin.email.$get(),
  ) as Promise<AdminEmailSettings>;
}

export async function updateAdminEmailSettingsApi(
  masterPasswordHash: string,
  settings: Omit<
    AdminEmailSettings,
    "activeProvider" | "resendApiKeyConfigured" | "environmentOverrides"
  > & { resendApiKey?: string; clearResendApiKey?: boolean },
): Promise<AdminEmailSettings> {
  return rpcJson(
    await rpc.api.admin.email.$put({
      json: { masterPasswordHash, ...settings },
    }),
  ) as Promise<AdminEmailSettings>;
}

export async function testAdminEmailSettingsApi(
  masterPasswordHash: string,
  storedOnly = false,
): Promise<void> {
  rpcVoid(
    await rpc.api.admin.email.test.$post({
      json: { masterPasswordHash, storedOnly },
    }),
  );
}

export async function updateAdminRegistrationPolicyApi(
  masterPasswordHash: string,
  signupsAllowed: boolean,
  invitationsAllowed: boolean,
): Promise<AdminRegistrationPolicy> {
  return rpcJson(
    await rpc.api.admin.registration.$put({
      json: { masterPasswordHash, signupsAllowed, invitationsAllowed },
    }),
  ) as Promise<AdminRegistrationPolicy>;
}

export async function listAdminInvitesApi(
  includeInactive = true,
): Promise<ApiList<AdminInvite>> {
  return (await rpcJson(
    await rpc.api.admin.invites.$get({
      query: { includeInactive: String(includeInactive) },
    }),
  )) as ApiList<AdminInvite>;
}

export async function createAdminInviteApi(
  masterPasswordHash: string,
  email: string,
  expiresInHours: number,
): Promise<AdminInvite> {
  return (await rpcJson(
    await rpc.api.admin.invites.$post({
      json: { masterPasswordHash, email, expiresInHours },
    }),
  )) as AdminInvite;
}

export async function deleteAdminInviteApi(
  code: string,
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.admin.invites[":code"].$delete({
      param: { code },
      json: { masterPasswordHash },
    }),
  );
}

export async function deleteAdminInvitesApi(
  masterPasswordHash: string,
  invalidOnly = false,
): Promise<{ deleted: number }> {
  return rpcJson(
    await rpc.api.admin.invites.$delete({
      query: invalidOnly ? { scope: "invalid" } : {},
      json: { masterPasswordHash },
    }),
  ) as Promise<{ deleted: number }>;
}

export async function setAdminUserStatusApi(
  id: string,
  status: "active" | "banned",
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.admin.users[":id"].status.$put({
      param: { id },
      json: { status, masterPasswordHash },
    }),
  );
}

export async function deleteAdminUserApi(
  id: string,
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.admin.users[":id"].$delete({
      param: { id },
      json: { masterPasswordHash },
    }),
  );
}

export interface AuditLogQuery {
  limit?: number;
  offset?: number;
  category?: string;
  level?: string;
  q?: string;
}
export async function listAuditLogsApi(filters: AuditLogQuery = {}): Promise<{
  data: AuditLogEntry[];
  total: number;
  limit: number;
  offset: number;
  hasMore: boolean;
}> {
  const query: Record<string, string> = {};
  for (const [key, value] of Object.entries(filters))
    if (value !== undefined && value !== "") query[key] = String(value);
  return rpcJson(await rpc.api.admin.logs.$get({ query })) as Promise<{
    data: AuditLogEntry[];
    total: number;
    limit: number;
    offset: number;
    hasMore: boolean;
  }>;
}

export async function fetchAuditLogSettingsApi(): Promise<{
  retentionDays: number | null;
  maxEntries: number | null;
}> {
  return rpcJson(await rpc.api.admin.logs.settings.$get()) as Promise<{
    retentionDays: number | null;
    maxEntries: number | null;
  }>;
}

export async function updateAuditLogSettingsApi(settings: {
  retentionDays: 7 | 30 | 90 | 180 | 365 | null;
  maxEntries: number | null;
}): Promise<{ retentionDays: number | null; maxEntries: number | null }> {
  return rpcJson(
    await rpc.api.admin.logs.settings.$put({ json: settings }),
  ) as Promise<{ retentionDays: number | null; maxEntries: number | null }>;
}
