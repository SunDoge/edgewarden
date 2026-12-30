import assert from "node:assert/strict";
import { unzipSync } from "fflate";
import { test, vi } from "vitest";
import { createDatabase } from "../middleware/db";
import {
  acquireDataOperationLease,
  releaseDataOperationLease,
} from "../services/backup/operation-lease";
import { hashCredential } from "../services/credential-protection";
import { runMaintenance } from "../services/maintenance";
import { publishPushLogout } from "../services/push-relay";
import type {
  RealtimeMessage,
  VaultResourceMessage,
} from "../services/realtime";
import type { WorkerBindings } from "../worker-bindings";
import { raceUpdates } from "./concurrent-updates";

export interface AdminOrganizationScenarioContext {
  readonly database: D1Database;
  readonly bindings: CloudflareBindings;
  readonly accessToken: string;
  memberAccessToken: string;
  readonly cipherId: string;
  readonly sendId: string;
  request: (path: string, init?: RequestInit) => Promise<Response>;
  email: string;
  memberEmail: string;
  masterPasswordHash: string;
}

export function registerAdminOrganizationScenarios(
  context: AdminOrganizationScenarioContext,
): void {
  const request = context.request;
  const EMAIL = context.email;
  const MEMBER_EMAIL = context.memberEmail;
  const MASTER_PASSWORD_HASH = context.masterPasswordHash;
  test("validates backup settings before normalization", async () => {
    const response = await request("/api/admin/backup/settings", {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        destinations: [{ type: "local", destination: {} }],
      }),
    });
    assert.equal(response.status, 400);
  });

  test("keeps backup settings reads free of D1 writes", async () => {
    const existing = await context.database
      .prepare("SELECT value FROM config WHERE key = 'backup.settings.v1'")
      .first<{ value: string }>();
    await context.database
      .prepare("DELETE FROM config WHERE key = 'backup.settings.v1'")
      .run();
    try {
      const response = await request("/api/admin/backup/settings", {
        headers: { authorization: `Bearer ${context.accessToken}` },
      });
      assert.equal(response.status, 200);
      const settings = await response.json<{ destinations: unknown[] }>();
      assert.equal(settings.destinations.length, 1);
      assert.equal(
        await context.database
          .prepare("SELECT value FROM config WHERE key = 'backup.settings.v1'")
          .first(),
        null,
      );
    } finally {
      if (existing) {
        await context.database
          .prepare(
            "INSERT INTO config (key, value) VALUES ('backup.settings.v1', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
          )
          .bind(existing.value)
          .run();
      }
    }
  });

  test("does not overwrite backup settings while a data operation is running", async () => {
    const settingsResponse = await request("/api/admin/backup/settings", {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(settingsResponse.status, 200);
    const settings = await settingsResponse.json<unknown>();
    const before = await context.database
      .prepare("SELECT value FROM config WHERE key = 'backup.settings.v1'")
      .first<{ value: string }>();
    const lease = await acquireDataOperationLease(
      context.database,
      "backup.test",
    );
    assert.ok(lease);
    try {
      const response = await request("/api/admin/backup/settings", {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(settings),
      });
      assert.equal(response.status, 409);
      assert.match(await response.text(), /operation is running/i);
      const after = await context.database
        .prepare("SELECT value FROM config WHERE key = 'backup.settings.v1'")
        .first<{ value: string }>();
      assert.deepEqual(after, before);
    } finally {
      await releaseDataOperationLease(context.database, lease);
    }
  });

  test("enforces admin authorization through shared middleware", async () => {
    const response = await request("/api/admin/backup/settings", {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(response.status, 403);
  });

  test("stores email configuration encrypted and never returns the Resend key", async () => {
    const headers = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const withoutProvider = await request("/api/admin/email", {
      method: "PUT",
      headers,
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        enabled: false,
        provider: "auto",
        from: "",
        replyTo: null,
        privacyMode: "minimal",
        newDeviceVerification: true,
      }),
    });
    assert.equal(withoutProvider.status, 400);
    const saved = await request("/api/admin/email", {
      method: "PUT",
      headers,
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        enabled: true,
        provider: "resend",
        from: "Edgewarden <vault@example.test>",
        replyTo: "support@example.test",
        privacyMode: "minimal",
        newDeviceVerification: true,
        resendApiKey: "re_super_secret_test_key",
      }),
    });
    assert.equal(saved.status, 200, await saved.clone().text());
    const response = await saved.json<{
      resendApiKeyConfigured: boolean;
      activeProvider: string | null;
      newDeviceVerification: boolean;
    }>();
    assert.equal(response.resendApiKeyConfigured, true);
    assert.equal(response.activeProvider, "resend");
    assert.equal(response.newDeviceVerification, true);
    assert.doesNotMatch(JSON.stringify(response), /re_super_secret/);
    const stored = await context.database
      .prepare(
        "SELECT value FROM config WHERE key = 'system.email.settings.v1'",
      )
      .first<{ value: string }>();
    assert.ok(stored);
    assert.doesNotMatch(stored.value, /re_super_secret/);
    assert.doesNotMatch(stored.value, /newDeviceVerification/);

    const read = await request("/api/admin/email", {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(read.status, 200);
    const readBody = await read.json<{ newDeviceVerification: boolean }>();
    assert.equal(readBody.newDeviceVerification, true);
    assert.doesNotMatch(JSON.stringify(readBody), /re_super_secret/);
    await context.database
      .prepare("DELETE FROM config WHERE key = 'system.email.settings.v1'")
      .run();
  });

  test("tests saved email delivery independently of Worker overrides", async () => {
    const headers = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const bindings = context.bindings as CloudflareBindings & {
      EMAIL_FROM?: string;
    };
    const previousEmail = bindings.EMAIL;
    const previousFrom = bindings.EMAIL_FROM;
    const messages: EmailMessageBuilder[] = [];
    bindings.EMAIL = {
      async send(message) {
        if ("subject" in message) messages.push(message);
        return { messageId: "email-settings-test" };
      },
    };
    bindings.EMAIL_FROM = "worker@example.test";
    const testEmail = (storedOnly?: boolean) =>
      request("/api/admin/email/test", {
        method: "POST",
        headers,
        body: JSON.stringify({
          masterPasswordHash: MASTER_PASSWORD_HASH,
          storedOnly,
        }),
      });
    try {
      assert.equal((await testEmail(true)).status, 409);
      assert.equal(messages.length, 0);

      const saved = await request("/api/admin/email", {
        method: "PUT",
        headers,
        body: JSON.stringify({
          masterPasswordHash: MASTER_PASSWORD_HASH,
          enabled: true,
          provider: "cloudflare",
          from: "stored@example.test",
          replyTo: "reply@example.test",
          privacyMode: "minimal",
        }),
      });
      assert.equal(saved.status, 200, await saved.clone().text());
      assert.equal((await testEmail()).status, 200);
      assert.equal((await testEmail(true)).status, 200);
      assert.deepEqual(
        messages.map(({ from, to, replyTo }) => ({ from, to, replyTo })),
        [
          {
            from: "worker@example.test",
            to: EMAIL,
            replyTo: "reply@example.test",
          },
          {
            from: "stored@example.test",
            to: EMAIL,
            replyTo: "reply@example.test",
          },
        ],
      );
    } finally {
      bindings.EMAIL = previousEmail;
      bindings.EMAIL_FROM = previousFrom;
      await context.database
        .prepare("DELETE FROM config WHERE key = 'system.email.settings.v1'")
        .run();
    }
  });

  test("stores push relay credentials encrypted and never returns them", async () => {
    const headers = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const saved = await request("/api/admin/push-relay", {
      method: "PUT",
      headers,
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        region: "EU",
        installationId: "installation-secret-id",
        installationKey: "installation-super-secret-key",
      }),
    });
    assert.equal(saved.status, 200, await saved.clone().text());
    const response = await saved.json<{
      enabled: boolean;
      region: string;
      installationIdConfigured: boolean;
      installationKeyConfigured: boolean;
    }>();
    assert.equal(response.enabled, true);
    assert.equal(response.region, "EU");
    assert.equal(response.installationIdConfigured, true);
    assert.equal(response.installationKeyConfigured, true);
    assert.doesNotMatch(JSON.stringify(response), /super-secret|secret-id/);
    const stored = await context.database
      .prepare(
        "SELECT value FROM config WHERE key = 'system.push-relay.settings.v1'",
      )
      .first<{ value: string }>();
    assert.ok(stored);
    assert.doesNotMatch(stored.value, /super-secret|secret-id/);

    const read = await request("/api/admin/push-relay", {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(read.status, 200);
    assert.doesNotMatch(await read.text(), /super-secret|secret-id/);
    await context.database
      .prepare("DELETE FROM config WHERE key = 'system.push-relay.settings.v1'")
      .run();
  });

  test("uses the saved Push Relay region at runtime and can test saved credentials separately", async () => {
    const headers = {
      authorization: `Bearer ${context.accessToken}`,
      "content-type": "application/json",
    };
    const saved = await request("/api/admin/push-relay", {
      method: "PUT",
      headers,
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        region: "EU",
        installationId: "stored-installation",
        installationKey: "stored-key",
      }),
    });
    assert.equal(saved.status, 200, await saved.clone().text());
    const bindings: WorkerBindings = context.bindings;
    const {
      PUSH_REGION: previousRegion,
      PUSH_INSTALLATION_ID: previousId,
      PUSH_INSTALLATION_KEY: previousKey,
    } = bindings;
    bindings.PUSH_REGION = undefined;
    bindings.PUSH_INSTALLATION_ID = "worker-installation";
    bindings.PUSH_INSTALLATION_KEY = "worker-key";
    const identities: {
      host: string;
      id: string | null;
      key: string | null;
    }[] = [];
    const relayHosts: string[] = [];
    const fetcher = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = new URL(String(input));
        if (url.pathname === "/connect/token") {
          const form = new URLSearchParams(String(init?.body));
          identities.push({
            host: url.hostname,
            id: form.get("client_id"),
            key: form.get("client_secret"),
          });
          return Response.json({ access_token: "fixture-access-token" });
        }
        relayHosts.push(url.hostname);
        return new Response(null, { status: 200 });
      });
    const testConnection = (storedOnly?: boolean) =>
      request("/api/admin/push-relay/test", {
        method: "POST",
        headers,
        body: JSON.stringify({
          masterPasswordHash: MASTER_PASSWORD_HASH,
          storedOnly,
        }),
      });
    try {
      assert.equal(
        await publishPushLogout(bindings, "fixture-user", null, {
          cache: null,
        }),
        true,
      );
      bindings.PUSH_REGION = "US";
      assert.equal((await testConnection()).status, 200);
      assert.equal((await testConnection(true)).status, 200);
      assert.deepEqual(relayHosts, ["push.bitwarden.eu"]);
      assert.deepEqual(identities, [
        {
          host: "identity.bitwarden.eu",
          id: "installation.worker-installation",
          key: "worker-key",
        },
        {
          host: "identity.bitwarden.com",
          id: "installation.worker-installation",
          key: "worker-key",
        },
        {
          host: "identity.bitwarden.eu",
          id: "installation.stored-installation",
          key: "stored-key",
        },
      ]);
    } finally {
      fetcher.mockRestore();
      bindings.PUSH_REGION = previousRegion;
      bindings.PUSH_INSTALLATION_ID = previousId;
      bindings.PUSH_INSTALLATION_KEY = previousKey;
      await context.database
        .prepare(
          "DELETE FROM config WHERE key = 'system.push-relay.settings.v1'",
        )
        .run();
    }
  });

  test("manages users and one-time invites with admin password re-verification", async () => {
    const adminAuth = { authorization: `Bearer ${context.accessToken}` };
    const memberDenied = await request("/api/admin/users", {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(memberDenied.status, 403);

    const users = await request("/api/admin/users", { headers: adminAuth });
    assert.equal(users.status, 200, await users.clone().text());
    const userRows = (
      await users.json<{
        data: Array<{ id: string; email: string; status: string }>;
      }>()
    ).data;
    const member = userRows.find((user) => user.email === MEMBER_EMAIL);
    assert.ok(member);
    const pushRelayStatus = await request("/api/admin/push-relay", {
      headers: adminAuth,
    });
    assert.equal(
      pushRelayStatus.status,
      200,
      await pushRelayStatus.clone().text(),
    );
    assert.deepEqual(await pushRelayStatus.json(), {
      enabled: false,
      region: "US",
      installationIdConfigured: false,
      installationKeyConfigured: false,
      reason: "missing_credentials",
      environmentOverrides: [],
      object: "pushRelaySettings",
    });
    const v2UpgradeEndpoint = "/api/admin/v2-upgrade";
    const getV2FeatureFlag = async () => {
      const response = await request("/api/config");
      const config = await response.json<{
        featureStates: Record<string, boolean>;
      }>();
      return config.featureStates["force-upgrade-v2-encryption"];
    };
    const setV2AutoUpgrade = (
      enabled: boolean,
      masterPasswordHash: string,
      headers = adminAuth,
    ) =>
      request(v2UpgradeEndpoint, {
        method: "PUT",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify({ enabled, masterPasswordHash }),
      });
    assert.equal(await getV2FeatureFlag(), false);
    assert.equal((await setV2AutoUpgrade(true, "incorrect")).status, 400);
    assert.equal(
      (
        await setV2AutoUpgrade(true, MASTER_PASSWORD_HASH, {
          authorization: `Bearer ${context.memberAccessToken}`,
        })
      ).status,
      403,
    );
    assert.equal(await getV2FeatureFlag(), false);
    try {
      assert.equal(
        (await setV2AutoUpgrade(true, MASTER_PASSWORD_HASH)).status,
        200,
      );
      assert.equal(await getV2FeatureFlag(), true);
      const settings = await request(v2UpgradeEndpoint, { headers: adminAuth });
      assert.deepEqual(await settings.json(), { enabled: true });
    } finally {
      assert.equal(
        (await setV2AutoUpgrade(false, MASTER_PASSWORD_HASH)).status,
        200,
      );
    }
    assert.equal(await getV2FeatureFlag(), false);

    const wrongPassword = await request("/api/admin/invites", {
      method: "POST",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({ masterPasswordHash: "wrong", expiresInHours: 24 }),
    });
    assert.equal(wrongPassword.status, 400);

    const wrongPolicyPassword = await request("/api/admin/registration", {
      method: "PUT",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({
        masterPasswordHash: "wrong",
        signupsAllowed: false,
        invitationsAllowed: true,
      }),
    });
    assert.equal(wrongPolicyPassword.status, 400);
    const registrationPolicyBefore = await context.database
      .prepare("SELECT value FROM config WHERE key = 'registration.policy.v1'")
      .first<{ value: string }>();
    await context.database
      .prepare(
        `
				CREATE TRIGGER test_fail_atomic_registration_policy_audit
				BEFORE INSERT ON audit_logs
				WHEN NEW.action = 'admin.registration.settings'
				BEGIN
					SELECT RAISE(ABORT, 'simulated audit outage');
				END
			`,
      )
      .run();
    try {
      const failedPolicy = await request("/api/admin/registration", {
        method: "PUT",
        headers: { ...adminAuth, "content-type": "application/json" },
        body: JSON.stringify({
          masterPasswordHash: MASTER_PASSWORD_HASH,
          signupsAllowed: true,
          invitationsAllowed: false,
        }),
      });
      assert.equal(failedPolicy.status, 500);
      assert.deepEqual(
        await context.database
          .prepare(
            "SELECT value FROM config WHERE key = 'registration.policy.v1'",
          )
          .first<{ value: string }>(),
        registrationPolicyBefore,
      );
    } finally {
      await context.database
        .prepare(
          "DROP TRIGGER IF EXISTS test_fail_atomic_registration_policy_audit",
        )
        .run();
    }
    const savedPolicy = await request("/api/admin/registration", {
      method: "PUT",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        signupsAllowed: false,
        invitationsAllowed: true,
      }),
    });
    assert.equal(savedPolicy.status, 200, await savedPolicy.clone().text());
    assert.deepEqual(await savedPolicy.json(), {
      signupsAllowed: false,
      invitationsAllowed: true,
      object: "registrationPolicy",
    });

    const created = await request("/api/admin/invites", {
      method: "POST",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        email: "invited-api-test@example.com",
        expiresInHours: 24,
      }),
    });
    assert.equal(created.status, 201, await created.clone().text());
    const invite = await created.json<{
      code: string;
      email: string;
      status: string;
      inviteLink: string;
    }>();
    assert.equal(invite.status, "active");
    assert.equal(invite.email, "invited-api-test@example.com");
    const inviteUrl = new URL(invite.inviteLink);
    assert.equal(inviteUrl.pathname, "/register");
    assert.equal(inviteUrl.search, "");
    const inviteFragment = new URLSearchParams(inviteUrl.hash.slice(1));
    assert.equal(inviteFragment.get("invite"), invite.code);
    assert.equal(inviteFragment.get("email"), invite.email);
    const storedInvite = await context.database
      .prepare("SELECT code, code_encrypted FROM invites WHERE code = ?")
      .bind(await hashCredential(invite.code))
      .first<{ code: string; code_encrypted: string }>();
    assert.ok(storedInvite);
    assert.notEqual(storedInvite.code, invite.code);
    assert.doesNotMatch(storedInvite.code_encrypted, new RegExp(invite.code));

    await request("/api/admin/registration", {
      method: "PUT",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        signupsAllowed: false,
        invitationsAllowed: false,
      }),
    });
    const disabledInvite = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: "disabled-invite@example.com",
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "encrypted-key",
        kdf: 0,
        kdfIterations: 600_000,
        inviteCode: invite.code,
      }),
    });
    assert.equal(disabledInvite.status, 400);
    await request("/api/admin/registration", {
      method: "PUT",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        signupsAllowed: false,
        invitationsAllowed: true,
      }),
    });
    const invitedPayload = (email: string) => ({
      email,
      name: "Invited Test",
      masterPasswordHash: MASTER_PASSWORD_HASH,
      key: "encrypted-invited-key",
      kdf: 0,
      kdfIterations: 600_000,
      inviteCode: invite.code,
    });
    const wrongEmail = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(invitedPayload("invite-race@example.com")),
    });
    assert.equal(wrongEmail.status, 400);
    assert.equal(
      (await wrongEmail.json<{ message: string }>()).message,
      "Invite does not match this email address",
    );
    const competingRegistrations = await Promise.all([
      request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(invitedPayload("invited-api-test@example.com")),
      }),
      request("/api/edgewarden/accounts/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(invitedPayload("INVITED-API-TEST@EXAMPLE.COM")),
      }),
    ]);
    const competingStatuses = competingRegistrations.map(
      (response) => response.status,
    );
    assert.equal(
      competingStatuses.filter((status) => status === 204).length,
      1,
    );
    assert.ok(
      competingStatuses.every((status) => [204, 400, 409].includes(status)),
    );
    const invitedUser = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind("invited-api-test@example.com")
      .first<{ id: string }>();
    assert.ok(invitedUser);
    assert.deepEqual(
      await context.database
        .prepare("SELECT status, used_by FROM invites WHERE code = ?")
        .bind(await hashCredential(invite.code))
        .first<{ status: string; used_by: string | null }>(),
      { status: "used", used_by: invitedUser.id },
    );
    assert.equal(
      await context.database
        .prepare("SELECT COUNT(*) AS count FROM users WHERE email = ?")
        .bind("invited-api-test@example.com")
        .first<{ count: number }>()
        .then((row) => Number(row?.count ?? 0)),
      1,
    );

    const replayInvite = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: "invite-replay@example.com",
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "key",
        kdf: 0,
        kdfIterations: 600_000,
        inviteCode: invite.code,
      }),
    });
    assert.equal(replayInvite.status, 400);
    await request("/api/admin/registration", {
      method: "PUT",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({
        masterPasswordHash: MASTER_PASSWORD_HASH,
        signupsAllowed: true,
        invitationsAllowed: true,
      }),
    });

    const statusAuditCountBefore = await context.database
      .prepare(
        "SELECT COUNT(*) AS count FROM audit_logs WHERE action = 'admin.user.status' AND target_id = ?",
      )
      .bind(member.id)
      .first<{ count: number }>()
      .then((row) => Number(row?.count ?? 0));
    const banRequest = () =>
      request(`/api/admin/users/${member.id}/status`, {
        method: "PUT",
        headers: { ...adminAuth, "content-type": "application/json" },
        body: JSON.stringify({
          status: "banned",
          masterPasswordHash: MASTER_PASSWORD_HASH,
        }),
      });
    await context.database
      .prepare(
        `
				CREATE TRIGGER test_fail_atomic_admin_status_audit
				BEFORE INSERT ON audit_logs
				WHEN NEW.action = 'admin.user.status'
				BEGIN
					SELECT RAISE(ABORT, 'simulated audit outage');
				END
			`,
      )
      .run();
    try {
      const failedBan = await banRequest();
      assert.equal(failedBan.status, 500);
      assert.equal(
        await context.database
          .prepare("SELECT status FROM users WHERE id = ?")
          .bind(member.id)
          .first<{ status: string }>()
          .then((row) => row?.status),
        "active",
      );
      assert.equal(
        (
          await request("/api/accounts/profile", {
            headers: {
              authorization: `Bearer ${context.memberAccessToken}`,
            },
          })
        ).status,
        200,
      );
    } finally {
      await context.database
        .prepare("DROP TRIGGER IF EXISTS test_fail_atomic_admin_status_audit")
        .run();
    }
    const banned = await banRequest();
    assert.equal(banned.status, 200, await banned.clone().text());
    const duplicateBan = await banRequest();
    assert.equal(duplicateBan.status, 200, await duplicateBan.clone().text());
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action = 'admin.user.status' AND target_id = ?",
        )
        .bind(member.id)
        .first<{ count: number }>()
        .then((row) => Number(row?.count ?? 0)),
      statusAuditCountBefore + 1,
    );
    assert.equal(
      (
        await request("/api/accounts/profile", {
          headers: { authorization: `Bearer ${context.memberAccessToken}` },
        })
      ).status,
      401,
    );
    const restored = await request(`/api/admin/users/${member.id}/status`, {
      method: "PUT",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({
        status: "active",
        masterPasswordHash: MASTER_PASSWORD_HASH,
      }),
    });
    assert.equal(restored.status, 200, await restored.clone().text());
    const relogin = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: MEMBER_EMAIL,
        password: MASTER_PASSWORD_HASH,
        deviceIdentifier: "member-test-device-restored",
        deviceName: "Restored Member Device",
        deviceType: "0",
      }),
    });
    assert.equal(relogin.status, 200, await relogin.clone().text());
    context.memberAccessToken = (
      await relogin.json<{ access_token: string }>()
    ).access_token;

    const logs = await request("/api/admin/logs?category=admin&limit=20", {
      headers: adminAuth,
    });
    assert.equal(logs.status, 200, await logs.clone().text());
    const entries = (
      await logs.json<{
        data: Array<{ action: string; metadata: Record<string, unknown> }>;
      }>()
    ).data;
    assert.ok(entries.some((entry) => entry.action === "admin.invite.create"));
    assert.ok(entries.some((entry) => entry.action === "admin.user.status"));
    assert.ok(
      entries.every(
        (entry) =>
          !JSON.stringify(entry.metadata).match(
            /masterPasswordHash|test-secret|encrypted-/i,
          ),
      ),
    );

    const defaultSettings = await request("/api/admin/logs/settings", {
      headers: adminAuth,
    });
    assert.equal(defaultSettings.status, 200);
    assert.deepEqual(
      await defaultSettings
        .json<any>()
        .then((value) => [value.retentionDays, value.maxEntries]),
      [null, null],
    );
    assert.equal(
      (
        await request("/api/admin/logs", {
          method: "DELETE",
          headers: adminAuth,
        })
      ).status,
      404,
    );
    assert.equal(
      (
        await request("/api/admin/logs/settings", {
          headers: { authorization: `Bearer ${context.memberAccessToken}` },
        })
      ).status,
      403,
    );
    const updatedSettings = await request("/api/admin/logs/settings", {
      method: "PUT",
      headers: { ...adminAuth, "content-type": "application/json" },
      body: JSON.stringify({ retentionDays: null, maxEntries: 100 }),
    });
    assert.equal(
      updatedSettings.status,
      200,
      await updatedSettings.clone().text(),
    );
    assert.deepEqual(
      await updatedSettings
        .json<any>()
        .then((value) => [value.retentionDays, value.maxEntries]),
      [null, 100],
    );
  });

  test("resource middleware prevents cross-user cipher access", async () => {
    const response = await request(`/api/ciphers/${context.cipherId}`, {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(response.status, 404);
  });

  test("retains organization tombstones across scheduled maintenance", async () => {
    const owner = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(EMAIL)
      .first<{ id: string }>();
    assert.ok(owner);
    const orgId = crypto.randomUUID();
    const memberId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    await context.database.batch([
      context.database
        .prepare(
          "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
        )
        .bind(orgId, "encrypted-delete-org", timestamp, timestamp),
      context.database
        .prepare(
          "INSERT INTO org_members (id,org_id,user_id,email,key,role,status,access_all,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(
          memberId,
          orgId,
          owner.id,
          EMAIL,
          "encrypted-org-key",
          "owner",
          "confirmed",
          1,
          timestamp,
          timestamp,
        ),
    ]);
    const updateRevisionBefore = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(owner.id)
      .first<{ revision_date: number }>();
    assert.ok(updateRevisionBefore);
    const update = (index: number) =>
      request(`/api/organizations/${orgId}`, {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: `encrypted-org-update-${index}` }),
      });
    const updates = await raceUpdates("organizations", update);
    assert.equal(
      updates.filter((response) => response.status === 200).length,
      1,
    );
    assert.equal(
      updates.filter((response) => response.status === 409).length,
      7,
    );
    assert.equal(
      await context.database
        .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
        .bind(owner.id)
        .first<{ revision_date: number }>()
        .then((row) => row?.revision_date),
      updateRevisionBefore.revision_date + 1,
    );

    const revisionBefore = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(owner.id)
      .first<{ revision_date: number }>();
    assert.ok(revisionBefore);
    const remove = () =>
      request(`/api/organizations/${orgId}`, {
        method: "DELETE",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
      });
    const deleted = await Promise.all([remove(), remove()]);
    assert.ok(deleted.some((response) => response.status === 204));
    assert.ok(
      deleted.every((response) => [204, 404].includes(response.status)),
    );
    assert.equal(
      await context.database
        .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
        .bind(owner.id)
        .first<{ revision_date: number }>()
        .then((row) => row?.revision_date),
      revisionBefore.revision_date + 1,
    );
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action = 'organization.delete' AND target_id = ?",
        )
        .bind(orgId)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      1,
    );
    assert.ok(
      await context.database
        .prepare(
          "SELECT 1 FROM organizations WHERE id = ? AND deletion_requested_at IS NOT NULL",
        )
        .bind(orgId)
        .first(),
    );
    assert.equal(
      (
        await request(`/api/organizations/${orgId}`, {
          headers: { authorization: `Bearer ${context.accessToken}` },
        })
      ).status,
      404,
    );

    const { db } = await createDatabase(context.database);
    try {
      const result = await runMaintenance(db, context.bindings, timestamp + 1);
      assert.equal(result.purgedOrganizations, 0);
    } finally {
      await db.destroy();
    }
    assert.ok(
      await context.database
        .prepare("SELECT 1 FROM organizations WHERE id = ?")
        .bind(orgId)
        .first(),
    );
    assert.equal(
      await context.database
        .prepare(
          "SELECT 1 FROM audit_logs WHERE action = 'organization.purged' AND target_id = ?",
        )
        .bind(orgId)
        .first(),
      null,
    );
    // Test isolation: production maintenance never performs this physical delete.
    await context.database
      .prepare("DELETE FROM organizations WHERE id = ?")
      .bind(orgId)
      .run();
  });

  test("registers an invited organization member and grants access only after confirmation", async () => {
    const database = context.database;
    const owner = await database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(EMAIL)
      .first<{ id: string }>();
    assert.ok(owner);
    const orgId = crypto.randomUUID();
    const ownerMembership = crypto.randomUUID();
    const collectionId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    await database.batch([
      database
        .prepare(
          "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
        )
        .bind(orgId, "Family test", timestamp, timestamp),
      database
        .prepare(
          "INSERT INTO org_members (id,org_id,user_id,email,role,status,access_all,key,created_at,updated_at) VALUES (?,?,?,?,'owner','confirmed',1,?,?,?)",
        )
        .bind(
          ownerMembership,
          orgId,
          owner.id,
          EMAIL,
          "wrapped-owner-key",
          timestamp,
          timestamp,
        ),
      database
        .prepare(
          "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
        )
        .bind(
          collectionId,
          orgId,
          "encrypted-family-collection",
          timestamp,
          timestamp,
        ),
    ]);
    const { EMAIL: emailBinding } = context.bindings;
    const bindings = context.bindings as CloudflareBindings & {
      EMAIL_FROM?: string;
      EMAIL_PROVIDER?: string;
    };
    const { EMAIL_FROM, EMAIL_PROVIDER } = bindings;
    const delivered: EmailMessageBuilder[] = [];
    bindings.EMAIL = {
      async send(message) {
        if ("to" in message && "subject" in message) delivered.push(message);
        return { messageId: "test-organization-invitation" };
      },
    };
    bindings.EMAIL_FROM = "vault@example.com";
    bindings.EMAIL_PROVIDER = "cloudflare";
    const oldPolicy = await database
      .prepare("SELECT value FROM config WHERE key = 'registration.policy.v1'")
      .first<{ value: string }>();
    await database
      .prepare(
        "INSERT OR REPLACE INTO config (key,value) VALUES ('registration.policy.v1',?)",
      )
      .bind(JSON.stringify({ signupsAllowed: false, invitationsAllowed: true }))
      .run();
    const recipient = `family-invite-${crypto.randomUUID()}@example.com`;
    const api = `/api/organizations/${orgId}/users`;
    const membershipRequest = (
      path: string,
      method: string,
      body?: unknown,
      account = context.accessToken,
    ) =>
      request(`${api}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${account}`,
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    const json = (url: string, body: unknown, token = context.accessToken) =>
      request(url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(body),
      });
    try {
      const invited = await json(`${api}/invite`, {
        emails: [recipient.toUpperCase()],
        type: 4,
        permissions: {
          createNewCollections: false,
          editAnyCollection: false,
          deleteAnyCollection: false,
        },
        collections: [{ id: collectionId, readOnly: true }],
      });
      assert.equal(invited.status, 200, await invited.clone().text());
      assert.equal(delivered.length, 1);
      assert.equal(delivered[0]?.to, recipient);
      const link = delivered[0]?.text?.match(/https?:\/\/[^\s]+/)?.[0];
      assert.ok(link);
      const params = new URLSearchParams(new URL(link).hash.slice(1));
      const originalToken = params.get("invite");
      const memberId = params.get("organizationMember");
      assert.ok(originalToken && memberId);
      const stored = await database
        .prepare(
          "SELECT code FROM organization_invitations WHERE member_id = ?",
        )
        .bind(memberId)
        .first<{ code: string }>();
      assert.equal(stored?.code, await hashCredential(originalToken));
      const list = () =>
        request(api, {
          headers: { authorization: `Bearer ${context.accessToken}` },
        });
      const newMember = (
        await (
          await list()
        ).json<{
          data: { id: string; status: number; userId: string | null }[];
        }>()
      ).data.find((member) => member.id === memberId);
      assert.equal(newMember?.status, 0);
      assert.equal(newMember?.userId, null);
      const memberPath = `/${memberId}`;
      const memberStatus = async () =>
        (
          await (
            await membershipRequest(memberPath, "GET")
          ).json<{ status: number }>()
        ).status;
      assert.equal(
        (await membershipRequest(`${memberPath}/revoke`, "PUT")).status,
        204,
      );
      assert.equal(await memberStatus(), -1);
      assert.equal(
        (await membershipRequest(`${memberPath}/restore/vnext`, "PUT", {}))
          .status,
        204,
      );
      assert.equal(await memberStatus(), 0);
      assert.equal((await json(`${api}/${memberId}/reinvite`, {})).status, 409);
      await database
        .prepare(
          "UPDATE organization_invitations SET created_at = ? WHERE member_id = ?",
        )
        .bind(timestamp - 61, memberId)
        .run();
      const resent = await json(`${api}/reinvite`, { ids: [memberId] });
      assert.equal(resent.status, 200);
      assert.equal(
        (await resent.json<{ data: { error: string | null }[] }>()).data[0]
          ?.error,
        null,
      );
      assert.equal(delivered.length, 2);
      const replacementLink =
        delivered[1]?.text?.match(/https?:\/\/[^\s]+/)?.[0];
      assert.ok(replacementLink);
      const token = new URLSearchParams(
        new URL(replacementLink).hash.slice(1),
      ).get("invite");
      assert.ok(token);
      assert.notEqual(token, originalToken);

      const publicKey = "family-invite-public-key-registered-account";
      const register = (email: string, inviteCode?: string) =>
        json(
          "/api/edgewarden/accounts/register",
          {
            email,
            inviteCode,
            masterPasswordHash: MASTER_PASSWORD_HASH,
            key: "encrypted-vault-key",
            keys: { publicKey, encryptedPrivateKey: "encrypted-private-key" },
            kdf: 0,
            kdfIterations: 600_000,
          },
          "",
        );
      assert.equal((await register(recipient)).status, 403);
      assert.equal((await register(recipient, originalToken)).status, 400);
      assert.equal(
        (await register("wrong-family-email@example.com", token)).status,
        400,
      );
      const registered = await register(recipient, token);
      assert.equal(registered.status, 204, await registered.clone().text());
      const login = await request("/identity/connect/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "password",
          username: recipient,
          password: MASTER_PASSWORD_HASH,
        }),
      });
      assert.equal(login.status, 200);
      const { access_token: invitedAccount } = await login.json<{
        access_token: string;
      }>();
      const accept = (account: string) =>
        json(`${api}/${memberId}/accept`, { token }, account);
      assert.equal((await accept(context.memberAccessToken)).status, 404);
      const unauthenticatedPreview = await json(
        "/api/edgewarden/organization-invitations/preview",
        { memberId, token },
        context.memberAccessToken,
      );
      assert.equal(unauthenticatedPreview.status, 404);
      assert.equal(
        (
          await json(
            "/api/edgewarden/organization-invitations/preview",
            { memberId, token },
            invitedAccount,
          )
        ).status,
        200,
      );
      const accepted = await Promise.all([
        accept(invitedAccount),
        accept(invitedAccount),
      ]);
      assert.deepEqual(accepted.map(({ status }) => status).sort(), [200, 404]);
      assert.equal(delivered.length, 3);
      assert.equal(delivered[2]?.to, EMAIL);
      const collections = () =>
        request(`/api/organizations/${orgId}/collections`, {
          headers: { authorization: `Bearer ${invitedAccount}` },
        });
      assert.equal((await collections()).status, 404);
      assert.equal(
        (await membershipRequest(`${memberPath}/revoke`, "PUT")).status,
        204,
      );
      assert.equal(await memberStatus(), -1);
      assert.equal(
        (await membershipRequest(`${memberPath}/restore/vnext`, "PUT", {}))
          .status,
        204,
      );
      assert.equal(await memberStatus(), 1);
      assert.equal((await collections()).status, 404);
      const keys = await json(`${api}/public-keys`, { ids: [memberId] });
      assert.equal(keys.status, 200);
      assert.equal(
        (await keys.json<{ data: { key: string }[] }>()).data[0]?.key,
        publicKey,
      );
      const confirmation = await json(`${api}/${memberId}/confirm`, {
        key: "encrypted-organization-key-for-invitee",
        publicKey,
      });
      assert.equal(confirmation.status, 200, await confirmation.clone().text());
      assert.equal(delivered.length, 4);
      assert.equal(delivered[3]?.to, recipient);
      const collection = await collections();
      assert.equal(collection.status, 200, await collection.clone().text());
      assert.equal(
        (await collection.json<{ data: { id: string }[] }>()).data[0]?.id,
        collectionId,
      );
      const memberDirectory = await membershipRequest(
        "/mini-details",
        "GET",
        undefined,
        invitedAccount,
      );
      assert.equal(memberDirectory.status, 200);
      const mini = (
        await memberDirectory.json<{ data: Record<string, unknown>[] }>()
      ).data.find(({ id }) => id === memberId);
      assert.ok(mini);
      assert.deepEqual(Object.keys(mini).sort(), [
        "email",
        "id",
        "name",
        "object",
        "status",
        "type",
        "userId",
      ]);
      assert.equal(mini.status, 2);
      assert.equal(mini.type, 4);

      const managerPermissions = {
        createNewCollections: true,
        editAnyCollection: true,
        deleteAnyCollection: true,
      };
      const promotedManager = await membershipRequest(memberPath, "PUT", {
        type: 4,
        permissions: managerPermissions,
        collections: [],
        groups: [],
      });
      assert.equal(
        promotedManager.status,
        200,
        await promotedManager.clone().text(),
      );
      const details = async () =>
        (await membershipRequest(memberPath, "GET")).json<{
          type: number;
          accessAll: boolean;
          permissions: Record<string, boolean>;
          collections: Record<string, unknown>[];
        }>();
      const manager = await details();
      assert.equal(manager.type, 4);
      assert.equal(manager.accessAll, true);
      assert.ok(
        Object.keys(managerPermissions).every(
          (key) => manager.permissions[key],
        ),
      );
      const memberGrant = {
        id: collectionId,
        readOnly: true,
        hidePasswords: true,
        manage: false,
      };
      assert.equal(
        (await membershipRequest(memberPath, "PUT", { type: 1 })).status,
        200,
      );
      assert.equal(
        (
          await json(
            `${api}/invite`,
            {
              emails: ["unauthorized-owner@example.com"],
              type: 0,
            },
            invitedAccount,
          )
        ).status,
        403,
      );
      assert.equal(
        (
          await membershipRequest(memberPath, "PUT", {
            type: 2,
            collections: [memberGrant],
          })
        ).status,
        200,
      );
      assert.deepEqual((await details()).collections, [memberGrant]);
      assert.equal(
        (
          await membershipRequest(memberPath, "PUT", {
            type: 2,
            collections: [{ ...memberGrant, id: crypto.randomUUID() }],
          })
        ).status,
        404,
      );
      assert.deepEqual((await details()).collections, [memberGrant]);
      assert.equal(
        (await membershipRequest(`/${ownerMembership}`, "PUT", { type: 2 }))
          .status,
        400,
      );
      const absentId = crypto.randomUUID();
      const bulk = async (path: string, method: string) => {
        const response = await membershipRequest(path, method, {
          ids: [memberId, absentId],
        });
        assert.equal(response.status, 200, await response.clone().text());
        const { data } = await response.json<{
          data: { id: string; error: string }[];
        }>();
        assert.deepEqual(
          data.map(({ id, error }) => [id, error]),
          [
            [memberId, ""],
            [absentId, "Member not found"],
          ],
        );
      };
      await bulk("/revoke", "PUT");
      assert.equal(await memberStatus(), -1);
      assert.equal((await collections()).status, 404);
      await bulk("/restore", "PUT");
      assert.equal(await memberStatus(), 2);
      assert.equal((await collections()).status, 200);
      assert.equal(
        (await membershipRequest(memberPath, "PUT", { type: 0 })).status,
        200,
      );
      assert.equal(
        (await membershipRequest(`/${ownerMembership}`, "PUT", { type: 2 }))
          .status,
        200,
      );
      assert.equal(
        (
          await membershipRequest(
            `/${ownerMembership}`,
            "PUT",
            { type: 0 },
            invitedAccount,
          )
        ).status,
        200,
      );
      const competingRevocations = await Promise.all([
        membershipRequest(`${memberPath}/revoke`, "PUT"),
        membershipRequest(
          `/${ownerMembership}/revoke`,
          "PUT",
          undefined,
          invitedAccount,
        ),
      ]);
      assert.equal(
        competingRevocations.filter(({ status }) => status === 204).length,
        1,
      );
      const remaining = await database
        .prepare(
          "SELECT id FROM org_members WHERE org_id = ? AND role = 'owner' AND status = 'confirmed'",
        )
        .bind(orgId)
        .all<{ id: string }>();
      assert.equal(remaining.results.length, 1);
      const primaryRetainedAccess = remaining.results[0].id === ownerMembership;
      const restoredOwner = await membershipRequest(
        `/${primaryRetainedAccess ? memberId : ownerMembership}/restore/vnext`,
        "PUT",
        {},
        primaryRetainedAccess ? context.accessToken : invitedAccount,
      );
      assert.equal(restoredOwner.status, 204);
      assert.equal(
        (
          await membershipRequest(memberPath, "PUT", {
            type: 2,
            collections: [memberGrant],
          })
        ).status,
        200,
      );
      await bulk("", "DELETE");
      assert.equal((await membershipRequest(memberPath, "GET")).status, 404);
      assert.equal((await collections()).status, 404);
      assert.equal(
        (
          await request("/api/accounts/profile", {
            headers: { authorization: `Bearer ${invitedAccount}` },
          })
        ).status,
        200,
      );
      const ownerInvite = await json(`${api}/invite`, {
        emails: [recipient],
        type: 0,
      });
      assert.equal(ownerInvite.status, 200, await ownerInvite.clone().text());
      const ownerInviteLink = delivered
        .at(-1)
        ?.text?.match(/https?:\/\/[^\s]+/)?.[0];
      assert.ok(ownerInviteLink);
      const ownerInviteDetails = new URLSearchParams(
        new URL(ownerInviteLink).hash.slice(1),
      );
      const newMembershipId = ownerInviteDetails.get("organizationMember");
      const newInviteToken = ownerInviteDetails.get("invite");
      assert.ok(newMembershipId && newInviteToken);
      assert.equal(
        (
          await json(
            `${api}/${newMembershipId}/accept`,
            {
              token: newInviteToken,
            },
            invitedAccount,
          )
        ).status,
        200,
      );
      assert.equal((await collections()).status, 404);
      assert.equal(
        (
          await json(`${api}/${newMembershipId}/confirm`, {
            key: "encrypted-organization-key-for-new-owner",
            publicKey,
          })
        ).status,
        200,
      );
      const newOwner = await membershipRequest(`/${newMembershipId}`, "GET");
      assert.equal(newOwner.status, 200);
      const newOwnerDetails = await newOwner.json<{
        type: number;
        accessAll: boolean;
      }>();
      assert.equal(newOwnerDetails.type, 0);
      assert.equal(newOwnerDetails.accessAll, true);
      assert.equal((await collections()).status, 200);

      const unconfirmedOwner = "unconfirmed-owner@example.com";
      assert.equal(
        (await json(`${api}/invite`, { emails: [unconfirmedOwner], type: 0 }))
          .status,
        200,
      );
      const pending = await database
        .prepare("SELECT id FROM org_members WHERE email = ? AND org_id = ?")
        .bind(unconfirmedOwner, orgId)
        .first<{ id: string }>();
      assert.ok(pending);
      assert.equal(
        (await membershipRequest(`/${pending.id}`, "DELETE")).status,
        204,
      );
      const managerEmail = "collection-manager@example.com";
      const managerInvite = await json(`${api}/invite`, {
        emails: [managerEmail],
        type: 4,
        permissions: managerPermissions,
      });
      assert.equal(managerInvite.status, 200);
      const invitedManager = await database
        .prepare(
          "SELECT role, access_all FROM org_members WHERE email = ? AND org_id = ?",
        )
        .bind(managerEmail, orgId)
        .first();
      assert.deepEqual(invitedManager, { role: "manager", access_all: 1 });
    } finally {
      Object.assign(bindings, {
        EMAIL: emailBinding,
        EMAIL_FROM,
        EMAIL_PROVIDER,
      });
      await database
        .prepare("DELETE FROM organizations WHERE id = ?")
        .bind(orgId)
        .run();
      await database
        .prepare("DELETE FROM users WHERE email = ?")
        .bind(recipient)
        .run();
      if (oldPolicy)
        await database
          .prepare(
            "UPDATE config SET value = ? WHERE key = 'registration.policy.v1'",
          )
          .bind(oldPolicy.value)
          .run();
      else
        await database
          .prepare("DELETE FROM config WHERE key = 'registration.policy.v1'")
          .run();
    }
  });

  test("admits only one concurrent organization member invitation", async () => {
    const targetEmail = `concurrent-invite-${crypto.randomUUID()}@example.com`;
    const registered = await request("/api/edgewarden/accounts/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: targetEmail,
        name: "Concurrent Invite Target",
        masterPasswordHash: MASTER_PASSWORD_HASH,
        key: "encrypted-invite-target-key",
        kdf: 0,
        kdfIterations: 600_000,
      }),
    });
    assert.equal(registered.status, 204, await registered.clone().text());
    const owner = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(EMAIL)
      .first<{ id: string }>();
    const target = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(targetEmail)
      .first<{ id: string }>();
    assert.ok(owner?.id && target?.id);
    await context.database
      .prepare("UPDATE users SET public_key = ? WHERE id = ?")
      .bind("member-invitation-public-key", target.id)
      .run();
    const timestamp = Math.floor(Date.now() / 1000);
    const orgId = crypto.randomUUID();
    const ownerMemberId = crypto.randomUUID();
    const collectionId = crypto.randomUUID();
    await context.database.batch([
      context.database
        .prepare(
          "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
        )
        .bind(orgId, "Concurrent invitation org", timestamp, timestamp),
      context.database
        .prepare(
          "INSERT INTO org_members (id,org_id,user_id,email,role,status,access_all,key,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(
          ownerMemberId,
          orgId,
          owner.id,
          EMAIL,
          "owner",
          "confirmed",
          1,
          "owner-key",
          timestamp,
          timestamp,
        ),
      context.database
        .prepare(
          "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
        )
        .bind(
          collectionId,
          orgId,
          "invitation-collection",
          timestamp,
          timestamp,
        ),
    ]);
    const ownerRevision = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(owner.id)
      .first<{ revision_date: number }>();
    const targetRevision = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(target.id)
      .first<{ revision_date: number }>();
    assert.ok(ownerRevision && targetRevision);
    const invite = () =>
      request(`/api/edgewarden/organizations/${orgId}/members`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          email: targetEmail,
          role: "member",
          accessAll: false,
          key: "encrypted-member-key",
          collections: [
            {
              id: collectionId,
              readOnly: true,
              hidePasswords: false,
            },
          ],
        }),
      });
    // Cross a revision timestamp boundary deterministically. A successful write
    // uses MAX(previous + 1, now), so elapsed wall time is not an extra mutation.
    const invitationTime =
      Math.max(
        Math.floor(Date.now() / 1000),
        ownerRevision.revision_date,
        targetRevision.revision_date,
      ) + 2;
    const clock = vi.spyOn(Date, "now").mockReturnValue(invitationTime * 1000);
    try {
      const responses = await Promise.all([
        invite(),
        invite(),
        invite(),
        invite(),
      ]);
      assert.equal(
        responses.filter((response) => response.status === 201).length,
        1,
      );
      assert.equal(
        responses.filter((response) => response.status === 409).length,
        3,
      );
      assert.equal(
        await context.database
          .prepare(
            "SELECT COUNT(*) AS count FROM org_members WHERE org_id = ? AND email = ?",
          )
          .bind(orgId, targetEmail)
          .first<{ count: number }>()
          .then((row) => Number(row?.count)),
        1,
      );
      assert.equal(
        await context.database
          .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
          .bind(owner.id)
          .first<{ revision_date: number }>()
          .then((row) => row?.revision_date),
        invitationTime,
      );
      assert.equal(
        await context.database
          .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
          .bind(target.id)
          .first<{ revision_date: number }>()
          .then((row) => row?.revision_date),
        invitationTime,
      );
    } finally {
      clock.mockRestore();
      await context.database
        .prepare("DELETE FROM organizations WHERE id = ?")
        .bind(orgId)
        .run();
      await context.database
        .prepare("DELETE FROM users WHERE id = ?")
        .bind(target.id)
        .run();
    }
  });

  test("imports and exports a shared vault with collection permissions and atomic writes", async () => {
    const db = context.database;
    const findUser = (email: string) =>
      db
        .prepare("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .first<{ id: string }>();
    const owner = await findUser(EMAIL);
    const member = await findUser(MEMBER_EMAIL);
    assert.ok(owner && member);
    const orgId = crypto.randomUUID();
    const restrictedMembership = crypto.randomUUID();
    const existingCollection = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    const membership = (
      id: string,
      userId: string,
      email: string,
      accessAll: boolean,
    ) =>
      db
        .prepare(`INSERT INTO org_members
        (id,org_id,user_id,email,role,status,access_all,key,created_at,updated_at)
        VALUES (?,?,?,?,?,'confirmed',?,'encrypted-org-key',?,?)`)
        .bind(
          id,
          orgId,
          userId,
          email,
          accessAll ? "owner" : "member",
          Number(accessAll),
          timestamp,
          timestamp,
        );
    await db.batch([
      db
        .prepare(
          "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
        )
        .bind(orgId, "Transfer test", timestamp, timestamp),
      membership(crypto.randomUUID(), owner.id, EMAIL, true),
      membership(restrictedMembership, member.id, MEMBER_EMAIL, false),
      db
        .prepare(
          "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
        )
        .bind(
          existingCollection,
          orgId,
          "existing-encrypted-name",
          timestamp,
          timestamp,
        ),
      db
        .prepare(`INSERT INTO collection_members
        (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,1,0)`)
        .bind(existingCollection, restrictedMembership, orgId),
    ]);
    const importData = (data: unknown, token = context.accessToken) =>
      request(`/api/ciphers/import-organization?organizationId=${orgId}`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(data),
      });
    const exportData = (token = context.accessToken) =>
      request(`/api/organizations/${orgId}/export`, {
        headers: { authorization: `Bearer ${token}` },
      });
    const legacySourceId = crypto.randomUUID();
    const cipher = {
      type: 1,
      name: "encrypted-shared-item",
      key: "encrypted-item-key",
      organizationId: orgId,
      login: { password: "encrypted-password" },
    };
    const input = {
      collections: [
        { id: existingCollection, name: "ignored-name" },
        {
          id: legacySourceId,
          name: "encrypted-new-collection",
          externalId: "external-reference",
        },
      ],
      ciphers: [{ ...cipher, favorite: true }],
      folders: [{ id: null, name: "encrypted-personal-folder" }],
      folderRelationships: [{ key: 0, value: 0 }],
      collectionRelationships: [
        { key: 0, value: 0 },
        { key: 0, value: 1 },
        { key: 0, value: 1 },
      ],
    };
    const counts = () =>
      db
        .prepare(`SELECT
      (SELECT count(*) FROM ciphers WHERE org_id = ?) AS ciphers,
      (SELECT count(*) FROM collections WHERE org_id = ?) AS collections,
      (SELECT count(*) FROM folders WHERE user_id = ? AND name = 'encrypted-personal-folder') AS folders`)
        .bind(orgId, orgId, owner.id)
        .first();
    try {
      assert.equal((await exportData(context.memberAccessToken)).status, 404);
      assert.equal(
        (await importData(input, context.memberAccessToken)).status,
        403,
      );
      assert.equal(
        (
          await importData({
            ...input,
            collectionRelationships: [{ key: 0, value: 9 }],
          })
        ).status,
        400,
      );
      assert.equal(
        (
          await importData({
            ...input,
            ciphers: [{ ...cipher, organizationId: crypto.randomUUID() }],
          })
        ).status,
        400,
      );
      assert.deepEqual(await counts(), {
        ciphers: 0,
        collections: 1,
        folders: 0,
      });

      await db
        .prepare(`CREATE TRIGGER transfer_fixture_abort BEFORE INSERT ON cipher_collections
        WHEN NEW.org_id = '${orgId}' BEGIN SELECT RAISE(ABORT, 'transfer fixture failure'); END`)
        .run();
      try {
        assert.equal((await importData(input)).status, 500);
        assert.deepEqual(await counts(), {
          ciphers: 0,
          collections: 1,
          folders: 0,
        });
      } finally {
        await db.prepare("DROP TRIGGER IF EXISTS transfer_fixture_abort").run();
      }
      const imported = await importData(input);
      assert.equal(imported.status, 200, await imported.text());
      assert.deepEqual(await counts(), {
        ciphers: 1,
        collections: 2,
        folders: 1,
      });
      const exported = await exportData();
      assert.equal(exported.status, 200, await exported.clone().text());
      assert.equal(exported.headers.get("cache-control"), "private, no-store");
      const result = await exported.json<{
        object: string;
        collections: Array<{
          id: string;
          name: string;
          externalId: string | null;
        }>;
        ciphers: Array<{
          id: string;
          organizationId: string;
          folderId: string | null;
          name: string;
          key: string;
          login: { password: string };
          collectionIds: string[];
          favorite: boolean;
        }>;
      }>();
      const createdCollection = result.collections.find(
        ({ name }) => name === "encrypted-new-collection",
      );
      const [createdCipher] = result.ciphers;
      assert.equal(result.object, "organizationExport");
      assert.ok(createdCollection);
      assert.notEqual(createdCollection.id, legacySourceId);
      assert.equal(createdCollection.externalId, "external-reference");
      assert.equal(
        result.collections.find(({ id }) => id === existingCollection)?.name,
        "existing-encrypted-name",
      );
      assert.equal(createdCipher.organizationId, orgId);
      assert.equal(createdCipher.key, cipher.key);
      assert.equal(createdCipher.login.password, cipher.login.password);
      assert.equal(createdCipher.folderId, null);
      assert.equal(createdCipher.favorite, false);
      assert.deepEqual(
        new Set(createdCipher.collectionIds),
        new Set([existingCollection, createdCollection.id]),
      );
      const memberCipher = await request(`/api/ciphers/${createdCipher.id}`, {
        headers: { authorization: `Bearer ${context.memberAccessToken}` },
      });
      assert.equal(memberCipher.status, 200);
      assert.equal(
        (await memberCipher.json<{ folderId: string | null }>()).folderId,
        null,
      );
      const mine = await db
        .prepare(
          "SELECT folder_id, favorite FROM cipher_user_settings WHERE cipher_id = ? AND user_id = ?",
        )
        .bind(createdCipher.id, owner.id)
        .first<{ folder_id: string; favorite: number }>();
      assert.ok(mine?.folder_id);
      assert.equal(mine.favorite, 1);

      const restricted = {
        collections: input.collections.slice(0, 1),
        ciphers: [cipher],
        collectionRelationships: [{ key: 0, value: 0 }],
      };
      assert.equal(
        (await importData(restricted, context.memberAccessToken)).status,
        403,
      );
      await db
        .prepare(
          "UPDATE collection_members SET read_only = 0 WHERE org_member_id = ?",
        )
        .bind(restrictedMembership)
        .run();
      assert.equal(
        (await importData(restricted, context.memberAccessToken)).status,
        200,
      );
      assert.equal(
        (
          await importData(
            { ...restricted, collectionRelationships: [] },
            context.memberAccessToken,
          )
        ).status,
        403,
      );
      assert.equal((await exportData(context.memberAccessToken)).status, 404);
    } finally {
      await db.batch([
        db.prepare("DELETE FROM organizations WHERE id = ?").bind(orgId),
        db
          .prepare(
            "DELETE FROM folders WHERE user_id = ? AND name = 'encrypted-personal-folder'",
          )
          .bind(owner.id),
      ]);
    }
  });

  test("delivers shared item events only to users with collection access", async () => {
    const db = context.database;
    const findUser = (email: string) =>
      db
        .prepare("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .first<{ id: string }>();
    const owner = await findUser(EMAIL);
    const member = await findUser(MEMBER_EMAIL);
    assert.ok(owner && member);
    const orgId = crypto.randomUUID();
    const visible = crypto.randomUUID();
    const hidden = crypto.randomUUID();
    const unassigned = crypto.randomUUID();
    const unassignedEmail = `unassigned-${unassigned}@example.com`;
    const restrictedMembership = crypto.randomUUID();
    const ts = Math.floor(Date.now() / 1000);
    const membership = (
      id: string,
      userId: string,
      email: string,
      accessAll: boolean,
    ) =>
      db
        .prepare(`INSERT INTO org_members
        (id,org_id,user_id,email,role,status,access_all,key,created_at,updated_at)
        VALUES (?,?,?,?,?,'confirmed',?,'encrypted-org-key',?,?)`)
        .bind(
          id,
          orgId,
          userId,
          email,
          accessAll ? "owner" : "member",
          Number(accessAll),
          ts,
          ts,
        );
    await db.batch([
      db
        .prepare(`INSERT INTO users
        (id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
        VALUES (?,?,'synthetic-hash','encrypted-key',0,600000,'test-stamp',?,?)`)
        .bind(unassigned, unassignedEmail, ts, ts),
      db
        .prepare(
          "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
        )
        .bind(orgId, "Notification organization", ts, ts),
      membership(crypto.randomUUID(), owner.id, EMAIL, true),
      membership(restrictedMembership, member.id, MEMBER_EMAIL, false),
      membership(crypto.randomUUID(), unassigned, unassignedEmail, false),
      ...[visible, hidden].map((id) =>
        db
          .prepare(
            "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
          )
          .bind(id, orgId, "encrypted-collection-name", ts, ts),
      ),
      db
        .prepare(`INSERT INTO collection_members
        (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,1,0)`)
        .bind(visible, restrictedMembership, orgId),
    ]);
    const deliveries = new Map<string, RealtimeMessage>();
    const realtime = context.bindings.REALTIME;
    context.bindings.REALTIME = {
      getByName: (userId: string) => ({
        async fetch(_input: RequestInfo, init: RequestInit) {
          deliveries.set(userId, JSON.parse(String(init.body)));
          return new Response(null, { status: 204 });
        },
      }),
    } as unknown as CloudflareBindings["REALTIME"];
    const send = (
      path: string,
      method: string,
      payload?: unknown,
      token = context.accessToken,
    ) =>
      request(path, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: payload === undefined ? undefined : JSON.stringify(payload),
      });
    const ownerRevision = async () =>
      (await send("/api/accounts/revision-date", "GET")).json<number>();
    try {
      const create = await send("/api/ciphers/create", "POST", {
        cipher: { type: 2, name: "encrypted-note", organizationId: orgId },
        collectionIds: [visible, hidden],
      });
      assert.equal(create.status, 200, await create.clone().text());
      const cipher = await create.json<{ id: string; revisionDate: string }>();
      const path = `/api/ciphers/${cipher.id}`;
      const received = (
        userId: string,
        operation: VaultResourceMessage["operation"],
        ids: string[],
      ) => {
        const message = deliveries.get(userId);
        assert.ok(message?.type === "vault-resource");
        assert.equal(message.id, cipher.id);
        assert.equal(message.organizationId, orgId);
        assert.equal(message.operation, operation);
        assert.deepEqual(message.collectionIds?.sort(), ids.sort());
        assert.equal(message.userId, userId);
        return message;
      };
      assert.equal(
        received(owner.id, "create", [visible, hidden]).resourceRevisionDate,
        cipher.revisionDate,
      );
      received(member.id, "create", [visible]);
      assert.equal(deliveries.size, 2);

      deliveries.clear();
      const previousRevision = await ownerRevision();
      const replay = await send(`${path}/collections_v2`, "PUT", {
        collectionIds: [hidden, visible],
      });
      assert.equal(replay.status, 200);
      assert.equal(
        (await replay.json<{ cipher: { revisionDate: string } }>()).cipher
          .revisionDate,
        cipher.revisionDate,
      );
      assert.equal(await ownerRevision(), previousRevision);
      assert.equal(deliveries.size, 0);
      assert.equal(
        (
          await send(
            `${path}/partial`,
            "PUT",
            { favorite: true },
            context.memberAccessToken,
          )
        ).status,
        200,
      );
      received(member.id, "update", [visible]);
      assert.equal(deliveries.size, 1);
      assert.equal(await ownerRevision(), previousRevision);

      for (const action of ["archive", "unarchive"]) {
        deliveries.clear();
        assert.equal((await send(`${path}/${action}`, "PUT")).status, 200);
        received(owner.id, "update", [visible, hidden]);
        assert.equal(deliveries.size, 1);
      }

      deliveries.clear();
      assert.equal(
        (
          await send(`${path}/collections_v2`, "PUT", {
            collectionIds: [hidden],
          })
        ).status,
        200,
      );
      received(owner.id, "update", [hidden]);
      const refresh = deliveries.get(member.id);
      assert.equal(refresh?.type, "vault-revision");
      assert.equal(refresh && "id" in refresh, false);
      assert.equal(deliveries.size, 2);
      assert.equal(
        (await send(path, "GET", undefined, context.memberAccessToken)).status,
        404,
      );

      deliveries.clear();
      const latestRevision = await ownerRevision();
      const stale = await send(path, "PUT", {
        type: 2,
        name: "stale-note",
        organizationId: orgId,
        lastKnownRevisionDate: cipher.revisionDate,
      });
      assert.equal(stale.status, 409);
      assert.equal(await ownerRevision(), latestRevision);
      assert.equal(deliveries.size, 1);
      const retry = deliveries.get(owner.id);
      assert.ok(retry?.type === "vault-resource");
      assert.equal(retry.id, cipher.id);
      assert.equal(retry.contextId, null);
      const current = await (await send(path, "GET")).json<{
        name: string;
        revisionDate: string;
      }>();
      assert.equal(current.name, "encrypted-note");
      assert.equal(retry.resourceRevisionDate, current.revisionDate);

      deliveries.clear();
      assert.equal(
        (
          await send(`${path}/collections`, "PUT", {
            collectionIds: [visible, hidden],
          })
        ).status,
        200,
      );
      received(member.id, "update", [visible]);
      assert.equal(
        (await send(path, "GET", undefined, context.memberAccessToken)).status,
        200,
      );

      deliveries.clear();
      const attachmentRequest = {
        adminRequest: true,
        fileName: "encrypted-filename",
        key: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        fileSize: "3",
      };
      const staged = await send(
        `${path}/attachment/v2`,
        "POST",
        attachmentRequest,
      );
      assert.equal(staged.status, 200, await staged.clone().text());
      const metadata = await staged.json<{
        attachmentId: string;
        url: string;
        cipherResponse: unknown;
        cipherMiniResponse: {
          id: string;
          object: string;
          attachments: { id: string }[];
        };
      }>();
      assert.equal(metadata.cipherResponse, null);
      assert.equal(metadata.cipherMiniResponse.id, cipher.id);
      assert.equal(metadata.cipherMiniResponse.object, "cipherMini");
      assert.ok(
        metadata.cipherMiniResponse.attachments.some(
          ({ id }) => id === metadata.attachmentId,
        ),
      );
      const uploadUrl = new URL(metadata.url);
      const attachmentPath = `${path}/attachment/${metadata.attachmentId}`;
      assert.equal(deliveries.size, 0);
      const upload = () =>
        request(`${uploadUrl.pathname}${uploadUrl.search}`, {
          method: "PUT",
          headers: {
            "content-type": "application/octet-stream",
            "content-length": "3",
          },
          body: new Uint8Array([1, 2, 3]),
        });
      const uploadFromClient = () => {
        const form = new FormData();
        form.set(
          "data",
          new File([new Uint8Array([1, 2, 3])], "attachment.bin"),
        );
        return request(attachmentPath, {
          method: "POST",
          headers: { authorization: `Bearer ${context.accessToken}` },
          body: form,
        });
      };
      assert.equal((await send(`${attachmentPath}/renew`, "GET")).status, 200);
      const setOwnerRole = (role: string) =>
        db
          .prepare(
            "UPDATE org_members SET role = ? WHERE org_id = ? AND user_id = ?",
          )
          .bind(role, orgId, owner.id)
          .run();
      await setOwnerRole("member");
      try {
        assert.equal(
          (await send(`${path}/attachment/v2`, "POST", attachmentRequest))
            .status,
          404,
        );
        assert.equal(
          (await send(`${attachmentPath}/renew`, "GET")).status,
          404,
        );
        assert.equal((await upload()).status, 404);
        assert.equal((await uploadFromClient()).status, 404);
        assert.equal(deliveries.size, 0);
      } finally {
        await setOwnerRole("owner");
      }
      assert.equal((await uploadFromClient()).status, 201);
      received(member.id, "update", [visible]);
      assert.equal(deliveries.size, 2);
      deliveries.clear();
      assert.equal((await upload()).status, 201);
      assert.equal(deliveries.size, 0);
      const abortable = await send(
        `${path}/attachment/v2`,
        "POST",
        attachmentRequest,
      );
      assert.equal(abortable.status, 200, await abortable.clone().text());
      const aborted = await abortable.json<{ attachmentId: string }>();
      const abortedPath = `${path}/attachment/${aborted.attachmentId}`;
      assert.equal((await send(`${abortedPath}/admin`, "DELETE")).status, 200);
      assert.equal((await send(`${abortedPath}/renew`, "GET")).status, 404);

      const readAsMember = () =>
        send(attachmentPath, "GET", undefined, context.memberAccessToken);
      const memberAttachment = await readAsMember();
      assert.equal(memberAttachment.status, 200);
      const downloadUrl = new URL(
        (await memberAttachment.json<{ url: string }>()).url,
      );
      const download = () =>
        request(`${downloadUrl.pathname}${downloadUrl.search}`);
      const originalDownload = await download();
      assert.equal(originalDownload.status, 200);
      assert.deepEqual(
        new Uint8Array(await originalDownload.arrayBuffer()),
        new Uint8Array([1, 2, 3]),
      );
      const assignCollections = (collectionIds: string[]) =>
        send(`${path}/collections_v2`, "PUT", { collectionIds });
      assert.equal((await assignCollections([hidden])).status, 200);
      assert.equal((await readAsMember()).status, 404);
      assert.equal((await download()).status, 404);
      assert.equal((await assignCollections([visible, hidden])).status, 200);
      deliveries.clear();

      assert.equal(
        (
          await send("/api/ciphers/bulk-collections", "POST", {
            organizationId: orgId,
            cipherIds: [cipher.id],
            collectionIds: [hidden],
            removeCollections: false,
          })
        ).status,
        200,
      );
      assert.equal(deliveries.size, 0);

      // A mixed batch should advance only the item that gains a collection.
      const second = await send("/api/ciphers/create", "POST", {
        cipher: { type: 2, name: "second-note", organizationId: orgId },
        collectionIds: [visible],
      });
      const other = await second.json<{ id: string; revisionDate: string }>();
      const revision = async (url: string) =>
        (await (await send(url, "GET")).json<{ revisionDate: string }>())
          .revisionDate;
      const before = await revision(path);
      deliveries.clear();
      assert.equal(
        (
          await send("/api/ciphers/bulk-collections", "POST", {
            organizationId: orgId,
            cipherIds: [cipher.id, other.id],
            collectionIds: [hidden],
            removeCollections: false,
          })
        ).status,
        200,
      );
      assert.equal(await revision(path), before);
      assert.notEqual(
        await revision(`/api/ciphers/${other.id}`),
        other.revisionDate,
      );
      assert.equal(deliveries.size, 3);
      assert.ok(
        [...deliveries.values()].every(
          (message) => message.type === "vault-revision",
        ),
      );

      deliveries.clear();
      assert.equal((await send(`${path}/delete`, "PUT")).status, 200);
      assert.equal(received(member.id, "update", [visible]).action, "upsert");
      const trash = await send(
        path,
        "GET",
        undefined,
        context.memberAccessToken,
      );
      assert.ok(
        (await trash.json<{ deletedDate: string | null }>()).deletedDate,
      );
      assert.equal(deliveries.size, 2);

      deliveries.clear();
      assert.equal((await send(path, "DELETE")).status, 200);
      assert.equal(
        received(owner.id, "delete", [visible, hidden]).action,
        "delete",
      );
      assert.equal(received(member.id, "delete", [visible]).action, "delete");
      assert.equal(deliveries.size, 2);
      assert.equal(
        (await send(path, "GET", undefined, context.memberAccessToken)).status,
        404,
      );
    } finally {
      context.bindings.REALTIME = realtime;
      await db.batch([
        db.prepare("DELETE FROM organizations WHERE id = ?").bind(orgId),
        db.prepare("DELETE FROM users WHERE id = ?").bind(unassigned),
      ]);
    }
  });

  // This end-to-end scenario performs many sequential requests and awaits their
  // background work; allow headroom on shared CI runners without relaxing assertions.
  test("enforces organization collection visibility and read-only writes", async () => {
    const owner = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(EMAIL)
      .first<{ id: string }>();
    const restrictedUser = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(MEMBER_EMAIL)
      .first<{ id: string }>();
    assert.ok(owner?.id && restrictedUser?.id);
    await context.database
      .prepare("UPDATE users SET public_key = ? WHERE id = ?")
      .bind("member-public-key", restrictedUser.id)
      .run();
    const timestamp = Math.floor(Date.now() / 1000);
    const orgId = crypto.randomUUID();
    const ownerMemberId = crypto.randomUUID();
    const restrictedMemberId = crypto.randomUUID();
    const collectionId = crypto.randomUUID();
    const otherOrgId = crypto.randomUUID();
    const otherCollectionId = crypto.randomUUID();
    await context.database.batch([
      context.database
        .prepare(
          "INSERT INTO organizations (id,name,public_key,private_key,created_at,updated_at) VALUES (?,?,?,?,?,?)",
        )
        .bind(
          orgId,
          "Test organization",
          "public",
          "private",
          timestamp,
          timestamp,
        ),
      context.database
        .prepare(
          "INSERT INTO org_members (id,org_id,user_id,email,role,status,access_all,key,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(
          ownerMemberId,
          orgId,
          owner.id,
          EMAIL,
          "owner",
          "confirmed",
          1,
          "owner-key",
          timestamp,
          timestamp,
        ),
      context.database
        .prepare(
          "INSERT INTO org_members (id,org_id,user_id,email,role,status,access_all,key,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(
          restrictedMemberId,
          orgId,
          restrictedUser.id,
          MEMBER_EMAIL,
          "member",
          "confirmed",
          0,
          "member-key",
          timestamp,
          timestamp,
        ),
      context.database
        .prepare(
          "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
        )
        .bind(
          collectionId,
          orgId,
          "encrypted-collection",
          timestamp,
          timestamp,
        ),
      context.database
        .prepare(
          "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,1,0)",
        )
        .bind(collectionId, restrictedMemberId, orgId),
      context.database
        .prepare(
          "INSERT INTO organizations (id,name,created_at,updated_at) VALUES (?,?,?,?)",
        )
        .bind(otherOrgId, "Other organization", timestamp, timestamp),
      context.database
        .prepare(
          "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
        )
        .bind(
          otherCollectionId,
          otherOrgId,
          "other-organization-collection",
          timestamp,
          timestamp,
        ),
    ]);
    const accountOrganizations = await request("/api/accounts/organizations", {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(
      accountOrganizations.status,
      200,
      await accountOrganizations.clone().text(),
    );
    assert.ok(
      (
        await accountOrganizations.json<{ data: Array<{ id: string }> }>()
      ).data.some((organization) => organization.id === orgId),
    );
    assert.deepEqual(
      await request(`/api/organizations/${orgId}/public-key`, {
        headers: { authorization: `Bearer ${context.accessToken}` },
      }).then((response) => response.json()),
      {
        publicKey: "public",
        privateKey: null,
        object: "organizationPublicKey",
      },
    );
    assert.deepEqual(
      await request(`/api/users/${restrictedUser.id}/public-key`, {
        headers: { authorization: `Bearer ${context.accessToken}` },
      }).then((response) => response.json()),
      {
        userId: restrictedUser.id,
        publicKey: "member-public-key",
        object: "userKey",
      },
    );
    assert.deepEqual(
      await request(`/api/users/${restrictedUser.id}/keys`, {
        headers: { authorization: `Bearer ${context.accessToken}` },
      }).then((response) => response.json()),
      {
        object: "publicKeys",
        publicKey: "member-public-key",
        signedPublicKey: null,
        verifyingKey: null,
      },
    );
    const restrictedCollections = await request("/api/collections", {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(
      restrictedCollections.status,
      200,
      await restrictedCollections.clone().text(),
    );
    assert.deepEqual(
      (
        await restrictedCollections.json<{
          data: Array<{ id: string; readOnly: boolean }>;
        }>()
      ).data.map((collection) => [collection.id, collection.readOnly]),
      [[collectionId, true]],
    );
    const ownerCollections = await request("/api/collections", {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.deepEqual(
      (
        await ownerCollections.json<{
          data: Array<{ id: string; readOnly: boolean }>;
        }>()
      ).data.map((collection) => [collection.id, collection.readOnly]),
      [[collectionId, false]],
    );
    const collectionApi = (
      path: string,
      method = "GET",
      data?: unknown,
      token = context.accessToken,
    ) =>
      request(`/api/organizations/${orgId}/collections${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(data ? { "content-type": "application/json" } : {}),
        },
        body: data === undefined ? undefined : JSON.stringify(data),
      });
    const grant = {
      id: restrictedMemberId,
      readOnly: true,
      hidePasswords: true,
      manage: false,
    };
    const createdCollection = await collectionApi("", "POST", {
      name: "encrypted-managed-collection",
      externalId: "compat-collection",
      groups: [],
      users: [grant],
    });
    assert.equal(
      createdCollection.status,
      201,
      await createdCollection.clone().text(),
    );
    const createdCollectionDetails = await createdCollection.json<{
      id: string;
      externalId: string;
      object: string;
      users: unknown[];
    }>();
    const managedPath = `/${createdCollectionDetails.id}`;
    assert.equal(createdCollectionDetails.object, "collectionAccessDetails");
    assert.equal(createdCollectionDetails.externalId, "compat-collection");
    assert.deepEqual(createdCollectionDetails.users, [grant]);
    assert.deepEqual(
      await (await collectionApi(`${managedPath}/users`)).json(),
      [grant],
    );
    assert.deepEqual(
      await (await collectionApi(`${managedPath}/details`)).json(),
      createdCollectionDetails,
    );
    const detailedList = await collectionApi("/details");
    assert.equal(detailedList.status, 200);
    assert.ok(
      (await detailedList.json<{ data: { id: string }[] }>()).data.some(
        ({ id }) => id === createdCollectionDetails.id,
      ),
    );
    assert.equal(
      (
        await collectionApi(
          managedPath,
          "GET",
          undefined,
          context.memberAccessToken,
        )
      ).status,
      200,
    );
    assert.equal(
      (
        await collectionApi(
          `${managedPath}/details`,
          "GET",
          undefined,
          context.memberAccessToken,
        )
      ).status,
      404,
    );
    assert.equal(
      (await collectionApi(`/${otherCollectionId}/details`)).status,
      404,
    );
    const restrictedDetails = await collectionApi(
      "/details",
      "GET",
      undefined,
      context.memberAccessToken,
    );
    assert.equal(restrictedDetails.status, 200);
    assert.deepEqual(
      (await restrictedDetails.json<{ data: unknown[] }>()).data,
      [],
    );

    const invalidGrants = await collectionApi(managedPath, "PUT", {
      name: "should-not-be-written",
      users: [{ ...grant, id: crypto.randomUUID() }],
    });
    assert.equal(invalidGrants.status, 404);
    const changedGrant = { ...grant, readOnly: false };
    const changedCollection = await collectionApi(managedPath, "PUT", {
      users: [changedGrant],
      externalId: null,
    });
    assert.equal(
      changedCollection.status,
      200,
      await changedCollection.clone().text(),
    );
    assert.deepEqual(
      await (await collectionApi(`${managedPath}/users`)).json(),
      [changedGrant],
    );
    const renamedCollection = await collectionApi(managedPath, "PUT", {
      name: "encrypted-renamed-managed-collection",
    });
    assert.equal(renamedCollection.status, 200);
    assert.deepEqual(
      await (await collectionApi(`${managedPath}/users`)).json(),
      [changedGrant],
    );
    assert.equal(
      (await collectionApi(managedPath, "PUT", { users: [] })).status,
      200,
    );
    assert.equal(
      (
        await collectionApi(
          managedPath,
          "GET",
          undefined,
          context.memberAccessToken,
        )
      ).status,
      404,
    );
    const secondManaged = await collectionApi("", "POST", {
      name: "second-encrypted-managed-collection",
    });
    assert.equal(secondManaged.status, 201, await secondManaged.clone().text());
    const { id: secondManagedId } = await secondManaged.json<{ id: string }>();
    const ownerGrant = {
      id: ownerMemberId,
      readOnly: false,
      hidePasswords: false,
      manage: true,
    };
    const savedOwnerGrant = await collectionApi(managedPath, "PUT", {
      users: [ownerGrant],
    });
    assert.equal(
      savedOwnerGrant.status,
      200,
      await savedOwnerGrant.clone().text(),
    );
    await context.database
      .prepare("UPDATE org_members SET role = 'admin' WHERE id = ?")
      .bind(restrictedMemberId)
      .run();
    try {
      const escalation = await collectionApi(
        managedPath,
        "PUT",
        { users: [ownerGrant, changedGrant] },
        context.memberAccessToken,
      );
      assert.equal(escalation.status, 403);
    } finally {
      await context.database
        .prepare("UPDATE org_members SET role = 'member' WHERE id = ?")
        .bind(restrictedMemberId)
        .run();
    }
    const bulkAssign = (collectionIds: string[], users: unknown[]) =>
      collectionApi("/bulk-access", "POST", {
        collectionIds,
        users,
        groups: [],
      });
    assert.equal(
      (
        await bulkAssign(
          [createdCollectionDetails.id, otherCollectionId],
          [grant],
        )
      ).status,
      404,
    );
    assert.deepEqual(
      await (await collectionApi(`${managedPath}/users`)).json(),
      [ownerGrant],
    );
    const managedIds = [createdCollectionDetails.id, secondManagedId];
    assert.equal((await bulkAssign(managedIds, [grant])).status, 200);
    assert.equal((await bulkAssign(managedIds, [changedGrant])).status, 200);
    const firstGrants = await (
      await collectionApi(`${managedPath}/users`)
    ).json<(typeof grant)[]>();
    assert.deepEqual(
      firstGrants.sort((left, right) => left.id.localeCompare(right.id)),
      [ownerGrant, changedGrant].sort((left, right) =>
        left.id.localeCompare(right.id),
      ),
    );
    assert.deepEqual(
      await (await collectionApi(`/${secondManagedId}/users`)).json(),
      [changedGrant],
    );

    const sharedByBoth = await request("/api/ciphers", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        type: 1,
        name: "encrypted-collection-delete-guard",
        organizationId: orgId,
        collectionIds: managedIds,
      }),
    });
    assert.equal(sharedByBoth.status, 200, await sharedByBoth.clone().text());
    const { id: sharedByBothId } = await sharedByBoth.json<{ id: string }>();
    const bulkDelete = (ids: string[]) => collectionApi("", "DELETE", { ids });
    assert.equal(
      (await bulkDelete([createdCollectionDetails.id, otherCollectionId]))
        .status,
      404,
    );
    assert.equal((await bulkDelete(managedIds)).status, 409);
    for (const id of managedIds)
      assert.equal((await collectionApi(`/${id}`)).status, 200);
    assert.equal(
      (
        await request(`/api/ciphers/${sharedByBothId}`, {
          method: "DELETE",
          headers: { authorization: `Bearer ${context.accessToken}` },
        })
      ).status,
      200,
    );
    assert.equal((await bulkDelete(managedIds)).status, 204);
    for (const id of managedIds)
      assert.equal((await collectionApi(`/${id}`)).status, 404);
    assert.equal(
      (
        await request(`/api/organizations/${orgId}`, {
          method: "PUT",
          headers: {
            authorization: `Bearer ${context.accessToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ name: "Renamed organization" }),
        })
      ).status,
      200,
    );

    const payload = {
      type: 1,
      name: "encrypted-name",
      notes: null,
      favorite: false,
      folderId: null,
      organizationId: orgId,
      collectionIds: [collectionId],
      key: "encrypted-item-key",
      login: { username: "encrypted-user", password: "encrypted-password" },
    };
    const personalCipherResponse = await request("/api/ciphers", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        ...payload,
        organizationId: null,
        collectionIds: [],
      }),
    });
    assert.equal(personalCipherResponse.status, 200);
    const personalCipher = await personalCipherResponse.json<{ id: string }>();
    const partialResponse = await request(
      `/api/ciphers/${personalCipher.id}/partial`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ folderId: null, favorite: true }),
      },
    );
    assert.equal(
      partialResponse.status,
      200,
      await partialResponse.clone().text(),
    );
    const partialCipher = await partialResponse.json<{
      favorite: boolean;
      revisionDate: string;
    }>();
    assert.equal(partialCipher.favorite, true);
    const sharedCipherResponse = await request(
      `/api/ciphers/${personalCipher.id}/share`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          // Android uses PascalCase for the wrapper. iOS uses the same numeric
          // Date representation exercised here for lastKnownRevisionDate.
          Cipher: {
            ...payload,
            organizationId: undefined,
            organizationID: orgId,
            lastKnownRevisionDate:
              Date.parse(partialCipher.revisionDate) / 1_000 - 978_307_200,
          },
          CollectionIds: payload.collectionIds,
        }),
      },
    );
    assert.equal(
      sharedCipherResponse.status,
      200,
      await sharedCipherResponse.clone().text(),
    );
    assert.deepEqual(
      await context.database
        .prepare("SELECT user_id, org_id FROM ciphers WHERE id = ?")
        .bind(personalCipher.id)
        .first(),
      { user_id: null, org_id: orgId },
    );
    const readOnlyMemberPartial = await request(
      `/api/ciphers/${personalCipher.id}/partial`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.memberAccessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ folderId: null, favorite: true }),
      },
    );
    assert.equal(
      readOnlyMemberPartial.status,
      200,
      await readOnlyMemberPartial.clone().text(),
    );
    const clearCollections = await request(
      `/api/ciphers/${personalCipher.id}/collections_v2`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ CollectionIds: [] }),
      },
    );
    assert.equal(
      clearCollections.status,
      200,
      await clearCollections.clone().text(),
    );
    assert.deepEqual(
      (
        await clearCollections.json<{
          unavailable: boolean;
          cipher: { collectionIds: string[] };
        }>()
      ).cipher.collectionIds,
      [],
    );
    assert.equal(
      (
        await request(`/api/ciphers/${personalCipher.id}/collections`, {
          method: "PUT",
          headers: {
            authorization: `Bearer ${context.accessToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ collectionIds: [collectionId] }),
        })
      ).status,
      200,
    );
    const crossOrganizationWrite = await request("/api/ciphers", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        ...payload,
        name: "cross-organization-cipher",
        collectionIds: [otherCollectionId],
      }),
    });
    assert.equal(crossOrganizationWrite.status, 404);
    const created = await request("/api/ciphers/create", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        Cipher: payload,
        CollectionIds: payload.collectionIds,
      }),
    });
    assert.equal(created.status, 200, await created.clone().text());
    const cipher = await created.json<{
      id: string;
      organizationId: string;
      collectionIds: string[];
    }>();
    assert.equal(cipher.organizationId, orgId);
    assert.deepEqual(cipher.collectionIds, [collectionId]);
    assert.equal(
      (
        await request("/api/ciphers/bulk-collections", {
          method: "POST",
          headers: {
            authorization: `Bearer ${context.accessToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            organizationId: orgId,
            cipherIds: [cipher.id],
            collectionIds: [collectionId],
            removeCollections: true,
          }),
        })
      ).status,
      200,
    );
    const bulkShareInputs: Array<Record<string, unknown> & { id: string }> = [];
    for (const name of ["bulk-share-one", "bulk-share-two"]) {
      const response = await request("/api/ciphers", {
        method: "POST",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          ...payload,
          name,
          organizationId: null,
          collectionIds: [],
        }),
      });
      assert.equal(response.status, 200, await response.clone().text());
      const created = await response.json<{ id: string }>();
      bulkShareInputs.push({ ...payload, id: created.id, name });
    }
    const bulkShare = await request("/api/ciphers/share", {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        collectionIds: [collectionId],
        ciphers: bulkShareInputs,
      }),
    });
    assert.equal(bulkShare.status, 200, await bulkShare.clone().text());
    assert.equal(
      (await bulkShare.json<{ data: Array<{ organizationId: string }> }>()).data
        .length,
      2,
    );
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM ciphers WHERE org_id = ? AND id IN (?, ?)",
        )
        .bind(orgId, bulkShareInputs[0].id, bulkShareInputs[1].id)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      2,
    );
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM cipher_collections WHERE cipher_id = ?",
        )
        .bind(cipher.id)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      0,
    );
    assert.equal(
      (
        await request("/api/ciphers/bulk-collections", {
          method: "POST",
          headers: {
            authorization: `Bearer ${context.accessToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            organizationId: orgId,
            cipherIds: [cipher.id],
            collectionIds: [collectionId],
            removeCollections: false,
          }),
        })
      ).status,
      200,
    );
    const stored = await context.database
      .prepare("SELECT user_id, org_id, folder_id FROM ciphers WHERE id = ?")
      .bind(cipher.id)
      .first<{
        user_id: string | null;
        org_id: string;
        folder_id: string | null;
      }>();
    assert.deepEqual(stored, { user_id: null, org_id: orgId, folder_id: null });

    const favorited = await request(`/api/ciphers/${cipher.id}`, {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ ...payload, favorite: true }),
    });
    assert.equal(favorited.status, 200, await favorited.clone().text());
    assert.equal(
      (await favorited.json<{ favorite: boolean }>()).favorite,
      true,
    );
    const restrictedView = await request(`/api/ciphers/${cipher.id}`, {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(
      (await restrictedView.json<{ favorite: boolean }>()).favorite,
      false,
      "organization cipher favorites must be isolated per member",
    );
    const archived = await request(`/api/ciphers/${cipher.id}/archive`, {
      method: "PUT",
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.ok(
      (await archived.json<{ archivedDate: string | null }>()).archivedDate,
    );
    const restrictedAfterArchive = await request(`/api/ciphers/${cipher.id}`, {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(
      (await restrictedAfterArchive.json<{ archivedDate: string | null }>())
        .archivedDate,
      null,
      "organization cipher archives must be isolated per member",
    );
    const unarchived = await request(`/api/ciphers/${cipher.id}/unarchive`, {
      method: "PUT",
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(unarchived.status, 200, await unarchived.clone().text());
    await context.database
      .prepare(
        "UPDATE collection_members SET read_only = 0 WHERE collection_id = ? AND org_member_id = ?",
      )
      .bind(collectionId, restrictedMemberId)
      .run();
    const memberArchived = await request("/api/ciphers/archive", {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.memberAccessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ ids: [cipher.id] }),
    });
    assert.equal(
      memberArchived.status,
      200,
      await memberArchived.clone().text(),
    );
    const ownerAfterMemberArchive = await request(`/api/ciphers/${cipher.id}`, {
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.equal(
      (await ownerAfterMemberArchive.json<{ archivedDate: string | null }>())
        .archivedDate,
      null,
    );
    await request("/api/ciphers/unarchive", {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.memberAccessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ ids: [cipher.id] }),
    });
    await context.database
      .prepare(
        "UPDATE collection_members SET read_only = 1 WHERE collection_id = ? AND org_member_id = ?",
      )
      .bind(collectionId, restrictedMemberId)
      .run();

    const secondCollectionId = crypto.randomUUID();
    const inaccessibleCollectionId = crypto.randomUUID();
    await context.database.batch([
      context.database
        .prepare(
          "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
        )
        .bind(
          secondCollectionId,
          orgId,
          "second-encrypted-collection",
          timestamp,
          timestamp,
        ),
      context.database
        .prepare(
          "INSERT INTO collection_members (collection_id,org_member_id,org_id,read_only,hide_passwords) VALUES (?,?,?,0,1)",
        )
        .bind(secondCollectionId, restrictedMemberId, orgId),
      context.database
        .prepare(
          "INSERT INTO collections (id,org_id,name,created_at,updated_at) VALUES (?,?,?,?,?)",
        )
        .bind(
          inaccessibleCollectionId,
          orgId,
          "inaccessible-collection",
          timestamp,
          timestamp,
        ),
      context.database
        .prepare(
          "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) VALUES (?,?,?)",
        )
        .bind(cipher.id, secondCollectionId, orgId),
      context.database
        .prepare(
          "INSERT INTO cipher_collections (cipher_id,collection_id,org_id) VALUES (?,?,?)",
        )
        .bind(cipher.id, inaccessibleCollectionId, orgId),
    ]);
    const restrictedSync = await request("/api/sync", {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(
      restrictedSync.status,
      200,
      await restrictedSync.clone().text(),
    );
    const restrictedSyncBody = await restrictedSync.json<{
      profile: {
        organizations: Array<{
          status: number;
          type: number;
          enabled: boolean;
        }>;
      };
      ciphers: Array<{
        id: string;
        collectionIds: string[];
        edit: boolean;
        viewPassword: boolean;
      }>;
      collections: Array<{
        id: string;
        externalId: string | null;
        type: number;
        defaultUserCollectionEmail: string | null;
        manage: boolean;
        object: string;
      }>;
    }>();
    assert.deepEqual(
      restrictedSyncBody.profile.organizations.map(
        ({ status, type, enabled }) => ({
          status,
          type,
          enabled,
        }),
      ),
      [{ status: 2, type: 2, enabled: true }],
    );
    const syncedCipherRows = restrictedSyncBody.ciphers.filter(
      (item) => item.id === cipher.id,
    );
    assert.equal(syncedCipherRows.length, 1);
    assert.deepEqual(
      new Set(syncedCipherRows[0].collectionIds),
      new Set([collectionId, secondCollectionId]),
    );
    assert.deepEqual(
      [syncedCipherRows[0].edit, syncedCipherRows[0].viewPassword],
      [true, true],
      "permissions from multiple collections use the most permissive grant",
    );
    assert.deepEqual(
      restrictedSyncBody.collections
        .filter((collection) => collection.id === secondCollectionId)
        .map((collection) => ({
          externalId: collection.externalId,
          type: collection.type,
          defaultUserCollectionEmail: collection.defaultUserCollectionEmail,
          manage: collection.manage,
          object: collection.object,
        })),
      [
        {
          externalId: null,
          type: 0,
          defaultUserCollectionEmail: null,
          manage: false,
          object: "collectionDetails",
        },
      ],
    );
    const mixedPermissionUpdate = await request(`/api/ciphers/${cipher.id}`, {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.memberAccessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        ...payload,
        name: "member-updated-encrypted-name",
        collectionIds: [collectionId, secondCollectionId],
      }),
    });
    assert.equal(
      mixedPermissionUpdate.status,
      200,
      await mixedPermissionUpdate.clone().text(),
    );
    assert.deepEqual(
      new Set(
        (await mixedPermissionUpdate.json<{ collectionIds: string[] }>())
          .collectionIds,
      ),
      new Set([collectionId, secondCollectionId]),
    );
    assert.deepEqual(
      new Set(
        (
          await context.database
            .prepare(
              "SELECT collection_id FROM cipher_collections WHERE cipher_id = ?",
            )
            .bind(cipher.id)
            .all<{ collection_id: string }>()
        ).results.map((row) => row.collection_id),
      ),
      new Set([collectionId, secondCollectionId, inaccessibleCollectionId]),
      "updating through a writable collection preserves inaccessible assignments",
    );
    // Official clients omit collectionIds during ordinary edits. Even an
    // explicit empty list must not remove the member's access to this item.
    for (const collectionIds of [undefined, [], [otherCollectionId]]) {
      const edited = await request(`/api/ciphers/${cipher.id}`, {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.memberAccessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          ...payload,
          name: "native-member-edited-name",
          collectionIds,
        }),
      });
      assert.equal(edited.status, 200, await edited.clone().text());
      assert.equal(
        (await edited.json<{ name: string }>()).name,
        "native-member-edited-name",
      );
      const links = await context.database
        .prepare(
          "SELECT collection_id FROM cipher_collections WHERE cipher_id = ?",
        )
        .bind(cipher.id)
        .all<{ collection_id: string }>();
      assert.deepEqual(
        new Set(links.results.map((row) => row.collection_id)),
        new Set([collectionId, secondCollectionId, inaccessibleCollectionId]),
      );
      const readable = await request(`/api/ciphers/${cipher.id}`, {
        headers: { authorization: `Bearer ${context.memberAccessToken}` },
      });
      assert.equal(readable.status, 200);
    }
    await context.database
      .prepare(
        "UPDATE collection_members SET hide_passwords = 1 WHERE collection_id = ? AND org_member_id = ?",
      )
      .bind(collectionId, restrictedMemberId)
      .run();
    const hiddenPermissionHeaders = {
      authorization: `Bearer ${context.memberAccessToken}`,
      "content-type": "application/json",
    };
    const hiddenUnchanged = await request(
      `/api/ciphers/${cipher.id}/collections`,
      {
        method: "PUT",
        headers: hiddenPermissionHeaders,
        body: JSON.stringify({
          collectionIds: [collectionId, secondCollectionId],
        }),
      },
    );
    assert.equal(
      hiddenUnchanged.status,
      200,
      await hiddenUnchanged.clone().text(),
    );
    const hiddenReassign = await request(
      `/api/ciphers/${cipher.id}/collections`,
      {
        method: "PUT",
        headers: hiddenPermissionHeaders,
        body: JSON.stringify({ collectionIds: [collectionId] }),
      },
    );
    assert.equal(
      hiddenReassign.status,
      403,
      await hiddenReassign.clone().text(),
    );
    await context.database
      .prepare(
        "UPDATE collection_members SET hide_passwords = 0 WHERE collection_id = ? AND org_member_id = ?",
      )
      .bind(collectionId, restrictedMemberId)
      .run();
    await context.database.batch([
      context.database
        .prepare(
          "DELETE FROM cipher_collections WHERE cipher_id = ? AND collection_id = ?",
        )
        .bind(cipher.id, secondCollectionId),
      context.database
        .prepare("DELETE FROM collections WHERE id = ?")
        .bind(secondCollectionId),
      context.database
        .prepare(
          "DELETE FROM cipher_collections WHERE cipher_id = ? AND collection_id = ?",
        )
        .bind(cipher.id, inaccessibleCollectionId),
      context.database
        .prepare("DELETE FROM collections WHERE id = ?")
        .bind(inaccessibleCollectionId),
    ]);

    const visible = await request(`/api/ciphers/${cipher.id}`, {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(visible.status, 200, await visible.clone().text());
    assert.deepEqual(
      await visible
        .json<{
          edit: boolean;
          viewPassword: boolean;
          permissions: { delete: boolean; restore: boolean };
        }>()
        .then((value) => [
          value.edit,
          value.viewPassword,
          value.permissions.delete,
          value.permissions.restore,
        ]),
      [false, true, false, false],
    );
    const deniedWrite = await request(`/api/ciphers/${cipher.id}`, {
      method: "PUT",
      headers: {
        authorization: `Bearer ${context.memberAccessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(payload),
    });
    assert.equal(deniedWrite.status, 403);
    await context.database
      .prepare("UPDATE org_members SET role = 'manager' WHERE id = ?")
      .bind(restrictedMemberId)
      .run();
    const beforeCollectionRevision = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(restrictedUser.id)
      .first<{ revision_date: number }>();
    assert.ok(beforeCollectionRevision);
    // The owner manages collection structure; restricted members still receive revisions.
    const updateCollection = (index: number) =>
      request(`/api/organizations/${orgId}/collections/${collectionId}`, {
        method: "PUT",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: `encrypted-renamed-collection-${index}` }),
      });
    const collectionUpdates = await raceUpdates(
      "collections",
      updateCollection,
    );
    assert.equal(
      collectionUpdates.filter((response) => response.status === 200).length,
      1,
    );
    assert.equal(
      collectionUpdates.filter((response) => response.status === 409).length,
      7,
    );
    assert.equal(
      await context.database
        .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
        .bind(restrictedUser.id)
        .first<{ revision_date: number }>()
        .then((row) => row?.revision_date),
      beforeCollectionRevision.revision_date + 1,
    );
    const protectedDelete = await request(
      `/api/organizations/${orgId}/collections/${collectionId}`,
      {
        method: "DELETE",
        headers: {
          authorization: `Bearer ${context.accessToken}`,
        },
      },
    );
    assert.equal(
      protectedDelete.status,
      409,
      await protectedDelete.clone().text(),
    );
    assert.ok(
      await context.database
        .prepare("SELECT 1 FROM collections WHERE id = ?")
        .bind(collectionId)
        .first(),
    );
    const escalation = await request(
      `/api/edgewarden/organizations/${orgId}/members`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${context.memberAccessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          email: "nobody@example.com",
          role: "admin",
          accessAll: true,
          collections: [],
          key: "encrypted-key",
        }),
      },
    );
    assert.equal(escalation.status, 403);

    await context.database
      .prepare(
        "DELETE FROM collection_members WHERE collection_id = ? AND org_member_id = ?",
      )
      .bind(collectionId, restrictedMemberId)
      .run();
    assert.deepEqual(
      (
        await (
          await request("/api/collections", {
            headers: { authorization: `Bearer ${context.memberAccessToken}` },
          })
        ).json<{ data: unknown[] }>()
      ).data,
      [],
    );
    const hidden = await request(`/api/ciphers/${cipher.id}`, {
      headers: { authorization: `Bearer ${context.memberAccessToken}` },
    });
    assert.equal(hidden.status, 404);

    // Instance backups must preserve the complete organization graph while
    // excluding machine credentials such as API keys.
    const rejectedApiKey = await request("/api/accounts/api-key", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ masterPasswordHash: "wrong-password" }),
    });
    assert.equal(rejectedApiKey.status, 400);
    const originalApiKeyResponse = await request("/api/accounts/api-key", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(
      originalApiKeyResponse.status,
      200,
      await originalApiKeyResponse.clone().text(),
    );
    const originalApiKey = (
      await originalApiKeyResponse.json<{ apiKey: string }>()
    ).apiKey;
    const apiKeyResponse = await request("/api/accounts/rotate-api-key", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ masterPasswordHash: MASTER_PASSWORD_HASH }),
    });
    assert.equal(
      apiKeyResponse.status,
      200,
      await apiKeyResponse.clone().text(),
    );
    const apiKey = (await apiKeyResponse.json<{ apiKey: string }>()).apiKey;
    assert.notEqual(apiKey, originalApiKey);
    const persistedApiKey = await context.database
      .prepare("SELECT api_key_hash, api_key_encrypted FROM users WHERE id = ?")
      .bind(owner.id)
      .first<{ api_key_hash: string; api_key_encrypted: string }>();
    assert.equal(persistedApiKey?.api_key_hash, await hashCredential(apiKey));
    assert.doesNotMatch(
      persistedApiKey?.api_key_encrypted ?? "",
      new RegExp(apiKey),
    );
    const apiDevice = crypto.randomUUID();
    const apiSession = await request("/identity/connect/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: `user.${owner.id}`,
        client_secret: apiKey,
        deviceIdentifier: apiDevice,
        deviceName: "API key smoke device",
        deviceType: "14",
      }),
    });
    assert.equal(apiSession.status, 200, await apiSession.clone().text());
    const apiSessionBody = await apiSession.json<{
      access_token: string;
      refresh_token?: string;
      scope: string;
      Kdf: number;
      KdfIterations: number;
      userDecryptionOptions: unknown;
    }>();
    assert.equal(apiSessionBody.scope, "api");
    assert.equal(apiSessionBody.refresh_token, undefined);
    assert.equal(apiSessionBody.Kdf, 0);
    assert.equal(apiSessionBody.KdfIterations, 600_000);
    assert.ok(apiSessionBody.userDecryptionOptions);
    const syncAsApiKey = () =>
      request("/api/sync", {
        headers: { authorization: `Bearer ${apiSessionBody.access_token}` },
      });
    assert.equal((await syncAsApiKey()).status, 200);
    const deviceRow = await context.database
      .prepare("SELECT id FROM devices WHERE user_id = ? AND device_identifier = ?")
      .bind(owner.id, apiDevice)
      .first<{ id: string }>();
    assert.ok(deviceRow);
    const removedDevice = await request(`/api/devices/${deviceRow.id}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${context.accessToken}` },
    });
    assert.ok(removedDevice.ok);
    assert.equal((await syncAsApiKey()).status, 401);
    const backupResponse = await request("/api/admin/backup/export", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ includeAttachments: false }),
    });
    assert.equal(
      backupResponse.status,
      200,
      await backupResponse.clone().text(),
    );
    const organizationBackup = new Uint8Array(
      await backupResponse.arrayBuffer(),
    );
    const backupDb = JSON.parse(
      new TextDecoder().decode(unzipSync(organizationBackup)["db.json"]),
    ) as {
      users: Array<Record<string, unknown>>;
      organizations: Array<{ id: string }>;
      collections: Array<{ id: string }>;
      cipher_collections: Array<{ cipher_id: string; collection_id: string }>;
    };
    assert.equal(
      backupDb.users.some(
        (row) => "api_key_hash" in row || "api_key_encrypted" in row,
      ),
      false,
    );
    assert.ok(backupDb.organizations.some((row) => row.id === orgId));
    assert.ok(backupDb.collections.some((row) => row.id === collectionId));
    assert.ok(
      backupDb.cipher_collections.some(
        (row) =>
          row.cipher_id === cipher.id && row.collection_id === collectionId,
      ),
    );
    const beforeMemberRevision = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(restrictedUser.id)
      .first<{ revision_date: number }>();
    assert.ok(beforeMemberRevision);
    const updateMemberPermissions = (index: number) =>
      request(
        `/api/edgewarden/organizations/${orgId}/members/${restrictedMemberId}`,
        {
          method: "PUT",
          headers: {
            authorization: `Bearer ${context.accessToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            role: "member",
            accessAll: false,
            collections: [
              {
                id: collectionId,
                readOnly: true,
                hidePasswords: index % 2 === 0,
              },
            ],
          }),
        },
      );
    const memberUpdates = await raceUpdates(
      "org_members",
      updateMemberPermissions,
    );
    assert.equal(
      memberUpdates.filter((response) => response.status === 200).length,
      1,
    );
    assert.equal(
      memberUpdates.filter((response) => response.status === 409).length,
      7,
    );
    assert.equal(
      await context.database
        .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
        .bind(restrictedUser.id)
        .first<{ revision_date: number }>()
        .then((row) => row?.revision_date),
      beforeMemberRevision.revision_date + 1,
    );
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM collection_members WHERE org_member_id = ?",
        )
        .bind(restrictedMemberId)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      1,
    );

    const removed = await request(
      `/api/edgewarden/organizations/${orgId}/members/${restrictedMemberId}`,
      {
        method: "DELETE",
        headers: { authorization: `Bearer ${context.accessToken}` },
      },
    );
    assert.equal(removed.status, 204, await removed.clone().text());
    assert.equal(
      (
        await request(`/api/organizations/${orgId}`, {
          headers: { authorization: `Bearer ${context.memberAccessToken}` },
        })
      ).status,
      404,
    );
  }, 30_000);

  test("purges the personal vault only after secret verification", async () => {
    const owner = await context.database
      .prepare("SELECT id FROM users WHERE email = ?")
      .bind(EMAIL)
      .first<{ id: string }>();
    assert.ok(owner?.id);
    const rows = await context.database
      .prepare(
        "SELECT id, deleted_at, purge_after, updated_at FROM ciphers WHERE user_id = ?",
      )
      .bind(owner.id)
      .all<{
        id: string;
        deleted_at: number | null;
        purge_after: number | null;
        updated_at: number;
      }>();
    const revision = await context.database
      .prepare("SELECT revision_date FROM user_revisions WHERE user_id = ?")
      .bind(owner.id)
      .first<{ revision_date: number }>();
    assert.ok(rows.results.length > 0 && revision);
    assert.equal(
      (
        await request("/api/ciphers/purge", {
          method: "POST",
          headers: {
            authorization: `Bearer ${context.accessToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ secret: "wrong" }),
        })
      ).status,
      400,
    );
    const purged = await request("/api/ciphers/purge", {
      method: "POST",
      headers: {
        authorization: `Bearer ${context.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ secret: MASTER_PASSWORD_HASH }),
    });
    assert.equal(purged.status, 200, await purged.clone().text());
    assert.equal(
      await context.database
        .prepare(
          "SELECT COUNT(*) AS count FROM ciphers WHERE user_id = ? AND purge_after IS NULL",
        )
        .bind(owner.id)
        .first<{ count: number }>()
        .then((row) => Number(row?.count)),
      0,
    );
    await context.database.batch([
      ...rows.results.map((row) =>
        context.database
          .prepare(
            "UPDATE ciphers SET deleted_at = ?, purge_after = ?, updated_at = ? WHERE id = ?",
          )
          .bind(row.deleted_at, row.purge_after, row.updated_at, row.id),
      ),
      context.database
        .prepare(
          "UPDATE user_revisions SET revision_date = ? WHERE user_id = ?",
        )
        .bind(revision.revision_date, owner.id),
    ]);
  });
}
