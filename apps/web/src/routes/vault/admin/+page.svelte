<script lang="ts">
  import { RefreshCw, ShieldAlert } from "@lucide/svelte";
  import { onMount } from "svelte";
  import { toast } from "svelte-sonner";
  import { goto } from "$app/navigation";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Tabs from "#lib/components/ui/tabs/index.js";
  import AdminDialogs from "#lib/components/admin/AdminDialogs.svelte";
  import AdminEmailTab from "#lib/components/admin/AdminEmailTab.svelte";
  import AdminOperationsTab from "#lib/components/admin/AdminOperationsTab.svelte";
  import AdminRegistrationTab from "#lib/components/admin/AdminRegistrationTab.svelte";
  import AdminUsersTab from "#lib/components/admin/AdminUsersTab.svelte";
  import CloudflareConfiguration from "#lib/components/settings/CloudflareConfiguration.svelte";
  import VaultPageShell from "#lib/components/vault/VaultPageShell.svelte";
  import * as m from "#lib/paraglide/messages.js";
  import { searchAdminUsers } from "#lib/services/admin-search.ts";
  import type { AdminInvite, AdminUser } from "#lib/services/admin-types.ts";
  import {
    createAdminInviteApi,
    deleteAdminInviteApi,
    deleteAdminUserApi,
    getAdminEmailSettingsApi,
    getAdminPushRelayStatusApi,
    getAdminRegistrationPolicyApi,
    getAdminV2AutoUpgradeApi,
    listAdminInvitesApi,
    listAdminUsersApi,
    setAdminUserStatusApi,
    testAdminEmailSettingsApi,
    testAdminPushRelaySettingsApi,
    updateAdminEmailSettingsApi,
    updateAdminPushRelaySettingsApi,
    updateAdminRegistrationPolicyApi,
    updateAdminV2AutoUpgradeApi,
    type AdminEmailSettings,
    type AdminPushRelayStatus,
  } from "#lib/services/api-admin.ts";
  import { deriveAccountPasswordHash } from "#lib/services/api-auth.ts";
  import { vault } from "#lib/stores/vault.svelte.ts";

  let users = $state<AdminUser[]>([]);
  let invites = $state<AdminInvite[]>([]);
  let masterPassword = $state("");
  let confirmationOpen = $state(false);
  let confirmationError = $state<string | null>(null);
  let pendingOperation = $state<{
    key: string;
    operation: (hash: string) => Promise<unknown>;
  } | null>(null);
  let expiresInHours = $state(168);
  let inviteEmail = $state("");
  let busy = $state<string | null>(null);
  let error = $state<string | null>(null);
  let signupsAllowed = $state(false);
  let invitationsAllowed = $state(true);
  let v2Upgrade = $state<{ enabled: boolean } | null>(null);
  let pushRelay = $state<AdminPushRelayStatus | null>(null);
  let pushInstallationId = $state("");
  let pushInstallationKey = $state("");
  let clearPushInstallationId = $state(false);
  let clearPushInstallationKey = $state(false);
  let emailSettings = $state<AdminEmailSettings | null>(null);
  let resendApiKey = $state("");
  let clearResendApiKey = $state(false);
  let userSearchQuery = $state("");
  let deleteUser = $state<AdminUser | null>(null);
  const filteredUsers = $derived(searchAdminUsers(users, userSearchQuery));

  async function refresh() {
    busy = "refresh";
    error = null;
    try {
      const [nextUsers, nextInvites, policy, nextPushRelay, nextEmailSettings, nextV2Upgrade] =
        await Promise.all([
          listAdminUsersApi().then((r) => r.data),
          listAdminInvitesApi().then((r) => r.data),
          getAdminRegistrationPolicyApi(),
          getAdminPushRelayStatusApi(),
          getAdminEmailSettingsApi(),
          getAdminV2AutoUpgradeApi(),
        ]);
      users = nextUsers;
      invites = nextInvites;
      signupsAllowed = policy.signupsAllowed;
      invitationsAllowed = policy.invitationsAllowed;
      pushRelay = nextPushRelay;
      emailSettings = nextEmailSettings;
      v2Upgrade = nextV2Upgrade;
    } catch (reason) {
      error = reason instanceof Error ? reason.message : String(reason);
    } finally {
      busy = null;
    }
  }

  async function passwordHash() {
    if (!masterPassword) throw new Error(m.ui_enter_your_current_master_password_to_confirm());
    const email = vault.profile?.email;
    if (!email) throw new Error(m.ui_account_details_have_not_loaded_yet());
    return deriveAccountPasswordHash(email, masterPassword);
  }

  function requestConfirmation(key: string, operation: (hash: string) => Promise<unknown>) {
    masterPassword = "";
    error = null;
    confirmationError = null;
    pendingOperation = { key, operation };
    confirmationOpen = true;
  }

  function closeConfirmation() {
    if (busy !== null) return;
    confirmationOpen = false;
    confirmationError = null;
    masterPassword = "";
    pendingOperation = null;
  }

  async function confirmOperation() {
    if (!pendingOperation) return;
    const pending = pendingOperation;
    busy = pending.key;
    confirmationError = null;
    try {
      await pending.operation(await passwordHash());
      masterPassword = "";
      confirmationOpen = false;
      pendingOperation = null;
      await refresh();
    } catch (reason) {
      confirmationError = reason instanceof Error ? reason.message : String(reason);
      masterPassword = "";
    } finally {
      busy = null;
    }
  }

  function createInvite() {
    requestConfirmation("invite-create", async (hash) => {
      const invite = await createAdminInviteApi(hash, inviteEmail, expiresInHours);
      await navigator.clipboard.writeText(invite.inviteLink);
      inviteEmail = "";
    });
  }

  function saveRegistrationPolicy() {
    requestConfirmation("registration-policy", (hash) =>
      updateAdminRegistrationPolicyApi(hash, signupsAllowed, invitationsAllowed),
    );
  }

  function saveV2AutoUpgrade() {
    if (!v2Upgrade) return;
    const { enabled } = v2Upgrade;
    requestConfirmation("v2-upgrade", (hash) => updateAdminV2AutoUpgradeApi(hash, enabled));
  }

  function saveEmailSettings() {
    if (!emailSettings) return;
    requestConfirmation("email-settings", async (hash) => {
      await updateAdminEmailSettingsApi(hash, {
        enabled: emailSettings!.enabled,
        provider: emailSettings!.provider,
        from: emailSettings!.from,
        replyTo: emailSettings!.replyTo,
        privacyMode: emailSettings!.privacyMode,
        newDeviceVerification: emailSettings!.newDeviceVerification,
        resendApiKey: resendApiKey || undefined,
        clearResendApiKey,
      });
      resendApiKey = "";
      clearResendApiKey = false;
    });
  }

  function sendTestEmail(storedOnly = false) {
    requestConfirmation("email-test", async (hash) => {
      await testAdminEmailSettingsApi(hash, storedOnly);
      toast.success(m.ui_test_email_sent());
    });
  }

  function savePushRelaySettings() {
    if (!pushRelay) return;
    requestConfirmation("push-relay-settings", async (hash) => {
      await updateAdminPushRelaySettingsApi(hash, {
        region: pushRelay!.region,
        installationId: pushInstallationId || undefined,
        installationKey: pushInstallationKey || undefined,
        clearInstallationId: clearPushInstallationId,
        clearInstallationKey: clearPushInstallationKey,
      });
      pushInstallationId = "";
      pushInstallationKey = "";
      clearPushInstallationId = false;
      clearPushInstallationKey = false;
    });
  }

  function testPushRelaySettings(storedOnly = false) {
    requestConfirmation("push-relay-test", async (hash) => {
      await testAdminPushRelaySettingsApi(hash, storedOnly);
      toast.success(m.ui_push_relay_credentials_verified());
    });
  }

  function confirmDeleteUser() {
    if (!deleteUser) return;
    const user = deleteUser;
    deleteUser = null;
    requestConfirmation(`delete-${user.id}`, (hash) => deleteAdminUserApi(user.id, hash));
  }

  onMount(() => {
    if (vault.profile?.role !== "admin") void goto("/vault");
    else void refresh();
  });
</script>

<svelte:head><title>{m.ui_user_management_edgewarden()}</title></svelte:head>

<VaultPageShell
  title={m.nav_users()}
  description={m.ui_sensitive_administrative_actions_require_your_master_password_again()}
>
  {#snippet actions()}
    <Button variant="outline" onclick={refresh} disabled={busy !== null}>
      <RefreshCw data-icon="inline-start" />{m.ui_refresh()}
    </Button>
  {/snippet}

  {#if error}
    <Alert.Root variant="destructive">
      <ShieldAlert />
      <Alert.Title>{m.ui_administrative_action_failed()}</Alert.Title>
      <Alert.Description>{error}</Alert.Description>
    </Alert.Root>
  {/if}

  <Tabs.Root value="users" class="flex flex-col gap-4">
    <Tabs.List class="grid h-auto w-full grid-cols-2 sm:grid-cols-3 lg:grid-cols-5">
      <Tabs.Trigger value="users">{m.ui_users()}</Tabs.Trigger>
      <Tabs.Trigger value="registration">{m.ui_registration_and_invitations()}</Tabs.Trigger>
      <Tabs.Trigger value="email">{m.ui_email_2()}</Tabs.Trigger>
      <Tabs.Trigger value="operations">{m.ui_service_status()}</Tabs.Trigger>
      <Tabs.Trigger value="cloudflare">Cloudflare</Tabs.Trigger>
    </Tabs.List>

    <Tabs.Content value="users" class="mt-0">
      <AdminUsersTab
        {users}
        {filteredUsers}
        bind:searchQuery={userSearchQuery}
        currentUserId={vault.profile?.id}
        busy={busy !== null}
        onToggleStatus={(user) =>
          requestConfirmation(`status-${user.id}`, (hash) =>
            setAdminUserStatusApi(user.id, user.status === "active" ? "banned" : "active", hash),
          )}
        onRequestDelete={(user) => (deleteUser = user)}
      />
    </Tabs.Content>

    <Tabs.Content value="registration" class="mt-0">
      <AdminRegistrationTab
        bind:signupsAllowed
        bind:invitationsAllowed
        bind:inviteEmail
        bind:expiresInHours
        {invites}
        busy={busy !== null}
        onSavePolicy={saveRegistrationPolicy}
        onCreateInvite={createInvite}
        onDeleteInvite={(code) =>
          requestConfirmation(`invite-${code}`, (hash) => deleteAdminInviteApi(code, hash))}
      />
    </Tabs.Content>

    <Tabs.Content value="email" class="mt-0">
      <AdminEmailTab
        bind:emailSettings
        bind:resendApiKey
        bind:clearResendApiKey
        busy={busy !== null}
        onSave={saveEmailSettings}
        onSendTest={sendTestEmail}
      />
    </Tabs.Content>

    <Tabs.Content value="operations" class="mt-0">
      <AdminOperationsTab
        bind:pushRelay
        bind:v2Upgrade
        bind:pushInstallationId
        bind:pushInstallationKey
        bind:clearPushInstallationId
        bind:clearPushInstallationKey
        busy={busy !== null}
        onSavePushRelay={savePushRelaySettings}
        onTestPushRelay={testPushRelaySettings}
        onSaveV2AutoUpgrade={saveV2AutoUpgrade}
      />
    </Tabs.Content>

    <Tabs.Content value="cloudflare" class="mt-0">
      <CloudflareConfiguration />
    </Tabs.Content>
  </Tabs.Root>
</VaultPageShell>

<AdminDialogs
  {confirmationOpen}
  {confirmationError}
  bind:masterPassword
  bind:deleteUser
  busy={busy !== null}
  onCloseConfirmation={closeConfirmation}
  onConfirmOperation={() => void confirmOperation()}
  onConfirmDeleteUser={confirmDeleteUser}
/>
