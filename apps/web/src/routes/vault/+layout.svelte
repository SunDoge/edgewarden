<script lang="ts">
  import { onMount } from "svelte";
  import { goto, preloadCode } from "$app/navigation";
  import { page } from "$app/state";
  import { createRealtimeTicketApi, fetchRevisionDateApi } from "#lib/services/api-vault.ts";
  import { currentAccountId } from "#lib/services/web-accounts.ts";
  import { isLoggedIn } from "#lib/services/api-auth.ts";
  import { getCurrentDeviceIdentifier } from "#lib/services/client-device.ts";
  import {
    applyVaultResourceUpdate,
    ensureVaultData,
    getFullSyncRevision,
    reconcileVaultData,
    vault,
  } from "#lib/stores/vault.svelte.ts";
  import { lock, logout } from "#lib/stores/vault.svelte.ts";
  import { VaultRevisionWatcher } from "#lib/services/vault-revision-watcher.ts";
  import { VaultRealtimeClient } from "#lib/services/vault-realtime.ts";
  import {
    CLIENT_PREFERENCES_CHANGED_EVENT,
    clientPreferencesStorageKey,
    loadClientPreferences,
  } from "#lib/services/client-preferences.ts";
  import { SessionTimeout } from "#lib/services/session-timeout.ts";
  import { restoreWebSession } from "#lib/services/rpc.ts";
  import VaultAppNavigation from "#lib/components/vault/VaultAppNavigation.svelte";
  import VaultHeader from "#lib/components/vault/VaultHeader.svelte";
  import AuthRequestBanner from "#lib/components/vault/AuthRequestBanner.svelte";
  import { showBrowserNotification } from "#lib/services/browser-notifications.ts";
  import * as m from "#lib/paraglide/messages.js";

  let { children } = $props();
  let ready = $state(false);
  let preferencesVersion = $state(0);
  let mobileNavigationOpen = $state(false);
  let authRequestRefreshVersion = $state(0);

  onMount(() => {
    let disposed = false;
    const preferencesChanged = () => {
      preferencesVersion += 1;
    };
    const storageChanged = (event: StorageEvent) => {
      if (event.key === clientPreferencesStorageKey()) preferencesChanged();
    };
    window.addEventListener(CLIENT_PREFERENCES_CHANGED_EVENT, preferencesChanged);
    window.addEventListener("storage", storageChanged);
    void (async () => {
      await restoreWebSession().catch(() => false);
      if (disposed) return;
      if (!isLoggedIn()) {
        await goto("/login");
        return;
      }
      if (page.url.pathname !== "/vault/unlock" && !vault.isUnlocked) {
        await goto("/vault/unlock");
        if (!disposed) ready = true;
        return;
      }
      if (disposed) return;
      ready = true;
      if (page.url.pathname !== "/vault/unlock") {
        void ensureVaultData().catch(() => {
          // The store exposes its online/offline error state to route content.
        });
      }
    })();
    return () => {
      disposed = true;
      window.removeEventListener(CLIENT_PREFERENCES_CHANGED_EVENT, preferencesChanged);
      window.removeEventListener("storage", storageChanged);
    };
  });

  $effect(() => {
    if (!ready || !vault.isUnlocked) return;
    // The inactivity timer can navigate here after connectivity is lost.
    const prepareUnlock = () => {
      if (navigator.onLine) void preloadCode("/vault/unlock").catch(() => {});
    };
    prepareUnlock();
    window.addEventListener("online", prepareUnlock);
    return () => window.removeEventListener("online", prepareUnlock);
  });

  $effect(() => {
    if (!ready || !isLoggedIn()) return;
    const accountId = currentAccountId();
    const unlocked = vault.isUnlocked;
    let realtimeCaughtUp = false;
    const watcher = new VaultRevisionWatcher({
      readRevision: fetchRevisionDateApi,
      onRevision: async () => {
        authRequestRefreshVersion += 1;
        if (!vault.isUnlocked) throw new Error("Vault is locked");
        await reconcileVaultData();
        if (vault.status !== "idle") throw new Error("Vault sync is incomplete");
      },
    });
    const reconcile = async () => {
      if (!unlocked) return;
      realtimeCaughtUp = await watcher.reconcile();
    };
    const realtime = new VaultRealtimeClient({
      getTicket: async () => (await createRealtimeTicketApi()).token,
      deviceIdentifier: getCurrentDeviceIdentifier(),
      onLogout: async () => {
        if (accountId !== currentAccountId()) return;
        watcher.stop();
        try {
          await logout();
        } finally {
          await goto("/login", { replaceState: true });
        }
      },
      onOpen: async () => {
        if (!unlocked) return;
        realtimeCaughtUp = await watcher.reconcile(await getFullSyncRevision());
      },
      onRevision: reconcile,
      onResource: async (change) => {
        authRequestRefreshVersion += 1;
        if (!vault.isUnlocked) return;
        if (!realtimeCaughtUp) {
          await reconcile();
          return;
        }
        try {
          await applyVaultResourceUpdate(change);
          if (change.accountRevision !== undefined) watcher.observe(change.accountRevision);
        } catch (error) {
          console.warn("Incremental vault update failed; falling back to sync", error);
          await reconcile();
        }
      },
      onAuthRequest: () => {
        if (!unlocked) return;
        authRequestRefreshVersion += 1;
        showBrowserNotification(m.ui_new_device_login_request(), {
          body: m.ui_verify_the_fingerprint_phrase_and_device_information_before_approving(),
          icon: "/edgewarden-icon.svg",
          tag: `edgewarden-auth-request-${accountId}`,
          targetUrl: "/vault/settings?tab=security#device-login-requests",
        });
      },
    });
    const refreshWhenVisible = () => {
      if (unlocked && document.visibilityState === "visible") void watcher.check();
    };
    const refreshWhenOnline = () => {
      if (unlocked) void watcher.check();
    };
    if (unlocked) watcher.start();
    realtime.start();
    document.addEventListener("visibilitychange", refreshWhenVisible);
    window.addEventListener("online", refreshWhenOnline);
    return () => {
      watcher.stop();
      realtime.stop();
      document.removeEventListener("visibilitychange", refreshWhenVisible);
      window.removeEventListener("online", refreshWhenOnline);
    };
  });

  $effect(() => {
    if (!ready || !vault.isUnlocked) return;
    preferencesVersion;
    const preferences = loadClientPreferences();
    const timeout = new SessionTimeout({
      timeoutMs: preferences.lockTimeoutMinutes * 60_000,
      onTimeout: async () => {
        if (preferences.sessionTimeoutAction === "logout") {
          await logout();
          await goto("/login?reason=timeout");
        } else {
          lock();
          await goto("/vault/unlock?reason=timeout");
        }
      },
    });
    const activity = () => timeout.reset();
    const visible = () => {
      if (document.visibilityState === "visible") activity();
    };
    for (const event of ["pointerdown", "keydown", "touchstart"] as const)
      window.addEventListener(event, activity, { passive: true });
    document.addEventListener("visibilitychange", visible);
    timeout.reset();
    return () => {
      timeout.stop();
      for (const event of ["pointerdown", "keydown", "touchstart"] as const)
        window.removeEventListener(event, activity);
      document.removeEventListener("visibilitychange", visible);
    };
  });
</script>

{#if ready}
  {#if page.url.pathname === "/vault/unlock"}
    <div class="min-h-screen">{@render children()}</div>
  {:else}
    <div class="flex h-screen flex-col overflow-hidden bg-muted/30">
      <VaultHeader onOpenNavigation={() => (mobileNavigationOpen = true)} />
      <AuthRequestBanner
        email={vault.profile?.email ?? ""}
        refreshVersion={authRequestRefreshVersion}
      />
      <div class="relative flex min-h-0 flex-1 overflow-hidden">
        <VaultAppNavigation bind:mobileOpen={mobileNavigationOpen} />
        <div class="min-w-0 flex-1 overflow-auto">{@render children()}</div>
      </div>
    </div>
  {/if}
{/if}
