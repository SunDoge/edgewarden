<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";

  import AccountMenu from "#lib/components/vault/AccountMenu.svelte";
  import { goto } from "$app/navigation";
  import { onMount } from "svelte";
  import { isLoggedIn } from "#lib/services/api-auth.ts";
  import { errorMessage } from "#lib/services/error-message.ts";
  import { prefillDemoLogin } from "#lib/services/demo-login.ts";
  import { currentAccountId } from "#lib/services/web-accounts.ts";
  import { loadVaultSnapshot } from "#lib/services/vault-db.ts";
  import { vault, unlock, unlockWithDeviceApproval } from "#lib/stores/vault.svelte.ts";
  import {
    cancelDeviceUnlockRequestApi,
    createDeviceUnlockRequestApi,
    pollDeviceUnlockRequest,
    type DeviceUnlockRequest,
  } from "#lib/services/auth-requests.ts";
  import { ApiError } from "#lib/services/rpc.ts";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import { ShieldCheck, KeyRound, WifiOff } from "@lucide/svelte";
  import AuthPageShell from "#lib/components/AuthPageShell.svelte";
  import PasswordInput from "#lib/components/PasswordInput.svelte";

  let email = $state("");
  let showPassword = $state(false);
  let password = $state("");
  let loading = $state(false);
  let error = $state("");
  let hasCache = $state(false);
  let passwordTouched = false;
  let deviceRequest = $state.raw<DeviceUnlockRequest | null>(null);
  let devicePending = $state(false);
  let deviceFinishing = $state(false);
  let deviceController: AbortController | undefined;

  onMount(() => {
    if (!isLoggedIn()) {
      goto("/login");
      return;
    }
    if (vault.isUnlocked) {
      goto("/vault");
      return;
    }

    const controller = new AbortController();
    void initializeUnlock(controller.signal);
    return () => {
      controller.abort();
      deviceController?.abort();
    };
  });

  async function initializeUnlock(signal: AbortSignal) {
    // The cached profile identifies whose vault is being unlocked. Never apply
    // public Demo credentials to another account, including stale local caches.
    const cached = await loadVaultSnapshot(currentAccountId());
    if (signal.aborted || !cached) return;
    email = cached.profile.email;
    hasCache = true;
    await prefillDemoLogin(
      () => !passwordTouched && !password && !loading,
      (credentials) => {
        if (email.trim().toLowerCase() === credentials.email.trim().toLowerCase()) {
          password = credentials.password;
        }
      },
      signal,
    );
  }

  async function handleUnlock(e: SubmitEvent) {
    e.preventDefault();
    if (!password || devicePending) return;

    loading = true;
    error = "";

    try {
      await unlock(password);
      goto("/vault");
    } catch (caught) {
      error = errorMessage(caught, m.ui_unlock_failed_check_your_master_password());
    } finally {
      loading = false;
    }
  }

  async function requestDeviceUnlock() {
    if (devicePending || loading || !email) return;
    const controller = new AbortController();
    deviceController = controller;
    const signal = controller.signal;
    devicePending = true;
    error = "";
    let request: DeviceUnlockRequest | undefined;
    let redeemed = false;
    try {
      request = await createDeviceUnlockRequestApi(email);
      signal.throwIfAborted();
      deviceRequest = request;
      const deadline = AbortSignal.timeout(125_000);
      const polling = AbortSignal.any([signal, deadline]);
      while (!polling.aborted) {
        const result = await pollDeviceUnlockRequest(request, polling);
        signal.throwIfAborted();
        if (result === "declined") {
          error = m.unlock_device_declined();
          return;
        }
        if (result !== "pending") {
          redeemed = true;
          deviceFinishing = true;
          await unlockWithDeviceApproval(result, signal);
          signal.throwIfAborted();
          await goto("/vault");
          return;
        }
        await new Promise<void>((resolve) => setTimeout(resolve, 2500));
      }
      if (deadline.aborted && !signal.aborted) error = m.unlock_device_unavailable();
    } catch (caught) {
      if (!signal.aborted) {
        error =
          caught instanceof ApiError && caught.status === 401
            ? m.unlock_device_session_expired()
            : caught instanceof ApiError && caught.status === 404
              ? m.unlock_device_unavailable()
              : m.unlock_device_failed();
      }
    } finally {
      if (request && !redeemed)
        void cancelDeviceUnlockRequestApi(request.id).catch(() => undefined);
      if (deviceController === controller) {
        deviceController = undefined;
        deviceRequest = null;
        devicePending = false;
        deviceFinishing = false;
      }
    }
  }

  function cancelDeviceUnlock() {
    deviceController?.abort();
    deviceController = undefined;
    deviceRequest = null;
    devicePending = false;
  }
</script>

<svelte:head>
  <title>{m.ui_unlock_vault_edgewarden()}</title>
</svelte:head>

<AuthPageShell maxWidth="sm">
  <Card.Root>
    <!-- Logo -->
    <Card.Header class="items-center gap-2 text-center">
      <div
        class="mb-2 flex size-14 items-center justify-center rounded-xl bg-primary text-primary-foreground"
      >
        <ShieldCheck class="size-8" />
      </div>
      <Card.Title class="text-2xl">{m.ui_unlock_your_vault()}</Card.Title>
      {#if email}
        <Card.Description>{email}</Card.Description>
      {/if}
    </Card.Header>
    <Card.Content class="flex flex-col gap-4">
      {#if !hasCache}
        <!-- No cache: must be online to unlock -->
        <Alert.Root>
          <WifiOff /><Alert.Title>{m.ui_online_login_required()}</Alert.Title><Alert.Description>
            {m.ui_log_in_online_once_before_using_offline_unlock()}
          </Alert.Description>
        </Alert.Root>
        <Button class="w-full" onclick={() => goto("/login")}>{m.ui_back_to_login()}</Button>
      {:else}
        <!-- Unlock form -->
        {#if error}
          <Alert.Root variant="destructive">
            <Alert.Title>{m.ui_unlock_failed()}</Alert.Title><Alert.Description>
              {error}
            </Alert.Description>
          </Alert.Root>
        {/if}

        <form onsubmit={handleUnlock} oninput={() => (passwordTouched = true)}>
          <Field.Group>
            <Field.Field>
              <Field.Label for="password">{m.login_master_password()}</Field.Label>
              <PasswordInput
                id="password"
                leadingIcon={KeyRound}
                placeholder={m.ui_enter_your_master_password()}
                bind:value={password}
                bind:show={showPassword}
                disabled={loading || devicePending}
                required
                autofocus
              />
            </Field.Field>

            <Button type="submit" class="w-full" disabled={loading || devicePending || !password}>
              {#if loading}
                <Spinner
                  data-icon="inline-start"
                />{m.ui_unlocking()}{:else}{m.login_unlock_vault()}{/if}
            </Button>
          </Field.Group>
        </form>

        {#if devicePending}
          <div class="space-y-2 rounded-md border p-3 text-sm" role="status">
            {#if deviceRequest}
              <p class="font-medium">{m.unlock_device_waiting()}</p>
              <p class="text-muted-foreground">{m.unlock_device_compare()}</p>
              <code class="block break-words font-medium">{deviceRequest.fingerprintPhrase}</code>
            {:else}
              <p>{m.unlock_device_sending()}</p>
            {/if}
          </div>
          <Button variant="outline" disabled={deviceFinishing} onclick={cancelDeviceUnlock}>
            {deviceFinishing ? m.ui_unlocking() : m.login_cancel()}
          </Button>
        {:else}
          <Button variant="outline" disabled={loading} onclick={requestDeviceUnlock}>
            {m.unlock_with_device()}
          </Button>
        {/if}
      {/if}
      <AccountMenu mode="unlock" disabled={loading || deviceFinishing || devicePending} />
    </Card.Content>
  </Card.Root>
</AuthPageShell>
