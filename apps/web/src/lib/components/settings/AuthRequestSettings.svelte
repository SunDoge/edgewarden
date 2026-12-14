<script lang="ts">
  import { formatDateTime } from "#lib/i18n/format.ts";
  import * as m from "#lib/paraglide/messages.js";

  import { onMount } from "svelte";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import {
    encryptVaultKeyForAuthRequest,
    listPendingAuthRequestsApi,
    respondToAuthRequestApi,
    type AuthRequest,
  } from "#lib/services/auth-requests.ts";
  import { getVaultOwnerKey } from "#lib/stores/vault.svelte.ts";
  import { RefreshCw, ShieldCheck } from "@lucide/svelte";

  let {
    email,
    onMessage,
    onError,
  }: {
    email: string;
    onMessage: (message: string) => void;
    onError: (error: unknown) => void;
  } = $props();

  let requests = $state<AuthRequest[]>([]);
  let busy = $state("");
  let refreshing = $state(false);
  let showingRefresh = $state(false);
  let refreshToken = 0;

  async function refresh({ silent = false }: { silent?: boolean } = {}) {
    if (refreshing || busy) return;
    const token = ++refreshToken;
    refreshing = true;
    showingRefresh = !silent;
    try {
      const pending = await listPendingAuthRequestsApi(email);
      if (token === refreshToken && !busy) requests = pending;
    } catch (error) {
      if (!silent) onError(error);
    } finally {
      if (token === refreshToken) {
        refreshing = false;
        showingRefresh = false;
      }
    }
  }

  async function respond(request: AuthRequest, approved: boolean) {
    // An older refresh must not put this request back after the response succeeds.
    refreshToken += 1;
    refreshing = false;
    showingRefresh = false;
    busy = request.id;
    try {
      let key: string | undefined;
      if (approved) {
        const vaultKey = getVaultOwnerKey();
        if (!vaultKey) {
          throw new Error(m.ui_vault_key_is_unavailable_unlock_your_vault_again());
        }
        key = await encryptVaultKeyForAuthRequest(request.publicKey, vaultKey);
      }
      await respondToAuthRequestApi(request.id, approved, key);
      requests = requests.filter((item) => item.id !== request.id);
      onMessage(request.purpose === "unlock"
        ? approved ? m.unlock_device_approved() : m.unlock_device_declined()
        : approved ? m.ui_device_login_approved() : m.ui_device_login_denied());
    } catch (error) {
      onError(error);
    } finally {
      busy = "";
    }
  }

  onMount(() => {
    void refresh();

    const refreshWhenVisible = () => {
      if (document.visibilityState === "visible") void refresh({ silent: true });
    };
    const interval = window.setInterval(refreshWhenVisible, 5_000);
    document.addEventListener("visibilitychange", refreshWhenVisible);

    return () => {
      window.clearInterval(interval);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  });
</script>

<Card.Root id="device-login-requests">
  <Card.Header class="flex-row items-start justify-between">
    <div>
      <Card.Title>{m.ui_pending_device_logins()}</Card.Title>
      <Card.Description
        >{m.ui_compare_the_fingerprint_phrase_and_device_details_on_the_requesting_device_befor()}</Card.Description
      >
    </div>
    <Button variant="outline" size="sm" onclick={() => refresh()} disabled={refreshing || !!busy}>
      <RefreshCw class={showingRefresh ? "animate-spin" : ""} />{m.ui_refresh()}</Button
    >
  </Card.Header>
  <Card.Content class="flex flex-col gap-3">
    {#each requests as request (request.id)}
      <div
        class="flex flex-col gap-3 rounded-md border p-3 md:flex-row md:items-center md:justify-between"
      >
        <div class="min-w-0">
          <div class="font-medium">
            {request.purpose === "unlock" ? m.unlock_device_request() : request.requestDeviceType}
          </div>
          <div class="truncate text-xs text-muted-foreground">
            {request.requestDeviceIdentifier}
          </div>
          <div class="text-xs text-muted-foreground">
            {formatDateTime(request.creationDate)}{request.requestIpAddress
              ? ` · ${request.requestIpAddress}`
              : ""}
          </div>
          <div class="mt-2 text-xs text-muted-foreground">{m.ui_fingerprint_phrase()}</div>
          <code class="mt-1 block break-words text-sm font-medium">
            {request.fingerprintPhrase || m.ui_fingerprint_phrase_unavailable()}
          </code>
        </div>
        <div class="flex shrink-0 gap-2">
          <Button size="sm" onclick={() => respond(request, true)} disabled={!!busy}
            ><ShieldCheck />{m.ui_approve()}</Button
          >
          <Button
            size="sm"
            variant="destructive"
            onclick={() => respond(request, false)}
            disabled={!!busy}>{m.ui_deny()}</Button
          >
        </div>
      </div>
    {:else}
      <p class="py-4 text-sm text-muted-foreground">{m.ui_no_device_logins_awaiting_approval()}</p>
    {/each}
  </Card.Content>
</Card.Root>
