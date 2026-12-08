<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";

  import { goto } from "$app/navigation";
  import { onMount } from "svelte";
  import { isLoggedIn } from "#lib/services/api-auth.ts";
  import { errorMessage } from "#lib/services/error-message.ts";
  import { prefillDemoLogin } from "#lib/services/demo-login.ts";
  import { loadVaultSnapshot } from "#lib/services/vault-db.ts";
  import { vault, unlock } from "#lib/stores/vault.svelte.ts";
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
    return () => controller.abort();
  });

  async function initializeUnlock(signal: AbortSignal) {
    // The cached profile identifies whose vault is being unlocked. Never apply
    // public Demo credentials to another account, including stale local caches.
    const cached = await loadVaultSnapshot();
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
    if (!password) return;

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
                disabled={loading}
                required
                autofocus
              />
            </Field.Field>

            <Button type="submit" class="w-full" disabled={loading || !password}>
              {#if loading}
                <Spinner
                  data-icon="inline-start"
                />{m.ui_unlocking()}{:else}{m.login_unlock_vault()}{/if}
            </Button>
          </Field.Group>
        </form>

        <div class="text-center">
          <a href="/login" class="text-sm text-muted-foreground hover:text-primary hover:underline">
            {m.ui_log_in_with_another_account()}
          </a>
        </div>
      {/if}
    </Card.Content>
  </Card.Root>
</AuthPageShell>
