<script lang="ts">
  import { m } from "#lib/paraglide/messages.js";
  import { goto, preloadCode } from "$app/navigation";
  import { onDestroy, onMount } from "svelte";
  import { deriveMasterKey, type MasterPasswordKdf } from "#lib/services/crypto.ts";
  import {
    getTurnstileConfigApi,
    isTwoFactorRequiredError,
    login,
    loginWithPasskeyApi,
    newDeviceVerificationStatus,
    requestLoginEmailCode,
    requestNewDeviceEmailCode,
    requestPasswordHint,
    twoFactorPasskeyChallengeFromError,
    twoFactorProvidersFromError,
  } from "#lib/services/api-auth.ts";
  import {
    pendingOrganizationInvitation,
    pendingEmergencyInvitation,
    vaultAfterLogin,
  } from "#lib/services/organization-invitation.ts";
  import { errorMessage } from "#lib/services/error-message.ts";
  import {
    prepareVaultNavigation,
    setMasterKey,
    setVaultUnlockKey,
  } from "#lib/stores/vault.svelte.ts";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import { Checkbox } from "#lib/components/ui/checkbox/index.js";
  import { Separator } from "#lib/components/ui/separator/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import * as ToggleGroup from "#lib/components/ui/toggle-group/index.js";
  import { assertTwoFactorPasskeyCredential } from "#lib/services/passkeys.ts";
  import {
    Eye,
    EyeOff,
    ShieldAlert,
    ShieldCheck,
    KeyRound,
    Mail,
    Fingerprint,
  } from "@lucide/svelte";
  import TurnstileWidget from "#lib/components/turnstile-widget.svelte";
  import { readDevLoginCredentials } from "#lib/services/dev-login.ts";
  import { prefillDemoLogin } from "#lib/services/demo-login.ts";
  import { allowsRoutePreload } from "#lib/services/route-preload.ts";
  import LanguageSwitcher from "#lib/components/LanguageSwitcher.svelte";
  import ThemeToggle from "#lib/components/theme-toggle.svelte";
  import { match } from "ts-pattern";
  import {
    createDeviceLoginRequest,
    exchangeApprovedDeviceLogin,
    pollDeviceLoginRequest,
    type ApprovedDeviceLogin,
    type DeviceLoginRequest,
  } from "#lib/services/auth-requests.ts";
  import { setMemoryAccessToken } from "#lib/services/rpc.ts";

  let email = $state("");
  let password = $state("");
  let showPassword = $state(false);
  let loading = $state(false);
  let error = $state("");
  let emailChanged = $state(false);
  let passkeyChanged = $state(false);
  let hintStatus = $state<"idle" | "sending" | "requested">("idle");
  let twoFactorRequired = $state(false);
  let twoFactorToken = $state("");
  let rememberDevice = $state(false);
  let twoFactorProvider = $state<"0" | "1" | "3" | "8">("0");
  let availableTwoFactorProviders = $state<string[]>([]);
  let newDeviceRequired = $state(false);
  let newDeviceOtp = $state("");
  let emailCodeStatus = $state<"idle" | "sending" | "requested">("idle");
  let passkeyUnlock = $state<
    | (MasterPasswordKdf & {
        email: string;
        profileKey: string;
      })
    | null
  >(null);
  let passkeyPassword = $state("");
  let twoFactorPasskeyChallenge = $state<{
    options: unknown;
    token: string;
  } | null>(null);
  let turnstileEnabled = $state(false);
  let turnstileSiteKey = $state<string | null>(null);
  let turnstileToken = $state("");
  let turnstileLoading = $state(true);
  let turnstileWidget = $state<{ reset(): void } | null>(null);
  let deviceLoginRequest = $state<DeviceLoginRequest | null>(null);
  let approvedDeviceLogin = $state<ApprovedDeviceLogin | null>(null);
  let deviceLoginGeneration = 0;
  let credentialsTouched = false;

  onMount(() => {
    const reason = new URLSearchParams(location.search).get("reason");
    emailChanged = reason === "email-changed";
    passkeyChanged = reason === "passkey-changed";
    // This is the next destination for every login method. Download its code
    // while the user enters credentials instead of waiting for authentication.
    email ||= pendingEmergencyInvitation()?.email ?? pendingOrganizationInvitation()?.email ?? "";
    const destination = vaultAfterLogin();
    if (allowsRoutePreload())
      void preloadCode(
        destination === "/vault/settings?tab=security" ? "/vault/settings" : destination,
      ).catch(() => undefined);
    void initializeLogin();
    const controller = new AbortController();
    void prefillDemoLogin(
      () =>
        !credentialsTouched &&
        !email &&
        !password &&
        !loading &&
        !deviceLoginRequest &&
        !passkeyUnlock,
      (credentials) => {
        email = credentials.email;
        password = credentials.password;
      },
      controller.signal,
    );
    return () => controller.abort();
  });

  onDestroy(() => {
    deviceLoginGeneration += 1;
  });

  async function initializeLogin() {
    try {
      const config = await getTurnstileConfigApi();
      turnstileEnabled = config.enabled;
      turnstileSiteKey = config.siteKey;
      if (config.enabled && !config.siteKey) error = m.login_turnstile_missing();
    } catch {
      error = m.login_config_error();
      return;
    } finally {
      turnstileLoading = false;
    }

    const credentials = import.meta.env.DEV ? readDevLoginCredentials(true, import.meta.env) : null;
    if (credentials && !turnstileEnabled) {
      email = credentials.email;
      password = credentials.password;
      await submitPasswordLogin();
    }
  }

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    await submitPasswordLogin();
  }

  async function sendPasswordHint() {
    if (hintStatus === "sending" || !email.trim()) return;
    hintStatus = "sending";
    error = "";
    try {
      await requestPasswordHint(email);
      hintStatus = "requested";
    } catch (caught) {
      hintStatus = "idle";
      error = errorMessage(caught, m.login_hint_request_failed());
    }
  }

  function applyTwoFactorChallenge(caught: unknown) {
    twoFactorRequired = true;
    twoFactorPasskeyChallenge = twoFactorPasskeyChallengeFromError(caught);
    availableTwoFactorProviders = twoFactorProvidersFromError(caught);
    twoFactorProvider = availableTwoFactorProviders.includes("0")
      ? "0"
      : availableTwoFactorProviders.includes("3")
        ? "3"
        : availableTwoFactorProviders.includes("1")
          ? "1"
          : "8";
  }

  function clearLoginChallenges() {
    twoFactorRequired = false;
    twoFactorToken = "";
    rememberDevice = false;
    twoFactorPasskeyChallenge = null;
    availableTwoFactorProviders = [];
    newDeviceRequired = false;
    newDeviceOtp = "";
    emailCodeStatus = "idle";
  }

  async function sendEmailCode() {
    if (emailCodeStatus === "sending") return;
    const deviceRequest = approvedDeviceLogin?.request;
    if (!deviceRequest && !password) {
      error = m.login_credentials_required();
      return;
    }
    emailCodeStatus = "sending";
    error = "";
    try {
      if (newDeviceRequired) await requestNewDeviceEmailCode(email, password);
      else
        await requestLoginEmailCode(deviceRequest?.email ?? email, deviceRequest ?? { password });
      emailCodeStatus = "requested";
    } catch (caught) {
      emailCodeStatus = "idle";
      error = errorMessage(caught, m.ui_action_failed());
    }
  }

  async function submitPasswordLogin() {
    if (approvedDeviceLogin) {
      await completeApprovedDeviceLogin();
      return;
    }
    if (!email || !password) {
      error = m.login_credentials_required();
      return;
    }
    if (turnstileEnabled && !turnstileToken) {
      error = m.login_verify_required();
      return;
    }

    cancelDeviceLogin();
    loading = true;
    error = "";

    try {
      const { masterKey } = await login(
        email,
        password,
        twoFactorRequired
          ? { token: twoFactorToken, provider: twoFactorProvider, remember: rememberDevice }
          : undefined,
        turnstileToken || undefined,
        newDeviceRequired ? newDeviceOtp : undefined,
      );
      setMasterKey(masterKey);
      await prepareVaultNavigation();
      await goto(vaultAfterLogin());
    } catch (caught) {
      const deviceStatus = newDeviceVerificationStatus(caught);
      if (isTwoFactorRequiredError(caught)) {
        clearLoginChallenges();
        applyTwoFactorChallenge(caught);
      } else if (deviceStatus) {
        newDeviceRequired = true;
        newDeviceOtp = "";
        if (deviceStatus === "invalid") error = m.login_email_code_invalid();
      } else error = errorMessage(caught, m.login_failed_credentials());
      if (turnstileEnabled) turnstileWidget?.reset();
    } finally {
      loading = false;
    }
  }

  async function completeApprovedDeviceLogin() {
    if (!approvedDeviceLogin || !twoFactorToken.trim()) {
      error = m.login_code_required();
      return;
    }
    loading = true;
    error = "";
    const generation = deviceLoginGeneration;
    try {
      const result = await exchangeApprovedDeviceLogin(approvedDeviceLogin, {
        token: twoFactorToken,
        provider: twoFactorProvider,
        remember: rememberDevice,
      });
      if (generation !== deviceLoginGeneration) return;
      setMemoryAccessToken(result.accessToken);
      setVaultUnlockKey(result.vaultKey);
      approvedDeviceLogin = null;
      await prepareVaultNavigation();
      await goto(vaultAfterLogin());
    } catch (caught) {
      if (generation === deviceLoginGeneration)
        error = errorMessage(caught, m.login_two_factor_failed());
    } finally {
      if (generation === deviceLoginGeneration) loading = false;
    }
  }

  async function completeTwoFactorPasskey() {
    if (!twoFactorPasskeyChallenge) return;
    loading = true;
    error = "";
    const generation = deviceLoginGeneration;
    try {
      const assertion = await assertTwoFactorPasskeyCredential(twoFactorPasskeyChallenge);
      if (generation !== deviceLoginGeneration) return;
      if (approvedDeviceLogin) {
        const result = await exchangeApprovedDeviceLogin(approvedDeviceLogin, {
          provider: "7",
          token: JSON.stringify(assertion),
          remember: rememberDevice,
        });
        if (generation !== deviceLoginGeneration) return;
        setMemoryAccessToken(result.accessToken);
        setVaultUnlockKey(result.vaultKey);
        approvedDeviceLogin = null;
        await prepareVaultNavigation();
        await goto(vaultAfterLogin());
        return;
      }
      const { masterKey } = await login(
        email,
        password,
        { provider: "7", token: JSON.stringify(assertion), remember: rememberDevice },
        turnstileToken || undefined,
      );
      setMasterKey(masterKey);
      await prepareVaultNavigation();
      await goto(vaultAfterLogin());
    } catch (value) {
      if (generation === deviceLoginGeneration) {
        error = value instanceof Error ? value.message : m.login_security_key_failed();
        if (turnstileEnabled) turnstileWidget?.reset();
      }
    } finally {
      if (generation === deviceLoginGeneration) loading = false;
    }
  }

  async function handlePasskeyLogin() {
    cancelDeviceLogin();
    loading = true;
    error = "";
    try {
      const result = await loginWithPasskeyApi();
      if (result.vaultKey) {
        setVaultUnlockKey(result.vaultKey);
        await prepareVaultNavigation();
        await goto(vaultAfterLogin());
        return;
      }
      if (!result.masterPasswordUnlock?.email || !result.masterPasswordUnlock.profileKey)
        throw new Error(m.login_passkey_no_unlock());
      passkeyUnlock = result.masterPasswordUnlock;
    } catch (err) {
      error = err instanceof Error ? err.message : m.login_passkey_failed();
    } finally {
      loading = false;
    }
  }

  async function completePasskeyUnlock() {
    if (!passkeyUnlock || !passkeyPassword) return;
    loading = true;
    try {
      setMasterKey(await deriveMasterKey(passkeyPassword, passkeyUnlock.email, passkeyUnlock));
      await prepareVaultNavigation();
      await goto(vaultAfterLogin());
    } catch (err) {
      error = err instanceof Error ? err.message : m.login_password_incorrect();
    } finally {
      loading = false;
    }
  }

  async function startDeviceLogin() {
    if (deviceLoginRequest) return;
    if (!email.trim()) {
      error = m.login_email_required();
      return;
    }
    loading = true;
    error = "";
    clearLoginChallenges();
    const generation = ++deviceLoginGeneration;
    try {
      const request = await createDeviceLoginRequest(email);
      if (generation !== deviceLoginGeneration) return;
      deviceLoginRequest = request;
      loading = false;
      while (generation === deviceLoginGeneration && deviceLoginRequest?.id === request.id) {
        await new Promise((resolve) => setTimeout(resolve, 4_000));
        if (generation !== deviceLoginGeneration || deviceLoginRequest?.id !== request.id) break;
        const result = await pollDeviceLoginRequest(request);
        if (generation !== deviceLoginGeneration) return;
        if (result === "pending") continue;
        if (result === "declined") {
          deviceLoginRequest = null;
          error = m.login_device_rejected();
          return;
        }
        try {
          const exchanged = await exchangeApprovedDeviceLogin(result);
          if (generation !== deviceLoginGeneration) return;
          setMemoryAccessToken(exchanged.accessToken);
          setVaultUnlockKey(exchanged.vaultKey);
          deviceLoginRequest = null;
          await prepareVaultNavigation();
          await goto(vaultAfterLogin());
          return;
        } catch (caught) {
          if (!isTwoFactorRequiredError(caught)) throw caught;
          approvedDeviceLogin = result;
          deviceLoginRequest = null;
          applyTwoFactorChallenge(caught);
          return;
        }
      }
    } catch (caught) {
      if (generation === deviceLoginGeneration) {
        deviceLoginRequest = null;
        error = errorMessage(caught, m.login_device_failed());
      }
    } finally {
      if (generation === deviceLoginGeneration) loading = false;
    }
  }

  function cancelDeviceLogin() {
    const wasApproved = approvedDeviceLogin !== null;
    deviceLoginGeneration += 1;
    deviceLoginRequest = null;
    approvedDeviceLogin = null;
    if (wasApproved) {
      clearLoginChallenges();
      error = "";
    }
  }
</script>

<svelte:head>
  <title>{m.login_page_title()}</title>
</svelte:head>

<div class="flex min-h-screen items-center justify-center bg-muted/30 p-4">
  <div class="absolute right-4 top-4 flex items-center gap-1">
    <LanguageSwitcher /><ThemeToggle />
  </div>
  <Card.Root class="w-full max-w-md shadow-lg">
    <Card.Header class="items-center gap-2 text-center">
      <div
        class="mb-2 flex size-12 items-center justify-center rounded-xl bg-primary/10 text-primary"
      >
        <KeyRound class="size-6" />
      </div>
      <Card.Title class="text-2xl font-bold tracking-tight">{m.login_title()}</Card.Title>
      <Card.Description>{m.login_description()}</Card.Description>
    </Card.Header>

    <Card.Content>
      {#if emailChanged}
        <Alert.Root class="mb-4">
          <Alert.Description>{m.ui_account_email_changed_login()}</Alert.Description>
        </Alert.Root>
      {/if}
      {#if passkeyChanged}
        <Alert.Root class="mb-4">
          <Alert.Description>{m.login_passkey_changed()}</Alert.Description>
        </Alert.Root>
      {/if}
      {#if error}
        <Alert.Root variant="destructive" class="mb-4">
          <ShieldAlert /><Alert.Title>{m.login_error_title()}</Alert.Title><Alert.Description>
            {error}
          </Alert.Description>
        </Alert.Root>
      {/if}

      <form onsubmit={handleSubmit} oninput={() => (credentialsTouched = true)}>
        <Field.Group>
          <Field.Field>
            <Field.Label for="email">{m.login_email()}</Field.Label>
            <div class="relative">
              <span class="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground">
                <Mail class="size-4" />
              </span>
              <Input
                id="email"
                type="email"
                placeholder="name@example.com"
                bind:value={email}
                oninput={() => {
                  if (hintStatus === "requested") hintStatus = "idle";
                  cancelDeviceLogin();
                  clearLoginChallenges();
                }}
                disabled={loading || emailCodeStatus === "sending" || !!approvedDeviceLogin}
                class="pl-10"
                required
              />
            </div>
          </Field.Field>

          {#if twoFactorRequired}
            {#if approvedDeviceLogin}
              <Field.Description>
                {m.login_approved_description()}
              </Field.Description>
            {/if}
            <Field.Field>
              <Field.Label for="two-factor-token">
                {match(twoFactorProvider)
                  .with("0", () => m.login_code())
                  .with("1", () => m.login_email_code())
                  .with("3", () => "YubiKey OTP")
                  .otherwise(() => m.login_recovery_code())}
              </Field.Label><ToggleGroup.Root
                type="single"
                size="sm"
                variant="outline"
                value={twoFactorProvider}
                onValueChange={(value) => {
                  if (value) {
                    twoFactorProvider = value as typeof twoFactorProvider;
                    twoFactorToken = "";
                    emailCodeStatus = "idle";
                  }
                }}
              >
                {#if availableTwoFactorProviders.includes("0")}<ToggleGroup.Item value="0">
                    {m.login_authenticator()}
                  </ToggleGroup.Item>{/if}
                {#if availableTwoFactorProviders.includes("1")}<ToggleGroup.Item value="1">
                    {m.ui_email()}
                  </ToggleGroup.Item>{/if}
                {#if availableTwoFactorProviders.includes("3")}<ToggleGroup.Item value="3">
                    YubiKey
                  </ToggleGroup.Item>{/if}<ToggleGroup.Item value="8">
                  {m.login_recovery_code()}
                </ToggleGroup.Item>
              </ToggleGroup.Root><Input
                id="two-factor-token"
                bind:value={twoFactorToken}
                inputmode={twoFactorProvider === "0" || twoFactorProvider === "1"
                  ? "numeric"
                  : "text"}
                autocomplete="one-time-code"
                maxlength={64}
                required
              />
            </Field.Field>
            <Field.Field orientation="horizontal">
              <Checkbox id="remember-two-factor-device" bind:checked={rememberDevice} disabled={loading} />
              <Field.Label for="remember-two-factor-device">{m.login_remember_two_factor_device()}</Field.Label>
            </Field.Field>
            {#if twoFactorPasskeyChallenge}<Button
                type="button"
                variant="outline"
                class="w-full"
                onclick={completeTwoFactorPasskey}
                disabled={loading || (turnstileEnabled && !turnstileToken)}
              >
                <Fingerprint data-icon="inline-start" />{m.login_security_key()}
              </Button>{/if}
            {#if approvedDeviceLogin}
              <Button
                type="button"
                variant="ghost"
                class="w-full"
                onclick={cancelDeviceLogin}
                disabled={loading}
              >
                {m.login_cancel_device()}
              </Button>
            {/if}
          {/if}

          {#if !approvedDeviceLogin}
            <Field.Field>
              <Field.Label for="password">{m.login_master_password()}</Field.Label>
              <div class="relative">
                <span class="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground">
                  <KeyRound class="size-4" />
                </span>
                <Input
                  id="password"
                  type={showPassword ? "text" : "password"}
                  placeholder="••••••••••••"
                  bind:value={password}
                  disabled={loading || emailCodeStatus === "sending"}
                  oninput={clearLoginChallenges}
                  class="pl-10 pr-10"
                  required
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  class="absolute right-1 top-1/2 -translate-y-1/2"
                  onclick={() => (showPassword = !showPassword)}
                  aria-label={showPassword ? m.login_hide_password() : m.login_show_password()}
                >
                  {#if showPassword}
                    <EyeOff data-icon />
                  {:else}
                    <Eye data-icon />
                  {/if}
                </Button>
              </div>
              {#if !twoFactorRequired && !newDeviceRequired}
                <Button
                  type="button"
                  variant="link"
                  size="sm"
                  class="w-fit px-0"
                  onclick={sendPasswordHint}
                  disabled={loading || !email.trim() || hintStatus !== "idle"}
                >
                  {m.login_send_password_hint()}
                </Button>
                {#if hintStatus === "requested"}
                  <Field.Description role="status">
                    {m.login_password_hint_requested()}
                  </Field.Description>
                {/if}
              {/if}
            </Field.Field>
          {/if}

          {#if newDeviceRequired}
            <Field.Field>
              <Field.Label for="new-device-code">{m.login_email_code()}</Field.Label>
              <Field.Description>{m.login_new_device_code_description()}</Field.Description>
              <Input
                id="new-device-code"
                bind:value={newDeviceOtp}
                inputmode="numeric"
                autocomplete="one-time-code"
                pattern="[0-9]{6}"
                maxlength={6}
                required
              />
            </Field.Field>
          {/if}
          {#if newDeviceRequired || (twoFactorRequired && twoFactorProvider === "1")}
            <Button
              type="button"
              variant="outline"
              onclick={sendEmailCode}
              disabled={loading || emailCodeStatus === "sending"}
            >
              {m.login_request_email_code()}
            </Button>
            {#if emailCodeStatus === "requested"}
              <Field.Description role="status">{m.login_email_code_requested()}</Field.Description>
            {/if}
          {/if}

          {#if turnstileEnabled && turnstileSiteKey && !approvedDeviceLogin}
            <TurnstileWidget
              bind:this={turnstileWidget}
              siteKey={turnstileSiteKey}
              onToken={(token) => {
                turnstileToken = token;
              }}
              onError={() => {
                error = m.login_turnstile_failed();
              }}
            />
          {/if}

          <Button
            type="submit"
            class="w-full mt-2"
            disabled={loading ||
              emailCodeStatus === "sending" ||
              turnstileLoading ||
              (!approvedDeviceLogin && turnstileEnabled && !turnstileToken)}
          >
            {#if loading}
              <Spinner data-icon="inline-start" />
              {m.login_decrypting()}
            {:else}
              {approvedDeviceLogin ? m.login_complete_two_factor() : m.login_unlock()}
            {/if}
          </Button>
        </Field.Group>
      </form>

      <div class="my-4 flex items-center gap-3 text-xs text-muted-foreground">
        <Separator class="flex-1" />{m.login_or()}<Separator class="flex-1" />
      </div>
      <Button
        type="button"
        variant="outline"
        class="w-full"
        onclick={handlePasskeyLogin}
        disabled={loading}
      >
        <Fingerprint data-icon="inline-start" />{m.login_passkey()}
      </Button>
      <Button
        type="button"
        variant="outline"
        class="mt-2 w-full"
        onclick={startDeviceLogin}
        disabled={loading || !!deviceLoginRequest || !!approvedDeviceLogin || !email.trim()}
      >
        <ShieldCheck data-icon="inline-start" />{m.login_device()}
      </Button>

      {#if deviceLoginRequest}
        <div class="mt-4 rounded-md border p-4 text-center">
          <p class="text-sm font-medium">{m.login_approve_elsewhere()}</p>
          <p class="mt-1 text-xs text-muted-foreground">{m.login_compare_phrase()}</p>
          <code class="mt-3 block break-words text-sm font-semibold">
            {deviceLoginRequest.fingerprintPhrase}
          </code>
          <div class="mt-4 flex items-center justify-center gap-2 text-xs text-muted-foreground">
            <Spinner class="size-3.5" />{m.login_wait_approval()}
          </div>
          <Button class="mt-3" type="button" size="sm" variant="ghost" onclick={cancelDeviceLogin}>
            {m.login_cancel()}
          </Button>
        </div>
      {/if}

      {#if passkeyUnlock}
        <form
          class="mt-4 rounded-md border p-3"
          onsubmit={(event) => {
            event.preventDefault();
            void completePasskeyUnlock();
          }}
        >
          <Field.Group>
            <Field.Description>
              {m.login_passkey_unlock_description()}
            </Field.Description><Field.Field>
              <Field.Label for="passkey-password">{m.login_master_password()}</Field.Label><Input
                id="passkey-password"
                type="password"
                bind:value={passkeyPassword}
                autocomplete="current-password"
                required
              />
            </Field.Field><Button class="w-full" type="submit" disabled={loading}>
              {m.login_unlock_vault()}
            </Button>
          </Field.Group>
        </form>
      {/if}
    </Card.Content>

    <Card.Footer class="flex flex-col items-center border-t py-4 gap-2">
      <div class="flex flex-wrap justify-center gap-x-4 gap-y-2 text-sm font-medium text-primary">
        <a href="/recover-2fa" class="hover:underline">{m.login_recover()}</a>
        <a href="/recover-delete" class="hover:underline">{m.ui_account_delete_by_email()}</a>
      </div>
      <p class="text-sm text-muted-foreground">
        {m.login_no_account()}
        <a href="/register" class="text-primary font-medium hover:underline">
          {m.login_register()}
        </a>
      </p>
    </Card.Footer>
  </Card.Root>
</div>
