<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Badge } from "#lib/components/ui/badge/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Dialog from "#lib/components/ui/dialog/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import type { AccountProfile } from "#lib/services/account-types.ts";
  import {
    disableEmailTwoFactorApi,
    enableEmailTwoFactorApi,
    getEmailTwoFactorApi,
    sendEmailTwoFactorSetupApi,
    setNewDeviceVerificationApi,
  } from "#lib/services/api-two-factor.ts";
  import { deriveMasterKey, deriveMasterPasswordHash } from "#lib/services/crypto.ts";
  import { errorMessage } from "#lib/services/error-message.ts";

  let {
    profile,
    onCopy,
    onSessionRevoked,
  }: {
    profile: AccountProfile;
    onCopy: (value: string) => void | Promise<void>;
    onSessionRevoked: (reason: string) => void | Promise<void>;
  } = $props();

  let open = $state(false);
  let action = $state<"email" | "device">("email");
  let step = $state<"password" | "email" | "code" | "recovery">("password");
  let busy = $state(false);
  let error = $state("");
  let password = $state("");
  let address = $state("");
  let code = $state("");
  let recoveryCode = $state("");
  let verificationToken = $state("");
  let emailEnabled = $state(false);
  let devicePreference = $state<boolean>();
  const verifyDevices = $derived(devicePreference ?? profile.verifyDevices === true);

  function begin(next: typeof action) {
    action = next;
    step = "password";
    error = "";
    address = profile.email;
    code = "";
    open = true;
  }

  function changeOpen(next: boolean) {
    if (!next && (busy || step === "recovery")) return;
    open = next;
    if (!next) {
      password = "";
      verificationToken = "";
      code = "";
    }
  }

  async function sendCode() {
    await sendEmailTwoFactorSetupApi(address, verificationToken);
    step = "code";
  }

  async function run(operation: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = "";
    try {
      await operation();
    } catch (caught) {
      error = errorMessage(caught, m.ui_action_failed());
    } finally {
      busy = false;
    }
  }

  async function logInAgain() {
    verificationToken = "";
    recoveryCode = "";
    open = false;
    await onSessionRevoked("two-factor-updated");
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    await run(async () => {
      if (step === "password") {
        const key = await deriveMasterKey(
          password,
          profile.masterPasswordSalt ?? profile.email,
          profile,
        );
        const secret = await deriveMasterPasswordHash(key, password);
        if (action === "device") {
          const next = !verifyDevices;
          await setNewDeviceVerificationApi(next, secret);
          devicePreference = next;
          open = false;
        } else {
          const settings = await getEmailTwoFactorApi(secret);
          verificationToken = settings.userVerificationToken;
          emailEnabled = settings.enabled;
          address = settings.email ?? profile.email;
          step = "email";
        }
        password = "";
      } else if (step === "email") {
        await sendCode();
      } else if (step === "code") {
        const updated = await enableEmailTwoFactorApi(address, code, verificationToken);
        verificationToken = "";
        code = "";
        recoveryCode = updated.recoveryCode;
        step = "recovery";
      } else {
        await logInAgain();
      }
    });
  }

  async function disable() {
    await run(async () => {
      await disableEmailTwoFactorApi(verificationToken);
      await logInAgain();
    });
  }
</script>

<Card.Root>
  <Card.Header>
    <Card.Title>{m.ui_email_two_factor()}</Card.Title>
    <Card.Description>{m.ui_email_two_factor_description()}</Card.Description>
  </Card.Header>
  <Card.Content class="flex flex-wrap items-center gap-3">
    <Badge variant={profile.twoFactorEmailEnabled ? "default" : "secondary"}>
      {profile.twoFactorEmailEnabled ? m.ui_enabled() : m.ui_not_enabled()}
    </Badge>
    <Button variant="outline" onclick={() => begin("email")}>
      {m.ui_manage_email_two_factor()}
    </Button>
  </Card.Content>
</Card.Root>

{#if profile.newDeviceEmailAvailable}
  <Card.Root>
    <Card.Header>
      <Card.Title>{m.ui_new_device_verification()}</Card.Title>
      <Card.Description>{m.ui_new_device_verification_description()}</Card.Description>
    </Card.Header>
    <Card.Content class="flex flex-wrap items-center gap-3">
      <Badge variant={verifyDevices ? "default" : "secondary"}>
        {verifyDevices ? m.ui_enabled() : m.ui_not_enabled()}
      </Badge>
      <Button variant="outline" onclick={() => begin("device")}>
        {verifyDevices ? m.ui_turn_off_device_verification() : m.ui_turn_on_device_verification()}
      </Button>
    </Card.Content>
  </Card.Root>
{/if}

<Dialog.Root {open} onOpenChange={changeOpen}>
  <Dialog.Content showCloseButton={!busy && step !== "recovery"}>
    <Dialog.Header>
      <Dialog.Title>
        {step === "recovery"
          ? m.ui_save_your_recovery_code()
          : action === "device"
            ? m.ui_new_device_verification()
            : m.ui_email_two_factor()}
      </Dialog.Title>
      <Dialog.Description>
        {step === "password"
          ? m.ui_login_email_confirm_password()
          : step === "code"
            ? m.ui_email_two_factor_code_sent({ email: address })
            : step === "recovery"
              ? m.ui_email_save_recovery_description()
              : m.ui_email_two_factor_description()}
      </Dialog.Description>
    </Dialog.Header>

    {#if error}
      <Alert.Root variant="destructive"><Alert.Description>{error}</Alert.Description></Alert.Root>
    {/if}

    <form onsubmit={submit}>
      <Field.Group>
        {#if step === "password"}
          <Field.Field>
            <Field.Label for="login-email-password">{m.login_master_password()}</Field.Label>
            <Input
              id="login-email-password"
              type="password"
              autocomplete="current-password"
              bind:value={password}
              disabled={busy}
              required
            />
          </Field.Field>
        {:else if step === "email"}
          <Field.Field>
            <Field.Label for="two-factor-email">{m.ui_email()}</Field.Label>
            <Input
              id="two-factor-email"
              type="email"
              maxlength={254}
              bind:value={address}
              disabled={busy}
              required
            />
          </Field.Field>
        {:else if step === "code"}
          <Field.Field>
            <Field.Label for="two-factor-email-code">{m.login_email_code()}</Field.Label>
            <Input
              id="two-factor-email-code"
              inputmode="numeric"
              autocomplete="one-time-code"
              pattern="[0-9]{6}"
              maxlength={6}
              bind:value={code}
              disabled={busy}
              required
            />
          </Field.Field>
        {:else}
          <Field.Field>
            <Field.Label for="email-recovery-code">{m.login_recovery_code()}</Field.Label>
            <div class="flex gap-2">
              <Input id="email-recovery-code" value={recoveryCode} readonly class="font-mono" />
              <Button type="button" variant="outline" onclick={() => onCopy(recoveryCode)}>
                {m.ui_copy()}
              </Button>
            </div>
          </Field.Field>
        {/if}

        <Dialog.Footer>
          {#if step === "email" && emailEnabled}
            <Button type="button" variant="destructive" onclick={disable} disabled={busy}>
              {m.ui_turn_off_email_two_factor()}
            </Button>
          {:else if step === "code"}
            <Button type="button" variant="outline" onclick={() => run(sendCode)} disabled={busy}>
              {m.login_request_email_code()}
            </Button>
          {/if}
          <Button type="submit" disabled={busy}>
            {step === "recovery"
              ? m.ui_save_and_log_in_again()
              : step === "email"
                ? m.login_request_email_code()
                : step === "code" || action === "device"
                  ? m.ui_save()
                  : m.ui_continue()}
          </Button>
        </Dialog.Footer>
      </Field.Group>
    </form>
  </Dialog.Content>
</Dialog.Root>
