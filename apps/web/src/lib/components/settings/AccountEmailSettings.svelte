<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Dialog from "#lib/components/ui/dialog/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Badge } from "#lib/components/ui/badge/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import { rewrapUserKeyForMasterPassword } from "#lib/services/crypto.ts";
  import { deriveAccountPasswordHash } from "#lib/services/api-auth.ts";
  import {
    changeAccountEmail,
    requestAccountEmailChange,
    requestAccountEmailVerification,
  } from "#lib/services/api-account.ts";
  import type { AccountProfile } from "#lib/services/account-types.ts";
  import { errorMessage } from "#lib/services/error-message.ts";

  let { profile, onChanged }: { profile: AccountProfile; onChanged: () => Promise<void> } = $props();
  let open = $state(false);
  let busy = $state(false);
  let message = $state("");
  let error = $state("");
  let newEmail = $state("");
  let password = $state("");
  let credentials = $state<{
    masterPasswordHash: string;
    newMasterPasswordHash?: string;
    key?: string;
  } | null>(null);
  let code = $state("");
  let sent = $state(false);

  function reset() {
    newEmail = "";
    password = "";
    credentials = null;
    code = "";
    sent = false;
    error = "";
  }

  async function sendVerification() {
    busy = true;
    error = "";
    message = "";
    try {
      await requestAccountEmailVerification();
      message = m.ui_account_email_verification_queued();
    } catch (caught) {
      error = errorMessage(caught, m.ui_action_failed());
    } finally {
      busy = false;
    }
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = "";
    try {
      if (!sent) {
        newEmail = newEmail.trim().toLowerCase();
        if (profile.privateKey?.startsWith("7.")) {
          credentials = { masterPasswordHash: await deriveAccountPasswordHash(profile.email, password) };
        } else {
          const wrapped = await rewrapUserKeyForMasterPassword({
            email: profile.masterPasswordSalt ?? profile.email,
            nextSalt: newEmail,
            currentPassword: password,
            newPassword: password,
            kdf: profile,
            profileKey: profile.key,
          });
          credentials = {
            masterPasswordHash: wrapped.currentMasterPasswordHash,
            newMasterPasswordHash: wrapped.newMasterPasswordHash,
            key: wrapped.protectedUserKey,
          };
        }
        password = "";
        await requestAccountEmailChange(newEmail, credentials.masterPasswordHash);
        sent = true;
      } else if (credentials) {
        await changeAccountEmail({
          newEmail,
          token: code,
          ...credentials,
        });
        open = false;
        reset();
        await onChanged();
      }
    } catch (caught) {
      error = errorMessage(caught, m.ui_action_failed());
    } finally {
      busy = false;
    }
  }

  async function resendCode() {
    if (busy || !credentials) return;
    busy = true;
    error = "";
    code = "";
    try {
      await requestAccountEmailChange(newEmail, credentials.masterPasswordHash);
      message = m.ui_account_email_change_code_queued();
    } catch (caught) {
      error = errorMessage(caught, m.ui_action_failed());
    } finally {
      busy = false;
    }
  }
</script>

<Card.Root>
  <Card.Header>
    <Card.Title>{m.ui_account_email()}</Card.Title>
    <Card.Description class="break-words">{profile.email}</Card.Description>
  </Card.Header>
  <Card.Content class="flex flex-col gap-3">
    <div>
      <Badge variant={profile.emailVerified ? "default" : "secondary"}>
        {profile.emailVerified ? m.ui_account_email_verified() : m.ui_account_email_unverified()}
      </Badge>
    </div>
    {#if error && !open}
      <Alert.Root variant="destructive"><Alert.Description>{error}</Alert.Description></Alert.Root>
    {/if}
    {#if message}<p role="status" class="text-sm text-muted-foreground">{message}</p>{/if}
    <div class="flex flex-wrap gap-2">
      {#if !profile.emailVerified}
        <Button variant="outline" onclick={sendVerification} disabled={busy}>{m.ui_account_email_verify()}</Button>
      {/if}
      <Button variant="outline" onclick={() => { reset(); message = ""; open = true; }} disabled={busy}>{m.ui_account_email_change()}</Button>
    </div>
  </Card.Content>
</Card.Root>

<Dialog.Root bind:open onOpenChange={(value) => { if (!value) reset(); }}>
  <Dialog.Content showCloseButton={!busy} escapeKeydownBehavior={busy ? "ignore" : "close"} interactOutsideBehavior={busy ? "ignore" : "close"}>
    <Dialog.Header>
      <Dialog.Title>{m.ui_account_email_change()}</Dialog.Title>
      <Dialog.Description>
        {sent ? m.ui_account_email_code_prompt({ email: newEmail }) : m.ui_account_email_change_description()}
      </Dialog.Description>
    </Dialog.Header>
    <form class="flex flex-col gap-4" onsubmit={save}>
      <Field.Group>
        {#if sent}
          <Field.Field>
            <Field.Label for="account-email-code">{m.ui_send_verification_code()}</Field.Label>
            <Input id="account-email-code" bind:value={code} inputmode="numeric" pattern="[0-9]{6}" maxlength={6} autocomplete="one-time-code" required disabled={busy} />
          </Field.Field>
        {:else}
          <Field.Field>
            <Field.Label for="account-email-new">{m.ui_account_email_new()}</Field.Label>
            <Input id="account-email-new" type="email" autocomplete="email" bind:value={newEmail} required disabled={busy} />
          </Field.Field>
          <Field.Field>
            <Field.Label for="account-email-password">{m.login_master_password()}</Field.Label>
            <Input id="account-email-password" type="password" autocomplete="current-password" bind:value={password} required disabled={busy} />
          </Field.Field>
        {/if}
      </Field.Group>
      {#if error}
        <Alert.Root variant="destructive"><Alert.Description>{error}</Alert.Description></Alert.Root>
      {/if}
      {#if message && sent}<p role="status" class="text-sm text-muted-foreground">{message}</p>{/if}
      <Dialog.Footer>
        {#if sent}
          <Button type="button" variant="ghost" onclick={resendCode} disabled={busy}>{m.ui_send_resend_code()}</Button>
        {/if}
        <Button type="button" variant="outline" onclick={() => { open = false; reset(); }} disabled={busy}>{m.login_cancel()}</Button>
        <Button type="submit" disabled={busy}>{sent ? m.ui_account_email_change() : m.ui_send_email_code()}</Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
