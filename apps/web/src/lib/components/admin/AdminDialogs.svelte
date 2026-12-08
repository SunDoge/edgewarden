<script lang="ts">
  import { ShieldAlert } from "@lucide/svelte";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import * as AlertDialog from "#lib/components/ui/alert-dialog/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Dialog from "#lib/components/ui/dialog/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import PasswordInput from "#lib/components/PasswordInput.svelte";
  import * as m from "#lib/paraglide/messages.js";
  import type { AdminUser } from "#lib/services/admin-types.ts";

  let {
    confirmationOpen,
    confirmationError,
    masterPassword = $bindable(""),
    deleteUser = $bindable<AdminUser | null>(null),
    busy,
    onCloseConfirmation,
    onConfirmOperation,
    onConfirmDeleteUser,
  }: {
    confirmationOpen: boolean;
    confirmationError: string | null;
    masterPassword: string;
    deleteUser: AdminUser | null;
    busy: boolean;
    onCloseConfirmation: () => void;
    onConfirmOperation: () => void;
    onConfirmDeleteUser: () => void;
  } = $props();
</script>

<Dialog.Root
  open={confirmationOpen}
  onOpenChange={(open) => {
    if (!open) onCloseConfirmation();
  }}
>
  <Dialog.Content class="sm:max-w-md">
    <form
      class="flex flex-col gap-4"
      onsubmit={(event) => {
        event.preventDefault();
        onConfirmOperation();
      }}
    >
      <Dialog.Header>
        <Dialog.Title>{m.ui_confirm_action()}</Dialog.Title>
        <Dialog.Description>
          {m.ui_sensitive_administrative_actions_require_your_master_password_again()}
        </Dialog.Description>
      </Dialog.Header>
      {#if confirmationError}
        <Alert.Root variant="destructive">
          <ShieldAlert />
          <Alert.Title>{m.ui_administrative_action_failed()}</Alert.Title>
          <Alert.Description>{confirmationError}</Alert.Description>
        </Alert.Root>
      {/if}
      <Field.Group>
        <Field.Field data-invalid={Boolean(confirmationError)}>
          <Field.Label for="admin-password">{m.ui_current_master_password()}</Field.Label>
          <PasswordInput
            id="admin-password"
            bind:value={masterPassword}
            autocomplete="current-password"
            aria-invalid={Boolean(confirmationError)}
            autofocus
          />
          <Field.Description>
            {m.ui_used_only_to_derive_a_verification_hash_in_your_browser_it_is_not_saved()}
          </Field.Description>
        </Field.Field>
      </Field.Group>
      <Dialog.Footer>
        <Button type="button" variant="outline" onclick={onCloseConfirmation} disabled={busy}>
          {m.login_cancel()}
        </Button>
        <Button type="submit" disabled={busy || !masterPassword}>
          {m.ui_confirm()}
        </Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>

<AlertDialog.Root
  open={deleteUser !== null}
  onOpenChange={(open) => {
    if (!open) deleteUser = null;
  }}
>
  <AlertDialog.Content>
    <AlertDialog.Header>
      <AlertDialog.Title>{m.ui_permanently_delete_user()}</AlertDialog.Title>
      <AlertDialog.Description>
        {m.ui_permanently_delete_value_and_all_their_vault_data_devices_and_sessions_this_cann({
          value0: deleteUser?.email ?? "",
        })}
      </AlertDialog.Description>
    </AlertDialog.Header>
    <AlertDialog.Footer>
      <AlertDialog.Cancel>{m.login_cancel()}</AlertDialog.Cancel>
      <AlertDialog.Action
        class="bg-destructive text-destructive-foreground hover:bg-destructive/90"
        onclick={onConfirmDeleteUser}
      >
        {m.ui_confirm_deletion()}
      </AlertDialog.Action>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
