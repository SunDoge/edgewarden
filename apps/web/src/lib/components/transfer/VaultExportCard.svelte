<script lang="ts">
  import { Download, ShieldAlert } from "@lucide/svelte";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import * as AlertDialog from "#lib/components/ui/alert-dialog/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import * as Select from "#lib/components/ui/select/index.js";
  import { Separator } from "#lib/components/ui/separator/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import PasswordInput from "#lib/components/PasswordInput.svelte";
  import * as m from "#lib/paraglide/messages.js";
  import type { ImportFormat } from "./VaultImportCard.svelte";

  export type ExportFormat = ImportFormat | "encrypted_json";

  let {
    exportFormat = $bindable<ExportFormat>("encrypted_json"),
    exportPassword = $bindable(""),
    exportPasswordConfirm = $bindable(""),
    exportConfirmOpen = $bindable(false),
    exporting,
    onExport,
  }: {
    exportFormat: ExportFormat;
    exportPassword: string;
    exportPasswordConfirm: string;
    exportConfirmOpen: boolean;
    exporting: boolean;
    onExport: () => void;
  } = $props();
</script>

<Card.Root>
  <Card.Header>
    <div class="flex items-center gap-3">
      <div
        class="flex size-10 items-center justify-center rounded-lg bg-destructive/10 text-destructive"
      >
        <Download class="size-5" />
      </div>
      <div>
        <Card.Title>{m.ui_export_vault_data()}</Card.Title>
        <Card.Description>{m.ui_back_up_the_items_stored_in_your_vault()}</Card.Description>
      </div>
    </div>
  </Card.Header>
  <Card.Content>
    <Field.Group>
      <Field.Field>
        <Field.Label>{m.ui_export_format()}</Field.Label>
        <Select.Root
          type="single"
          value={exportFormat}
          disabled={exporting}
          onValueChange={(value) => (exportFormat = value as ExportFormat)}
        >
          <Select.Trigger class="w-full">
            {exportFormat === "encrypted_json"
              ? m.ui_bitwarden_encrypted_json_password_protected()
              : exportFormat === "json"
                ? m.ui_bitwarden_json_unencrypted_full_export()
                : exportFormat === "zip"
                  ? m.ui_zip_with_attachments()
                  : m.ui_bitwarden_csv_unencrypted_logins_and_notes()}
          </Select.Trigger>
          <Select.Content>
            <Select.Group>
              <Select.Item value="encrypted_json">
                {m.ui_bitwarden_encrypted_json_password_protected_recommended()}
              </Select.Item>
              <Select.Item value="json">
                {m.ui_bitwarden_json_unencrypted_full_export()}
              </Select.Item>
              <Select.Item value="csv">
                {m.ui_bitwarden_csv_unencrypted_logins_and_notes()}
              </Select.Item>
              <Select.Item value="zip">{m.ui_zip_with_attachments()}</Select.Item>
            </Select.Group>
          </Select.Content>
        </Select.Root>
      </Field.Field>

      {#if exportFormat === "encrypted_json"}
        <Field.Field>
          <Field.Label for="export-password">{m.ui_export_password()}</Field.Label>
          <PasswordInput
            id="export-password"
            autocomplete="new-password"
            bind:value={exportPassword}
            placeholder={m.ui_required_to_restore_this_backup()}
          />
          <Field.Description>
            {m.ui_used_only_for_encryption_in_your_browser_the_server_cannot_recover_this_password()}
          </Field.Description>
        </Field.Field>
        <Field.Field
          data-invalid={Boolean(exportPasswordConfirm && exportPassword !== exportPasswordConfirm)}
        >
          <Field.Label for="export-password-confirm">
            {m.ui_confirm_export_password()}
          </Field.Label>
          <PasswordInput
            id="export-password-confirm"
            autocomplete="new-password"
            bind:value={exportPasswordConfirm}
            aria-invalid={Boolean(
              exportPasswordConfirm && exportPassword !== exportPasswordConfirm,
            )}
          />
          {#if exportPasswordConfirm && exportPassword !== exportPasswordConfirm}
            <Field.Error>{m.ui_the_passwords_do_not_match()}</Field.Error>
          {/if}
        </Field.Field>
      {:else}
        <Alert.Root>
          <ShieldAlert />
          <Alert.Title>{m.ui_security_warning()}</Alert.Title>
          <Alert.Description>
            {exportFormat === "zip"
              ? m.ui_zip_unencrypted_warning()
              : m.ui_this_export_contains_unencrypted_usernames_passwords_notes_and_payment_cards_do_()}
          </Alert.Description>
        </Alert.Root>
      {/if}

      <Separator />
      <Button
        variant={exportFormat === "encrypted_json" ? "default" : "destructive"}
        class="w-full"
        disabled={exporting ||
          (exportFormat === "encrypted_json" &&
            (!exportPassword || exportPassword !== exportPasswordConfirm))}
        onclick={() => (exportConfirmOpen = true)}
      >
        {#if exporting}
          <Spinner data-icon="inline-start" />
        {:else}
          <Download data-icon="inline-start" />
        {/if}
        {m.ui_export_data()}
      </Button>
    </Field.Group>
  </Card.Content>
</Card.Root>

<AlertDialog.Root bind:open={exportConfirmOpen}>
  <AlertDialog.Content>
    <AlertDialog.Header>
      <AlertDialog.Title>
        {exportFormat === "encrypted_json"
          ? m.ui_export_encrypted_vault()
          : m.ui_export_unencrypted_vault()}
      </AlertDialog.Title>
      <AlertDialog.Description>
        {exportFormat === "encrypted_json"
          ? m.ui_you_will_need_the_password_you_just_set_to_restore_this_file_edgewarden_cannot_r()
          : m.ui_anyone_with_this_unencrypted_file_can_read_its_passwords_store_it_securely_and_d()}
      </AlertDialog.Description>
    </AlertDialog.Header>
    <AlertDialog.Footer>
      <AlertDialog.Cancel>{m.login_cancel()}</AlertDialog.Cancel>
      <AlertDialog.Action
        class={exportFormat === "encrypted_json"
          ? ""
          : "bg-destructive text-destructive-foreground hover:bg-destructive/90"}
        onclick={onExport}
      >
        {m.ui_confirm_export()}
      </AlertDialog.Action>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
