<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import * as Select from "#lib/components/ui/select/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import { errorDetail } from "#lib/services/error-message.ts";
  import {
    exportOrganizationJson,
    importOrganizationJson,
  } from "#lib/services/organization-transfer.ts";
  import { inspectEncryptedVaultImport } from "#lib/services/vault-transfer.ts";
  import {
    getOrganizationKey,
    getVaultOwnerKey,
    syncVaultData,
    vault,
  } from "#lib/stores/vault.svelte.ts";

  const organizations = $derived(
    vault.organizations.filter(
      (org) => org.accessAll && (org.role === "owner" || org.role === "admin"),
    ),
  );
  let selection = $state("");
  const selected = $derived(organizations.find(({ id }) => id === selection) ?? organizations[0]);
  let files = $state<FileList>();
  let needsPassword = $state(false);
  let importPassword = $state("");
  let exportPassword = $state("");
  let confirmation = $state("");
  let operation = $state<"reading" | "importing" | "exporting" | null>(null);
  let error = $state("");
  let notice = $state("");

  async function inspectFile() {
    const file = files?.[0];
    importPassword = "";
    error = "";
    notice = "";
    needsPassword = false;
    if (!file) return;
    if (file.size > 32 * 1024 * 1024) {
      error = m.ui_import_files_must_not_exceed_32_mib();
      files = undefined;
      return;
    }
    operation = "reading";
    try {
      const type = inspectEncryptedVaultImport(await file.text());
      if (type === "account-restricted") {
        files = undefined;
        error =
          m.ui_account_restricted_json_cannot_be_imported_across_servers_use_a_password_protect();
        return;
      }
      needsPassword = type === "password-protected";
    } catch (caught) {
      files = undefined;
      error = m.ui_import_failed_value({ value0: errorDetail(caught) });
    } finally {
      operation = null;
    }
  }

  async function importFile(event: SubmitEvent) {
    event.preventDefault();
    const file = files?.[0];
    const org = selected;
    if (!file || !org || operation) return;
    error = "";
    notice = "";
    const personalKey = getVaultOwnerKey();
    const key = personalKey && getOrganizationKey(org.id);
    if (!personalKey || !key) {
      error = m.ui_organization_key_is_unavailable_sync_and_unlock_again();
      return;
    }
    operation = "importing";
    try {
      const counts = await importOrganizationJson(
        org.id,
        await file.text(),
        importPassword,
        key,
        personalKey,
      );
      notice = m.ui_organization_import_done({ ...counts, organization: org.name });
      files = undefined;
      importPassword = "";
      needsPassword = false;
      await syncVaultData();
    } catch (caught) {
      error = notice
        ? m.ui_organization_import_sync_failed()
        : m.ui_import_failed_value({ value0: errorDetail(caught) });
    } finally {
      key.encKey.fill(0);
      key.macKey.fill(0);
      operation = null;
    }
  }

  async function exportFile(event: SubmitEvent) {
    event.preventDefault();
    const org = selected;
    if (!org || operation) return;
    error = "";
    notice = "";
    if (exportPassword !== confirmation) {
      error = m.ui_the_passwords_do_not_match();
      return;
    }
    const key = getOrganizationKey(org.id);
    if (!key) {
      error = m.ui_organization_key_is_unavailable_sync_and_unlock_again();
      return;
    }
    operation = "exporting";
    try {
      const content = await exportOrganizationJson(org.id, exportPassword, key);
      const url = URL.createObjectURL(new Blob([content], { type: "application/json" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `edgewarden-organization-${new Date().toISOString().slice(0, 10)}.json`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      exportPassword = "";
      confirmation = "";
      notice =
        m.ui_password_protected_bitwarden_compatible_backup_downloaded_keep_the_export_passwo();
    } catch (caught) {
      error = m.ui_export_failed_value({ value0: errorDetail(caught) });
    } finally {
      key.encKey.fill(0);
      key.macKey.fill(0);
      operation = null;
    }
  }
</script>

{#if selected}
  <Card.Root>
    <Card.Header>
      <Card.Title>{m.ui_organization_transfer_title()}</Card.Title>
      <Card.Description>{m.ui_organization_transfer_description()}</Card.Description>
    </Card.Header>
    <Card.Content class="flex flex-col gap-5">
      {#if error}
        <Alert.Root variant="destructive">
          <Alert.Description>{error}</Alert.Description>
        </Alert.Root>
      {/if}
      {#if notice}
        <Alert.Root role="status"><Alert.Description>{notice}</Alert.Description></Alert.Root>
      {/if}
      <Field.Field>
        <Field.Label for="organization-transfer-target">{m.ui_organization()}</Field.Label>
        <Select.Root
          type="single"
          value={selected.id}
          disabled={operation !== null}
          onValueChange={(value) => {
            selection = value;
            error = "";
            notice = "";
          }}
        >
          <Select.Trigger id="organization-transfer-target" class="w-full">
            {selected.name}
          </Select.Trigger>
          <Select.Content>
            <Select.Group>
              {#each organizations as org (org.id)}
                <Select.Item value={org.id}>{org.name}</Select.Item>
              {/each}
            </Select.Group>
          </Select.Content>
        </Select.Root>
      </Field.Field>

      <div class="grid gap-6 md:grid-cols-2">
        <form onsubmit={importFile}>
          <Field.Group>
            <Field.Field>
              <Field.Label for="organization-import-file">{m.ui_choose_file()}</Field.Label>
              <Input
                id="organization-import-file"
                type="file"
                accept=".json,application/json"
                bind:files
                onchange={inspectFile}
                disabled={operation !== null}
                required
              />
            </Field.Field>
            {#if needsPassword}
              <Field.Field>
                <Field.Label for="organization-import-password">
                  {m.ui_encrypted_export_password()}
                </Field.Label>
                <Input
                  id="organization-import-password"
                  type="password"
                  bind:value={importPassword}
                  autocomplete="off"
                  disabled={operation !== null}
                  required
                />
              </Field.Field>
            {/if}
            <Button type="submit" class="w-full" disabled={!files?.length || operation !== null}>
              {#if operation === "importing"}<Spinner data-icon="inline-start" />{/if}
              {m.ui_import_data()}
            </Button>
          </Field.Group>
        </form>

        <form onsubmit={exportFile}>
          <Field.Group>
            <Field.Field>
              <Field.Label for="organization-export-password">{m.ui_export_password()}</Field.Label>
              <Input
                id="organization-export-password"
                type="password"
                bind:value={exportPassword}
                minlength={8}
                autocomplete="new-password"
                disabled={operation !== null}
                required
              />
            </Field.Field>
            <Field.Field>
              <Field.Label for="organization-export-confirmation">
                {m.ui_confirm_export_password()}
              </Field.Label>
              <Input
                id="organization-export-confirmation"
                type="password"
                bind:value={confirmation}
                autocomplete="new-password"
                disabled={operation !== null}
                required
              />
            </Field.Field>
            <Button type="submit" variant="outline" class="w-full" disabled={operation !== null}>
              {#if operation === "exporting"}<Spinner data-icon="inline-start" />{/if}
              {m.ui_export_data()}
            </Button>
          </Field.Group>
        </form>
      </div>
    </Card.Content>
  </Card.Root>
{/if}
