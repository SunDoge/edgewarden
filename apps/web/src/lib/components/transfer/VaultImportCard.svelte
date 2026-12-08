<script lang="ts">
  import { FileCode, Upload } from "@lucide/svelte";
  import { slide } from "svelte/transition";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import { Button } from "#lib/components/ui/button/index.js";
  import * as Card from "#lib/components/ui/card/index.js";
  import * as Field from "#lib/components/ui/field/index.js";
  import { Input } from "#lib/components/ui/input/index.js";
  import { Progress } from "#lib/components/ui/progress/index.js";
  import * as Select from "#lib/components/ui/select/index.js";
  import { Spinner } from "#lib/components/ui/spinner/index.js";
  import PasswordInput from "#lib/components/PasswordInput.svelte";
  import * as m from "#lib/paraglide/messages.js";
  import type {
    ImportDeduplicationResult,
    TransferDocument,
  } from "#lib/services/vault-transfer.ts";

  export type ImportFormat = "json" | "csv" | "zip";

  let {
    importFormat = $bindable<ImportFormat>("json"),
    files = $bindable<FileList | undefined>(undefined),
    importPassword = $bindable(""),
    importing,
    importProgress,
    importProgressLabel,
    importedCounts,
    pendingImport,
    zipAttachmentCount,
    hasZipAttachments,
    encryptedImport,
    deduplicationReview,
    onFormatChange,
    onFileChange,
    onImport,
  }: {
    importFormat: ImportFormat;
    files: FileList | undefined;
    importPassword: string;
    importing: boolean;
    importProgress: number;
    importProgressLabel: string;
    importedCounts: { folders: number; items: number } | null;
    pendingImport: TransferDocument | null;
    zipAttachmentCount: number;
    hasZipAttachments: boolean;
    encryptedImport: boolean;
    deduplicationReview: {
      original: TransferDocument;
      result: ImportDeduplicationResult;
    } | null;
    onFormatChange: (format: ImportFormat) => void;
    onFileChange: () => void;
    onImport: (mode?: "skip" | "all") => void;
  } = $props();
</script>

<Card.Root>
  <Card.Header>
    <div class="flex items-center gap-3">
      <div class="flex size-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
        <Upload class="size-5" />
      </div>
      <div>
        <Card.Title>{m.ui_import_vault_data()}</Card.Title>
        <Card.Description>{m.ui_import_bitwarden_json_or_csv()}</Card.Description>
      </div>
    </div>
  </Card.Header>
  <Card.Content>
    <Field.Group>
      <Field.Field>
        <Field.Label>{m.ui_import_format()}</Field.Label>
        <div class="flex items-center gap-3 rounded-lg border bg-muted/40 p-3">
          <FileCode class="size-8 shrink-0 text-primary" />
          <div>
            <p class="text-sm font-medium">{m.ui_bitwarden_vault_export()}</p>
            <p class="text-xs text-muted-foreground">{m.ui_zip_supported_import_formats()}</p>
          </div>
        </div>
      </Field.Field>

      <Field.Field>
        <Field.Label>{m.ui_file_format()}</Field.Label>
        <Select.Root
          type="single"
          value={importFormat}
          disabled={importing || !!importedCounts}
          onValueChange={(value) => onFormatChange(value as ImportFormat)}
        >
          <Select.Trigger class="w-full">
            {importFormat === "json"
              ? m.ui_bitwarden_json_password_protected_or_unencrypted()
              : importFormat === "zip"
                ? m.ui_zip_with_attachments()
                : "Bitwarden CSV"}
          </Select.Trigger>
          <Select.Content>
            <Select.Group>
              <Select.Item value="json">
                {m.ui_bitwarden_json_password_protected_or_unencrypted()}
              </Select.Item>
              <Select.Item value="csv">Bitwarden CSV</Select.Item>
              <Select.Item value="zip">{m.ui_zip_with_attachments()}</Select.Item>
            </Select.Group>
          </Select.Content>
        </Select.Root>
      </Field.Field>

      <Field.Field>
        <Field.Label>{m.ui_choose_file()}</Field.Label>
        <Input
          type="file"
          accept={{
            json: ".json,application/json",
            csv: ".csv,text/csv",
            zip: ".zip,application/zip",
          }[importFormat]}
          bind:files
          onchange={onFileChange}
          disabled={importing || !!importedCounts}
        />
      </Field.Field>

      {#if pendingImport}
        <div class="rounded-md border bg-muted p-3 text-xs">
          <p class="font-medium">{m.ui_import_preview()}</p>
          <p>
            {m.ui_folders_value_items_value({
              value0: pendingImport.folders.length,
              value1: pendingImport.items.length,
            })}
          </p>
          {#if hasZipAttachments}
            <p>{m.ui_zip_attachment_count({ count: zipAttachmentCount })}</p>
          {/if}
          {#if pendingImport.warnings.length}
            <p class="mt-1 text-warning">
              {m.ui_format_warnings_value({ value0: pendingImport.warnings.length })}
            </p>
          {/if}
        </div>
      {/if}

      {#if encryptedImport}
        <div transition:slide={{ duration: 160 }}>
          <Field.Field>
            <Field.Label for="import-password">{m.ui_encrypted_export_password()}</Field.Label>
            <PasswordInput
              id="import-password"
              autocomplete="off"
              bind:value={importPassword}
              placeholder={m.ui_used_only_to_decrypt_in_your_browser()}
            />
            <Field.Description>
              {m.ui_your_password_and_decrypted_content_are_not_sent_to_the_server()}
            </Field.Description>
          </Field.Field>
        </div>
      {/if}

      {#if deduplicationReview && !importedCounts}
        <Alert.Root class="flex flex-col gap-3">
          <p class="font-semibold">{m.ui_duplicates_detected_before_import()}</p>
          <p>
            {m.ui_duplicate_items_value_reusable_folders_with_matching_names_value_choose_how_to_i({
              value0: deduplicationReview.result.duplicateItems,
              value1: deduplicationReview.result.duplicateFolders,
            })}
          </p>
          {#if hasZipAttachments && deduplicationReview.result.duplicateItems}
            <p>{m.ui_zip_skipped_items_skip_attachments()}</p>
          {/if}
          <div class="flex flex-col gap-2 sm:flex-row">
            <Button size="sm" disabled={importing} onclick={() => onImport("skip")}>
              {m.ui_skip_duplicates_and_import()}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={importing}
              onclick={() => onImport("all")}
            >
              {m.ui_import_everything_anyway()}
            </Button>
          </div>
        </Alert.Root>
      {/if}

      <Button
        class="w-full"
        disabled={importing ||
          (!importedCounts &&
            (!!deduplicationReview || (!pendingImport && !(encryptedImport && importPassword))))}
        onclick={() => onImport()}
      >
        {#if importing}
          <Spinner data-icon="inline-start" />{m.ui_importing_and_encrypting_data()}
        {:else}
          <Upload data-icon="inline-start" />{importedCounts
            ? m.ui_zip_resume_import()
            : m.ui_import_data()}
        {/if}
      </Button>

      {#if importing}
        <div class="flex flex-col gap-1.5" aria-live="polite" transition:slide={{ duration: 160 }}>
          <div class="flex justify-between text-xs text-muted-foreground">
            <span>{importProgressLabel}</span>
            <span>{importProgress}%</span>
          </div>
          <Progress value={importProgress} max={100} aria-label={importProgressLabel} />
        </div>
      {/if}
    </Field.Group>
  </Card.Content>
</Card.Root>
