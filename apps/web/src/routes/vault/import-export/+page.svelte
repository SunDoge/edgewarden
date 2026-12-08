<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";

  import { CheckCircle, ShieldAlert } from "@lucide/svelte";
  import * as Alert from "#lib/components/ui/alert/index.js";
  import VaultPageShell from "#lib/components/vault/VaultPageShell.svelte";
  import OrganizationTransferCard from "#lib/components/organizations/OrganizationTransferCard.svelte";
  import VaultExportCard, {
    type ExportFormat,
  } from "#lib/components/transfer/VaultExportCard.svelte";
  import VaultImportCard, {
    type ImportFormat,
  } from "#lib/components/transfer/VaultImportCard.svelte";
  import { importCiphersApi, importCiphersWithIdsApi } from "#lib/services/api-folders.ts";
  import { errorDetail } from "#lib/services/error-message.ts";
  import {
    buildBitwardenCsv,
    buildBitwardenJson,
    buildPlainExportDocument,
    deduplicateTransferDocument,
    encryptTransferDocument,
    type ImportDeduplicationResult,
    inspectEncryptedVaultImport,
    parseVaultImport,
    parseVaultImportFile,
    type TransferDocument,
  } from "#lib/services/vault-transfer.ts";
  import { getVaultOwnerKey, syncVaultData, vault } from "#lib/stores/vault.svelte.ts";
  import { encryptPasswordProtectedExport } from "#lib/services/bitwarden-encrypted-export.ts";
  import { exportVaultZip, readVaultZip } from "#lib/services/vault-transfer-zip.ts";
  import { uploadVaultAttachment } from "#lib/services/vault-attachments.ts";

  type AttachmentUpload = { id: string; key: string | null; file: File };
  let errorMsg = $state("");
  let successMsg = $state("");
  let importing = $state(false);
  let importProgress = $state(0);
  let importProgressLabel = $state("");
  let files = $state<FileList | undefined>();
  let importFormat = $state<ImportFormat>("json");
  let exportFormat = $state<ExportFormat>("encrypted_json");
  let exporting = $state(false);
  let zipImport = $state.raw<Awaited<ReturnType<typeof readVaultZip>> | null>(null);
  let attachmentUploads = $state.raw<AttachmentUpload[]>([]);
  let importedCounts = $state<{ folders: number; items: number } | null>(null);
  let exportPassword = $state("");
  let exportPasswordConfirm = $state("");
  let pendingImport = $state.raw<TransferDocument | null>(null);
  let deduplicationReview = $state.raw<{
    original: TransferDocument;
    result: ImportDeduplicationResult;
  } | null>(null);
  let encryptedImport = $state(false);
  let importPassword = $state("");
  let exportConfirmOpen = $state(false);
  const MAX_IMPORT_BYTES = 32 * 1024 * 1024;

  // Client-side export function
  async function handleExport() {
    errorMsg = "";
    successMsg = "";
    exporting = true;

    try {
      const personalCiphers = vault.ciphers.filter((cipher) => !cipher.organizationId);
      const exportData = buildPlainExportDocument(vault.folders, personalCiphers);
      const plainJson = buildBitwardenJson(exportData);
      const content =
        exportFormat === "csv"
          ? buildBitwardenCsv(exportData)
          : exportFormat === "encrypted_json"
            ? await encryptPasswordProtectedExport(plainJson, exportPassword)
            : exportFormat === "zip"
              ? await exportVaultZip(vault.folders, personalCiphers)
              : plainJson;
      const blob = new Blob([content], {
        type: {
          csv: "text/csv;charset=utf-8",
          zip: "application/zip",
          json: "application/json",
          encrypted_json: "application/json",
        }[exportFormat],
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      const extension = exportFormat === "encrypted_json" ? "json" : exportFormat;
      a.download = `edgewarden-export-${new Date().toISOString().slice(0, 10)}.${extension}`;
      a.click();
      URL.revokeObjectURL(url);

      successMsg =
        exportFormat === "encrypted_json"
          ? m.ui_password_protected_bitwarden_compatible_backup_downloaded_keep_the_export_passwo()
          : m.ui_unencrypted_backup_downloaded_keep_this_file_secure();
    } catch (caught) {
      errorMsg = m.ui_export_failed_value({ value0: errorDetail(caught) });
    } finally {
      exporting = false;
    }
  }

  async function prepareImport() {
    errorMsg = "";
    pendingImport = null;
    zipImport = null;
    deduplicationReview = null;
    encryptedImport = false;
    importPassword = "";
    const file = files?.[0];
    if (!file) return;
    if (importFormat !== "zip" && file.size > MAX_IMPORT_BYTES) {
      errorMsg = m.ui_import_files_must_not_exceed_32_mib();
      return;
    }
    try {
      if (importFormat === "zip") {
        const archive = await readVaultZip(file);
        if (files?.[0] !== file) return;
        zipImport = archive;
        pendingImport = archive.document;
        return;
      }
      const text = await file.text();
      if (files?.[0] !== file) return;
      if (importFormat === "json") {
        const encryptedType = inspectEncryptedVaultImport(text);
        if (encryptedType === "account-restricted")
          throw new Error(
            m.ui_account_restricted_json_cannot_be_imported_across_servers_use_a_password_protect(),
          );
        if (encryptedType === "password-protected") {
          encryptedImport = true;
          return;
        }
      }
      pendingImport = parseVaultImport(text, importFormat);
    } catch (e) {
      if (files?.[0] !== file) return;
      errorMsg = m.ui_unable_to_parse_file() + (e instanceof Error ? e.message : e);
    }
  }

  function resetImportSelection() {
    files = undefined;
    pendingImport = null;
    zipImport = null;
    deduplicationReview = null;
    encryptedImport = false;
    importPassword = "";
    errorMsg = "";
  }

  async function finishImport(counts: { folders: number; items: number }) {
    importProgress = 96;
    importProgressLabel = m.ui_syncing_vault();
    await syncVaultData();
    importProgress = 100;
    importProgressLabel = m.ui_import_complete();
    resetImportSelection();
    importedCounts = null;
    successMsg = m.ui_import_complete_folders_value_items_value({
      value0: counts.folders,
      value1: counts.items,
    });
  }

  async function uploadRemainingAttachments() {
    const ownerKey = getVaultOwnerKey();
    if (!ownerKey) throw new Error(m.ui_encryption_keys_are_not_ready_unlock_your_vault_again());
    const attachmentOwner =
      ownerKey.algorithm === "legacy"
        ? { encKey: ownerKey.encKey, macKey: ownerKey.macKey }
        : ownerKey;
    importProgress = 92;
    importProgressLabel = m.ui_zip_uploading_attachments();
    while (attachmentUploads.length) {
      const [next, ...remaining] = attachmentUploads;
      await uploadVaultAttachment(next, next.file, attachmentOwner);
      attachmentUploads = remaining;
    }
  }

  // Client-side import function
  async function handleImport(strategy?: "skip" | "all") {
    errorMsg = "";
    successMsg = "";

    if (!files || files.length === 0) {
      errorMsg = m.ui_select_a_bitwarden_json_export_file_first();
      return;
    }

    importing = true;
    importProgress = 5;
    importProgressLabel = m.ui_reading_and_decrypting_export();
    try {
      if (importedCounts) {
        await uploadRemainingAttachments();
        await finishImport(importedCounts);
        return;
      }
      const importedData =
        deduplicationReview?.original ??
        pendingImport ??
        (await parseVaultImportFile(
          await files[0].text(),
          importFormat === "csv" ? "csv" : "json",
          importPassword,
        ));
      if (importedData.folders.length === 0 && importedData.items.length === 0) {
        throw new Error(m.ui_no_folders_or_items_were_found_in_the_import_file());
      }

      const ownerKey = getVaultOwnerKey();
      if (!ownerKey) {
        throw new Error(m.ui_encryption_keys_are_not_ready_unlock_your_vault_again());
      }

      const existingData = buildPlainExportDocument(
        vault.folders,
        vault.ciphers.filter((cipher) => !cipher.organizationId),
      );
      importProgress = 12;
      importProgressLabel = m.ui_checking_for_duplicates();
      const deduplicated =
        deduplicationReview?.result ?? deduplicateTransferDocument(importedData, existingData);
      if (
        strategy == null &&
        (deduplicated.duplicateItems > 0 || deduplicated.duplicateFolders > 0)
      ) {
        deduplicationReview = { original: importedData, result: deduplicated };
        importProgress = 12;
        importProgressLabel = m.ui_duplicate_check_complete_choose_how_to_proceed();
        return;
      }
      const documentToImport =
        strategy === "all" ? deduplicated.completeDocument : deduplicated.document;

      if (documentToImport.folders.length === 0 && documentToImport.items.length === 0) {
        successMsg = m.ui_nothing_imported_all_value_items_already_exist({
          value0: deduplicated.duplicateItems,
        });
        resetImportSelection();
        return;
      }

      importProgress = 15;
      importProgressLabel = m.ui_encrypting_imported_data();
      const encryptedPayload = await encryptTransferDocument(
        documentToImport,
        ownerKey,
        ({ processed, total, kind }) => {
          importProgress = total ? 15 + Math.round((processed / total) * 70) : 85;
          importProgressLabel = m.ui_encrypting_value_value_value({
            value0: kind === "folder" ? m.ui_folder() : m.ui_vault_items(),
            value1: processed,
            value2: total,
          });
        },
      );
      importProgress = 88;
      importProgressLabel = m.ui_uploading_encrypted_data();
      const zipAttachments = zipImport?.attachments;
      if (zipAttachments?.size) {
        const { cipherMap } = await importCiphersWithIdsApi(encryptedPayload);
        const ids = new Map(cipherMap.map(({ index, id }) => [index, id]));
        attachmentUploads = documentToImport.items.flatMap((item, index) => {
          const attached = zipAttachments.get(item);
          if (!attached?.length) return [];
          const id = ids.get(index);
          if (!id) throw new Error("Server did not return an imported item ID");
          return attached.map((file) => ({
            id,
            file,
            key: encryptedPayload.ciphers[index].key ?? null,
          }));
        });
      } else {
        await importCiphersApi(encryptedPayload);
      }
      importedCounts = {
        folders: encryptedPayload.folders.length,
        items: encryptedPayload.ciphers.length,
      };
      if (attachmentUploads.length) await uploadRemainingAttachments();
      await finishImport(importedCounts);
    } catch (caught) {
      errorMsg = attachmentUploads.length
        ? m.ui_zip_retry_attachments({ error: errorDetail(caught) })
        : m.ui_import_failed_value({ value0: errorDetail(caught) });
    } finally {
      importing = false;
    }
  }
</script>

<svelte:head>
  <title>{m.ui_import_and_export_edgewarden()}</title>
</svelte:head>

<VaultPageShell
  title={m.ui_import_and_export()}
  description={m.ui_move_vault_data_between_edgewarden_and_compatible_formats()}
  width="default"
>
  {#if errorMsg}
    <Alert.Root variant="destructive">
      <ShieldAlert /><Alert.Title>{m.ui_action_failed()}</Alert.Title><Alert.Description>
        {errorMsg}
      </Alert.Description>
    </Alert.Root>
  {/if}

  {#if successMsg}
    <Alert.Root>
      <CheckCircle /><Alert.Title>{m.ui_action_completed()}</Alert.Title><Alert.Description>
        {successMsg}
      </Alert.Description>
    </Alert.Root>
  {/if}

  <div class="grid gap-4 md:grid-cols-2 md:gap-6">
    <VaultImportCard
      bind:importFormat
      bind:files
      bind:importPassword
      {importing}
      {importProgress}
      {importProgressLabel}
      {importedCounts}
      {pendingImport}
      hasZipAttachments={Boolean(zipImport?.attachments.size)}
      zipAttachmentCount={zipImport
        ? [...zipImport.attachments.values()].reduce((sum, list) => sum + list.length, 0)
        : 0}
      {encryptedImport}
      {deduplicationReview}
      onFormatChange={(format) => {
        importFormat = format;
        resetImportSelection();
      }}
      onFileChange={() => void prepareImport()}
      onImport={(mode) => void handleImport(mode)}
    />

    <VaultExportCard
      bind:exportFormat
      bind:exportPassword
      bind:exportPasswordConfirm
      bind:exportConfirmOpen
      {exporting}
      onExport={() => void handleExport()}
    />
  </div>
  <OrganizationTransferCard />
</VaultPageShell>
