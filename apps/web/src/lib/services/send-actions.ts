import * as m from "#lib/paraglide/messages.js";
import type { CoseVaultKey } from "./vault-v2-crypto";
import {
  createFileSendApi,
  createSendApi,
  updateSendApi,
} from "#lib/services/api-sends.ts";
import { encryptBw, encryptBwFileData } from "#lib/services/crypto.ts";
import {
  sendDateEdits,
  type SendEditorDraft,
} from "#lib/services/send-editor.ts";
import {
  createSendKeys,
  deriveSendPasswordHash,
  encryptSendMetadata,
  wrapSendKey,
  type SendKeys,
  type DecryptedSend,
} from "#lib/services/send-crypto.ts";
import type {
  SendMutationPayload,
  SendUpdatePayload,
} from "#lib/services/send-types.ts";
import { authenticatedApiFetch } from "#lib/services/rpc.ts";

export function validateSendDraft(form: SendEditorDraft, isCreating: boolean) {
  if (!form.name.trim()) throw new Error(m.ui_name_is_required_2());
  if (form.type === 0 && !form.textContent.trim()) {
    throw new Error(m.ui_text_content_is_required());
  }
  if (form.type === 1 && !form.file && isCreating) {
    throw new Error(m.ui_select_a_file_to_upload());
  }
  if (isCreating && form.accessMode === "password" && !form.password) {
    throw new Error(
      m.ui_enter_an_access_password_when_password_protection_is_enabled(),
    );
  }
  if (
    form.accessMode === "email" &&
    !form.recipientEmails.split(",").some((email) => email.trim())
  )
    throw new Error(m.ui_send_recipient_required());
}

export async function saveOwnedSend({
  form,
  selectedSend,
  isCreating,
  isEditing,
  vaultKeys,
}: {
  form: SendEditorDraft;
  selectedSend: DecryptedSend | null;
  isCreating: boolean;
  isEditing: boolean;
  vaultKeys: { encKey: Uint8Array; macKey: Uint8Array } | CoseVaultKey | null;
}) {
  validateSendDraft(form, isCreating);
  if (isEditing && !selectedSend)
    throw new Error(m.ui_the_send_to_edit_could_not_be_found());
  const keys: SendKeys = selectedSend?._sendKeys ?? (await createSendKeys());
  const encrypted = await encryptSendMetadata(
    {
      name: form.name,
      notes: form.notes,
      ...(form.type === 0 ? { text: form.textContent } : {}),
    },
    keys,
  );
  if (!vaultKeys)
    throw new Error(m.ui_keys_are_not_ready_unlock_your_vault_again());
  const encryptedSendKey =
    selectedSend?.key ??
    ("algorithm" in vaultKeys
      ? await (await import("./vault-v2-crypto")).encryptV2SendSecret(
          keys.raw,
          vaultKeys,
        )
      : await wrapSendKey(keys, vaultKeys.encKey, vaultKeys.macKey));
  const payload: SendUpdatePayload = {
    name: encrypted.name,
    notes: encrypted.notes,
    key: encryptedSendKey,
    maxAccessCount: form.maxAccessCount || null,
    disabled: form.disabled,
    hideEmail: form.hideEmail,
  };
  if (form.accessMode === "password" && form.password) {
    payload.authType = 1;
    payload.emails = null;
    payload.password = await deriveSendPasswordHash(form.password, keys.raw);
  } else if (form.accessMode === "email") {
    payload.authType = 0;
    payload.emails = form.recipientEmails;
  } else if (form.accessMode === "link") {
    payload.authType = 2;
    payload.emails = null;
  } else if (!selectedSend?.password) {
    throw new Error(
      m.ui_enter_an_access_password_when_password_protection_is_enabled(),
    );
  }

  if (isCreating) {
    const createPayload: SendMutationPayload = {
      ...payload,
      type: form.type,
      deletionDate: new Date(
        Date.now() + form.deletionDays * 86_400_000,
      ).toISOString(),
      expirationDate: form.expirationDate
        ? new Date(form.expirationDate).toISOString()
        : null,
    };
    if (form.type === 0) {
      createPayload.text = encrypted.text;
      await createSendApi(createPayload);
    } else if (form.type === 1 && form.file) {
      await createAndUploadFileSend(createPayload, form.file, keys);
    }
  } else if (isEditing && selectedSend) {
    if (form.type === 0) payload.text = encrypted.text;
    await updateSendApi(selectedSend.id, {
      ...payload,
      ...sendDateEdits(form),
    });
  }
}

async function createAndUploadFileSend(
  payload: SendMutationPayload,
  file: File,
  keys: SendKeys,
) {
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const encryptedFileBytes = await encryptBwFileData(
    fileBytes,
    keys.enc,
    keys.mac,
  );
  payload.file = {
    fileName: await encryptBw(
      new TextEncoder().encode(file.name),
      keys.enc,
      keys.mac,
    ),
    sizeName: `${(fileBytes.length / 1024 / 1024).toFixed(2)} MB`,
  };
  payload.fileLength = encryptedFileBytes.length;
  const response = await createFileSendApi(payload);
  const uploadForm = new FormData();
  uploadForm.set(
    "data",
    new File([encryptedFileBytes as BlobPart], file.name, {
      type: "application/octet-stream",
    }),
  );
  const uploadResponse = await authenticatedApiFetch(response.url, {
    method: "POST",
    body: uploadForm,
  });
  if (!uploadResponse.ok) {
    throw new Error(
      m.ui_file_upload_failed_value({ value0: uploadResponse.status }),
    );
  }
}
