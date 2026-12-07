export interface SendEditorDraft {
  type: number;
  name: string;
  notes: string;
  textContent: string;
  file: File | null;
  maxAccessCount: number | null;
  expirationDate: string;
  deletionDate: string;
  initialDates: { deletionDate: string; expirationDate: string } | null;
  deletionDays: number;
  password: string;
  accessMode: "link" | "password" | "email";
  recipientEmails: string;
  hideEmail: boolean;
  disabled: boolean;
}

export function createSendEditorDraft(): SendEditorDraft {
  return {
    type: 0,
    name: "",
    notes: "",
    textContent: "",
    file: null,
    maxAccessCount: null,
    expirationDate: "",
    deletionDate: "",
    initialDates: null,
    deletionDays: 7,
    password: "",
    accessMode: "link",
    recipientEmails: "",
    hideEmail: false,
    disabled: false,
  };
}

function localDateTime(value: string | null | undefined): string {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000)
    .toISOString()
    .slice(0, 16);
}

export function sendDateEdits(
  draft: Pick<
    SendEditorDraft,
    "deletionDate" | "expirationDate" | "initialDates"
  >,
): { deletionDate?: string; expirationDate?: string | null } {
  if (!draft.initialDates) return {};
  return {
    ...(draft.deletionDate !== draft.initialDates.deletionDate && {
      deletionDate: new Date(draft.deletionDate).toISOString(),
    }),
    ...(draft.expirationDate !== draft.initialDates.expirationDate && {
      expirationDate: draft.expirationDate
        ? new Date(draft.expirationDate).toISOString()
        : null,
    }),
  };
}

export function sendToEditorDraft(
  send: Pick<DecryptedSend, "type" | "name" | "deletionDate"> &
    Partial<
      Pick<
        DecryptedSend,
        | "notes"
        | "text"
        | "maxAccessCount"
        | "expirationDate"
        | "password"
        | "authType"
        | "emails"
        | "hideEmail"
        | "disabled"
      >
    >,
): SendEditorDraft {
  const initialDates = {
    expirationDate: localDateTime(send.expirationDate),
    deletionDate: localDateTime(send.deletionDate),
  };
  return {
    ...createSendEditorDraft(),
    type: send.type,
    name: send.name,
    notes: send.notes ?? "",
    textContent: send.text?.text ?? "",
    maxAccessCount: send.maxAccessCount ?? null,
    ...initialDates,
    initialDates,
    accessMode:
      send.authType === 0 ? "email" : send.password ? "password" : "link",
    recipientEmails: send.emails ?? "",
    hideEmail: Boolean(send.hideEmail),
    disabled: Boolean(send.disabled),
  };
}
import type { DecryptedSend } from "./send-crypto";
