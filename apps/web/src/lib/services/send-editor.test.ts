import { describe, expect, it } from "vitest";
import {
  createSendEditorDraft,
  sendDateEdits,
  sendToEditorDraft,
} from "./send-editor";

describe("send editor draft", () => {
  it("creates safe defaults for a text Send", () => {
    expect(createSendEditorDraft()).toEqual({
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
    });
  });

  it("maps an existing Send without carrying its password into the form", () => {
    const send = {
      type: 0,
      name: "Secret",
      text: { text: "content" },
      password: "server-password-hash",
      hideEmail: true,
      disabled: true,
      deletionDate: "2026-08-19T00:00:00.000Z",
      expirationDate: "2026-08-13T09:30:00.000Z",
    };
    const draft = sendToEditorDraft(send);

    expect(draft).toMatchObject({
      name: "Secret",
      textContent: "content",
      password: "",
      accessMode: "password",
      hideEmail: true,
      disabled: true,
    });
    expect(new Date(draft.deletionDate).toISOString()).toBe(send.deletionDate);
    expect(new Date(draft.expirationDate).toISOString()).toBe(
      send.expirationDate,
    );
  });

  it("preserves exact saved dates unless their fields change", () => {
    const send = {
      type: 1,
      name: "File",
      deletionDate: "2026-08-19T12:45:29.000Z",
      expirationDate: "2026-08-13T09:30:20.000Z",
    };
    const draft = sendToEditorDraft(send);
    expect(sendDateEdits(draft)).toEqual({});
    expect(sendDateEdits({ ...draft, expirationDate: "" })).toEqual({
      expirationDate: null,
    });
    expect(
      sendDateEdits({ ...draft, deletionDate: draft.expirationDate }),
    ).toEqual({
      deletionDate: "2026-08-13T09:30:00.000Z",
    });
  });
});
