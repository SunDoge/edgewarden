// @vitest-environment jsdom
import { changeLocale } from "#lib/i18n/locale.svelte.ts";
import { renderComponent, screen } from "#test/component.ts";
import { expect, test, vi } from "vitest";
import EmergencyAccessSettings from "./EmergencyAccessSettings.svelte";

const mocks = vi.hoisted(() => ({
  listTrusted: vi.fn(),
  listGranted: vi.fn(),
  reject: vi.fn(),
  update: vi.fn(),
}));

vi.mock("#lib/services/api-emergency-access.ts", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("#lib/services/api-emergency-access.ts")
  >()),
  listTrustedEmergencyContactsApi: mocks.listTrusted,
  listGrantedEmergencyAccessApi: mocks.listGranted,
  rejectEmergencyAccessApi: mocks.reject,
  updateEmergencyContactApi: mocks.update,
}));

test("revokes an approved request while keeping the trusted contact", async () => {
  changeLocale("en");
  const contact = {
    id: "contact-id",
    email: "contact@example.test",
    type: 0,
    status: 4,
    waitTimeDays: 7,
  };
  mocks.listTrusted
    .mockResolvedValueOnce({ data: [contact] })
    .mockResolvedValueOnce({ data: [{ ...contact, status: 2 }] });
  mocks.listGranted.mockResolvedValue({ data: [] });
  mocks.reject.mockResolvedValue(undefined);
  const onMessage = vi.fn();
  const onError = vi.fn();
  const { user } = renderComponent(EmergencyAccessSettings, {
    onMessage,
    onError,
  });

  await user.click(
    await screen.findByRole("button", { name: "Revoke access" }),
  );
  expect(await screen.findByText("Ready")).toBeVisible();
  expect(screen.getByText(contact.email)).toBeVisible();
  expect(mocks.reject).toHaveBeenCalledExactlyOnceWith(contact.id);
  expect(screen.queryByRole("button", { name: "Revoke access" })).toBeNull();
  expect(onMessage).toHaveBeenCalledWith("Emergency access revoked");
  expect(onError).not.toHaveBeenCalled();
});

test("edits a pending contact without replacing the invitation", async () => {
  changeLocale("en");
  const contact = {
    id: "pending-id",
    email: "pending@example.test",
    type: 0,
    status: 0,
    waitTimeDays: 7,
  };
  mocks.listTrusted
    .mockResolvedValueOnce({ data: [contact] })
    .mockResolvedValueOnce({ data: [{ ...contact, waitTimeDays: 3 }] });
  mocks.listGranted.mockResolvedValue({ data: [] });
  const failure = new Error("Edit failed");
  mocks.update.mockRejectedValueOnce(failure).mockResolvedValueOnce(undefined);
  const onMessage = vi.fn();
  const onError = vi.fn();
  const { user } = renderComponent(EmergencyAccessSettings, {
    onMessage,
    onError,
  });

  await user.click(await screen.findByRole("button", { name: "Edit" }));
  const waitingPeriod = await screen.findByLabelText("Waiting period in days", {
    selector: "#emergency-edit-wait",
  });
  expect(waitingPeriod).toHaveValue(7);
  await user.clear(waitingPeriod);
  await user.type(waitingPeriod, "3");
  const save = screen.getByRole("button", { name: "Save changes" });
  await user.click(save);
  expect(await screen.findByRole("alert")).toHaveTextContent(failure.message);
  expect(onError).not.toHaveBeenCalled();
  expect(waitingPeriod).toHaveValue(3);
  await user.click(save);
  expect(await screen.findByText(/3\s*days/)).toBeVisible();
  expect(screen.getByText("Awaiting acceptance")).toBeVisible();
  expect(mocks.update).toHaveBeenLastCalledWith(contact.id, 0, 3);
  expect(onMessage).toHaveBeenCalledWith("Settings updated");
});
