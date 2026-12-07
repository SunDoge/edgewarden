// @vitest-environment jsdom
import { changeLocale } from "#lib/i18n/locale.svelte.ts";
import type { DecryptedSend } from "#lib/services/send-crypto.ts";
import { renderComponent, screen } from "#test/component.ts";
import { tick } from "svelte";
import { SvelteMap } from "svelte/reactivity";
import { expect, test, vi } from "vitest";
import Page from "./+page.svelte";

const mocks = vi.hoisted(() => ({
  sends: vi.fn(),
  reconcileVaultData: vi.fn(),
}));

vi.mock("$app/navigation", () => ({ goto: vi.fn() }));
vi.mock("#lib/stores/vault.svelte.ts", () => ({
  getVaultOwnerKey: vi.fn(),
  reconcileVaultData: mocks.reconcileVaultData,
  vault: {
    get sends() {
      return mocks.sends();
    },
    status: "idle",
    syncedAt: 1,
  },
}));

test("keeps Send details and selections in sync without overwriting an edit draft", async () => {
  changeLocale("en");
  const send: DecryptedSend = {
    id: "send-id",
    accessId: "access-id",
    type: 0,
    name: "Shared note",
    notes: null,
    text: { text: "Example text" },
    file: null,
    key: "encrypted-key",
    maxAccessCount: null,
    accessCount: 0,
    password: null,
    authType: 2,
    disabled: false,
    hideEmail: false,
    revisionDate: null,
    expirationDate: null,
    deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
    object: "send",
    _sendKeys: {
      raw: new Uint8Array(16),
      enc: new Uint8Array(32),
      mac: new Uint8Array(32),
    },
    shareKey: "example-share-key",
  };
  const data = new SvelteMap([["sends", [send]]]);
  mocks.sends.mockImplementation(() => data.get("sends"));
  const { user } = renderComponent(Page, {});

  await user.click(screen.getByText("Shared note"));
  await user.click(screen.getByRole("checkbox", { name: "Select Shared note" }));
  data.set("sends", [{ ...send, accessCount: 1 }]);
  await tick();
  expect(screen.getByText(/access count: 1/i)).toBeVisible();
  expect(screen.getByText(/^1\s*accesses$/i)).toBeVisible();

  await user.click(screen.getByRole("button", { name: "Edit settings" }));
  const name = screen.getByRole("textbox", { name: "Send name" });
  await user.clear(name);
  await user.type(name, "In-progress draft");

  data.set("sends", []);
  await tick();
  expect(screen.getByRole("textbox", { name: "Send name" })).toHaveValue(
    "In-progress draft",
  );
  await user.click(screen.getByRole("button", { name: /^Cancel$/ }));
  expect(screen.getByText("No Sends yet")).toBeVisible();
  expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  expect(mocks.reconcileVaultData).not.toHaveBeenCalled();
});
