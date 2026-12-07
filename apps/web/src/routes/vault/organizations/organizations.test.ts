// @vitest-environment jsdom
import { beforeEach, expect, test, vi } from "vitest";
import { changeLocale } from "#lib/i18n/locale.svelte.ts";
import { renderComponent, screen, within } from "#test/component.ts";
import { waitFor } from "@testing-library/svelte";
import Page from "./+page.svelte";

const mocks = vi.hoisted(() => ({
  listOrganizationsApi: vi.fn(),
  leaveOrganizationApi: vi.fn(),
  reconcileVaultData: vi.fn(),
}));

vi.mock("#lib/services/api-organizations.ts", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("#lib/services/api-organizations.ts")
  >()),
  listOrganizationsApi: mocks.listOrganizationsApi,
  listOrganizationCollectionsApi: vi.fn(async () => ({ data: [] })),
  listOrganizationMembersApi: vi.fn(async () => ({ data: [] })),
  leaveOrganizationApi: mocks.leaveOrganizationApi,
}));
vi.mock("#lib/stores/vault.svelte.ts", () => ({
  getOrganizationKey: vi.fn(),
  reconcileVaultData: mocks.reconcileVaultData,
  syncVaultData: vi.fn(),
  vault: { collections: [], status: "idle" },
}));

beforeEach(() => {
  vi.resetAllMocks();
  changeLocale("en");
  mocks.reconcileVaultData.mockResolvedValue(undefined);
  mocks.listOrganizationsApi.mockResolvedValue({
    data: [{ id: "team-id", name: "Shared Vault", role: "member" }],
  });
});

test("confirms the selected organization before leaving and refreshing the vault", async () => {
  mocks.leaveOrganizationApi.mockImplementation(async () => {
    mocks.listOrganizationsApi.mockResolvedValue({ data: [] });
  });
  const { user } = renderComponent(Page, {});
  const trigger = await screen.findByRole("button", {
    name: "Leave organization",
  });
  await user.click(trigger);
  const dialog = screen.getByRole("alertdialog", {
    name: "Leave Shared Vault?",
  });
  await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
  expect(mocks.leaveOrganizationApi).not.toHaveBeenCalled();
  await waitFor(() =>
    expect(document.body).not.toHaveStyle("pointer-events: none"),
  );

  await user.click(trigger);
  await user.click(
    within(screen.getByRole("alertdialog")).getByRole("button", {
      name: "Leave organization",
    }),
  );
  expect(await screen.findByText("You left Shared Vault.")).toBeVisible();
  expect(mocks.leaveOrganizationApi).toHaveBeenCalledExactlyOnceWith("team-id");
  expect(mocks.reconcileVaultData).toHaveBeenCalledOnce();
  expect(
    screen.queryByRole("button", { name: "Shared Vault" }),
  ).not.toBeInTheDocument();
});

test("keeps the organization and displays the server error if leaving fails", async () => {
  mocks.listOrganizationsApi.mockResolvedValue({
    data: [{ id: "team-id", name: "Shared Vault", role: "owner" }],
  });
  mocks.leaveOrganizationApi.mockRejectedValue(
    new Error("The organization must keep an active owner"),
  );
  const { user } = renderComponent(Page, {});
  await user.click(
    await screen.findByRole("button", { name: "Leave organization" }),
  );
  const dialog = within(screen.getByRole("alertdialog"));
  await user.click(dialog.getByRole("button", { name: "Leave organization" }));

  expect(await dialog.findByRole("alert")).toHaveTextContent(
    "The organization must keep an active owner",
  );
  expect(mocks.reconcileVaultData).not.toHaveBeenCalled();
  await user.click(dialog.getByRole("button", { name: "Cancel" }));
  expect(screen.getByRole("button", { name: "Shared Vault" })).toBeVisible();
});
