// @vitest-environment jsdom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { waitFor } from "@testing-library/svelte";
import { renderComponent, screen } from "#test/component.ts";
import UnlockPage from "./+page.svelte";

const mocks = vi.hoisted(() => ({
  snapshot: vi.fn(),
  unlock: vi.fn(),
  unlockWithDeviceApproval: vi.fn(),
  createDeviceUnlockRequestApi: vi.fn(),
  pollDeviceUnlockRequest: vi.fn(),
  cancelDeviceUnlockRequestApi: vi.fn(),
  goto: vi.fn(),
}));
vi.mock("$app/navigation", () => ({ goto: mocks.goto }));
vi.mock("#lib/services/api-auth.ts", () => ({ isLoggedIn: () => true }));
vi.mock("#lib/services/vault-db.ts", () => ({
  loadVaultSnapshot: mocks.snapshot,
}));
vi.mock("#lib/stores/vault.svelte.ts", () => ({
  vault: { isUnlocked: false },
  unlock: mocks.unlock,
  unlockWithDeviceApproval: mocks.unlockWithDeviceApproval,
}));
vi.mock("#lib/services/auth-requests.ts", () => ({
  createDeviceUnlockRequestApi: mocks.createDeviceUnlockRequestApi,
  pollDeviceUnlockRequest: mocks.pollDeviceUnlockRequest,
  cancelDeviceUnlockRequestApi: mocks.cancelDeviceUnlockRequestApi,
}));

const demo = {
  enabled: true,
  readOnly: true,
  email: "demo@edgewarden.example",
  password: "public-demo-password",
};

beforeEach(() => {
  vi.clearAllMocks();
  mocks.snapshot.mockResolvedValue({ profile: { email: demo.email } });
  mocks.createDeviceUnlockRequestApi.mockResolvedValue({
    id: "device-unlock",
    fingerprintPhrase: "one-two-three",
  });
  mocks.cancelDeviceUnlockRequestApi.mockResolvedValue(undefined);
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: vi.fn() });
  vi.stubGlobal("matchMedia", () => ({
    matches: false,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  }));
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(demo)));
});
afterEach(() => vi.unstubAllGlobals());

test("prefills the matching Demo vault but waits for explicit unlock", async () => {
  const { user } = renderComponent(UnlockPage, {});
  const input = await screen.findByLabelText("Master password");
  await waitFor(() => expect(input).toHaveValue(demo.password));
  expect(mocks.unlock).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Unlock vault" }));
  await waitFor(() => expect(mocks.unlock).toHaveBeenCalledWith(demo.password));
});

test.each(["production", "other-account", "offline"])(
  "keeps manual unlock available for %s",
  async (scenario) => {
    if (scenario === "production")
      vi.mocked(fetch).mockResolvedValue(Response.json({ enabled: false }));
    if (scenario === "other-account")
      mocks.snapshot.mockResolvedValue({
        profile: { email: "other@example.com" },
      });
    if (scenario === "offline")
      vi.mocked(fetch).mockRejectedValue(new Error("offline"));
    renderComponent(UnlockPage, {});
    const input = await screen.findByLabelText("Master password");
    await waitFor(() => expect(fetch).toHaveBeenCalledOnce());
    expect(input).toHaveValue("");
    expect(mocks.unlock).not.toHaveBeenCalled();
  },
);

test("a late Demo response does not overwrite user input", async () => {
  let resolve!: (response: Response) => void;
  vi.mocked(fetch).mockImplementation(
    () =>
      new Promise((done) => {
        resolve = done;
      }),
  );
  const { user } = renderComponent(UnlockPage, {});
  const input = await screen.findByLabelText("Master password");
  await user.type(input, "my-input");
  resolve(Response.json(demo));
  await waitFor(() => expect(input).toHaveValue("my-input"));
  expect(mocks.unlock).not.toHaveBeenCalled();
});

test("navigation cancels pending Demo discovery", async () => {
  let signal: AbortSignal | undefined;
  vi.mocked(fetch).mockImplementation((_url, options) => {
    signal = options?.signal ?? undefined;
    return new Promise(() => {});
  });
  const { unmount } = renderComponent(UnlockPage, {});
  await waitFor(() => expect(fetch).toHaveBeenCalledOnce());
  unmount();
  expect(signal?.aborted).toBe(true);
});

test("shows the verification phrase and unlocks only after approval", async () => {
  const key = { masterKey: new ArrayBuffer(32) };
  let approve!: (value: typeof key) => void;
  mocks.pollDeviceUnlockRequest.mockReturnValue(
    new Promise((resolve) => {
      approve = resolve;
    }),
  );
  const { user } = renderComponent(UnlockPage, {});
  await user.click(
    await screen.findByRole("button", { name: "Unlock with another device" }),
  );
  expect(await screen.findByText("one-two-three")).toBeVisible();
  expect(mocks.createDeviceUnlockRequestApi).toHaveBeenCalledWith(demo.email);
  expect(mocks.unlockWithDeviceApproval).not.toHaveBeenCalled();
  approve(key);
  await waitFor(() => expect(mocks.goto).toHaveBeenCalledWith("/vault"));
  expect(mocks.unlockWithDeviceApproval).toHaveBeenCalledWith(
    key,
    expect.any(AbortSignal),
  );
  expect(mocks.cancelDeviceUnlockRequestApi).not.toHaveBeenCalled();
});

test("cancelling the request leaves password unlock available and ignores a late approval", async () => {
  let approve!: (value: object) => void;
  mocks.pollDeviceUnlockRequest.mockReturnValue(
    new Promise((resolve) => {
      approve = resolve;
    }),
  );
  const { user } = renderComponent(UnlockPage, {});
  await user.click(
    await screen.findByRole("button", { name: "Unlock with another device" }),
  );
  await screen.findByText("one-two-three");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByLabelText("Master password")).toBeEnabled();
  approve({ masterKey: new ArrayBuffer(32) });
  await waitFor(() =>
    expect(mocks.cancelDeviceUnlockRequestApi).toHaveBeenCalledWith(
      "device-unlock",
    ),
  );
  expect(mocks.unlockWithDeviceApproval).not.toHaveBeenCalled();
  expect(mocks.goto).not.toHaveBeenCalled();
});
