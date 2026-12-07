// @vitest-environment jsdom
import { beforeEach, afterEach, expect, test, vi } from "vitest";
import { waitFor } from "@testing-library/svelte";
import { renderComponent, screen } from "#test/component.ts";
import { changeLocale } from "#lib/i18n/locale.svelte.ts";
import Page from "./+page.svelte";

const mocks = vi.hoisted(() => ({
  goto: vi.fn(),
  restore: vi.fn(),
  loggedIn: vi.fn(),
  settings: vi.fn(),
}));
vi.mock("$app/navigation", () => ({ goto: mocks.goto }));
vi.mock("#lib/services/api-auth.ts", () => ({ isLoggedIn: mocks.loggedIn }));
vi.mock("#lib/services/rpc.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("#lib/services/rpc.ts")>()),
  restoreWebSession: mocks.restore,
}));
vi.mock("#lib/services/landing.ts", () => ({
  loadLandingSettings: mocks.settings,
}));

beforeEach(() => {
  history.replaceState({}, "", "/");
  vi.resetAllMocks();
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: vi.fn() });
  vi.stubGlobal("matchMedia", () => ({
    matches: false,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  }));
  changeLocale("en");
  mocks.settings.mockResolvedValue({ enabled: true, demo: true });
});

test("shows a Send link error for an incomplete official fragment", async () => {
  history.replaceState({}, "", "/#/send/access-id/");
  renderComponent(Page, {});
  await vi.dynamicImportSettled();
  expect(await screen.findByText(/Unable to open Send/i)).toBeVisible();
  expect(mocks.goto).not.toHaveBeenCalled();
  expect(mocks.settings).not.toHaveBeenCalled();
  expect(mocks.restore).not.toHaveBeenCalled();
});
afterEach(() => vi.unstubAllGlobals());

test("opens two-step login recovery from the official mobile link", async () => {
  history.replaceState({}, "", "/#/recover-2fa");
  renderComponent(Page, {});
  await waitFor(() =>
    expect(mocks.goto).toHaveBeenCalledWith("/recover-2fa", {
      replaceState: true,
    }),
  );
  expect(mocks.settings).not.toHaveBeenCalled();
  expect(mocks.restore).not.toHaveBeenCalled();
});

test("shows the Demo landing without restoring or navigating an existing session", async () => {
  mocks.loggedIn.mockReturnValue(true);
  const { user } = renderComponent(Page, {});
  expect(await screen.findByRole("link", { name: "Try demo" })).toHaveAttribute(
    "href",
    "/login",
  );
  expect(
    screen.getByRole("link", { name: "Host your own vault" }),
  ).toHaveAttribute(
    "href",
    "https://github.com/SunDoge/edgewarden#deploy-to-cloudflare",
  );
  expect(screen.getByText(/Read-only demo with fictional data/)).toBeVisible();
  expect(mocks.restore).not.toHaveBeenCalled();
  expect(mocks.goto).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Switch language" }));
  expect(screen.getByRole("link", { name: "体验 Demo" })).toHaveAttribute(
    "href",
    "/login",
  );
});

test("does not label an enabled production landing as Demo", async () => {
  mocks.settings.mockResolvedValue({ enabled: true, demo: false });
  renderComponent(Page, {});
  await screen.findByRole("heading", { level: 1 });
  expect(screen.queryByRole("link", { name: "Try demo" })).toBeNull();
  expect(screen.queryByText(/Read-only demo with fictional data/)).toBeNull();
  expect(screen.getByRole("link", { name: "Open vault" })).toHaveAttribute(
    "href",
    "/login",
  );
});

test.each([true, false])(
  "preserves the disabled-page redirect when logged in is %s",
  async (loggedIn) => {
    mocks.settings.mockResolvedValue({ enabled: false, demo: false });
    mocks.loggedIn.mockReturnValue(loggedIn);
    renderComponent(Page, {});
    await waitFor(() =>
      expect(mocks.goto).toHaveBeenCalledWith(loggedIn ? "/vault" : "/login", {
        replace: true,
      }),
    );
    expect(mocks.restore).toHaveBeenCalledOnce();
  },
);

test("a failed session restore still reaches login", async () => {
  mocks.settings.mockResolvedValue({ enabled: false, demo: false });
  mocks.restore.mockRejectedValue(new Error("offline"));
  renderComponent(Page, {});
  await waitFor(() =>
    expect(mocks.goto).toHaveBeenCalledWith("/login", { replace: true }),
  );
});

test("does not redirect after leaving during discovery", async () => {
  let resolve!: (value: { enabled: boolean; demo: boolean }) => void;
  mocks.settings.mockImplementation(
    () =>
      new Promise((done) => {
        resolve = done;
      }),
  );
  const { unmount } = renderComponent(Page, {});
  const signal = mocks.settings.mock.calls[0][0] as AbortSignal;
  unmount();
  resolve({ enabled: false, demo: false });
  await Promise.resolve();
  expect(signal.aborted).toBe(true);
  expect(mocks.restore).not.toHaveBeenCalled();
  expect(mocks.goto).not.toHaveBeenCalled();
});
