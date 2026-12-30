// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import {
  getMemoryAccessToken,
  restoreWebSession,
  setMemoryAccessToken,
} from "./rpc";
import {
  accountHeader,
  accounts,
  accountToRestore,
  currentAccountId,
  forgetAccount,
  rememberAccount,
  selectAccount,
} from "./web-accounts";

const a = { id: "first", email: "alice@example.com" };
const b = { id: "second", email: "bob@example.com" };

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
  sessionStorage.clear();
  setMemoryAccessToken(null);
});

it("pins the tab independently of the shared default and never falls through on logout", () => {
  rememberAccount(a);
  rememberAccount(b);
  selectAccount(a.id);
  sessionStorage.clear();
  expect(accountToRestore()).toBe(a.id);
  localStorage.setItem("edgewarden.selectedAccount", b.id);
  expect(accountToRestore()).toBe(a.id);
  forgetAccount(a.id);
  expect(accountToRestore()).toBe("");
  expect(accounts()).toEqual([b]);
  sessionStorage.clear();
  expect(accountToRestore()).toBe(b.id);
});

it("migrates once and never accepts a different identity on a named refresh", async () => {
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({ access_token: "first-token", web_account: a }),
    )
    .mockResolvedValueOnce(
      Response.json({ access_token: "second-token", web_account: b }),
    );
  vi.stubGlobal("fetch", fetchMock);
  expect(await restoreWebSession()).toBe(true);
  expect(fetchMock.mock.calls[0][1].headers[accountHeader]).toBe("legacy");
  expect(currentAccountId()).toBe(a.id);
  expect(JSON.stringify(localStorage)).not.toContain("first-token");
  setMemoryAccessToken(null);
  expect(await restoreWebSession()).toBe(false);
  expect(fetchMock.mock.calls[1][1].headers[accountHeader]).toBe(a.id);
  expect(getMemoryAccessToken()).toBeNull();
  expect(accounts()).toEqual([a]);
});

it("retains accounts on transient errors and drops only the rejected session", async () => {
  rememberAccount(b);
  rememberAccount(a);
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 503 }))
      .mockResolvedValueOnce(new Response(null, { status: 400 })),
  );
  expect(await restoreWebSession()).toBe(false);
  expect(accounts()).toEqual([a, b]);
  expect(await restoreWebSession()).toBe(false);
  expect(accounts()).toEqual([b]);
  expect(accountToRestore()).toBe("");
});
