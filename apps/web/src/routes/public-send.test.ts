// @vitest-environment jsdom
import { webcrypto } from "node:crypto";
import { changeLocale } from "#lib/i18n/locale.svelte.ts";
import {
  createSendKeys,
  deriveSendPasswordHash,
  encodeSendShareKey,
  encryptSendMetadata,
} from "#lib/services/send-crypto.ts";
import { renderComponent, screen } from "#test/component.ts";
import { afterEach, expect, test, vi } from "vitest";
import Page from "./+page.svelte";

const mocks = vi.hoisted(() => ({ goto: vi.fn(), settings: vi.fn() }));
vi.mock("$app/navigation", () => ({ goto: mocks.goto }));
vi.mock("#lib/services/landing.ts", () => ({
  loadLandingSettings: mocks.settings,
}));

afterEach(() => {
  history.replaceState({}, "", "/");
  vi.unstubAllGlobals();
});

test("keeps the public Send open after a wrong password and decrypts after a correct password", async () => {
  vi.stubGlobal("crypto", webcrypto);
  changeLocale("en");
  const keys = await createSendKeys();
  const fragment = encodeSendShareKey(keys.raw);
  const path = `/#/send/test-access-id/${fragment}`;
  history.replaceState({}, "", path);
  const password = "synthetic password";
  const passwordHash = await deriveSendPasswordHash(password, keys.raw);
  const content = "Synthetic encrypted Send content";
  const encrypted = await encryptSendMetadata(
    { name: "Test Send", text: content },
    keys,
  );

  const tokenChallenge = (code: string) =>
    Response.json({ send_access_error_type: code }, { status: 400 });
  const fetchMock = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(tokenChallenge("password_hash_b64_required"))
    .mockResolvedValueOnce(tokenChallenge("password_hash_b64_invalid"))
    .mockResolvedValueOnce(Response.json({ access_token: "scoped-token" }))
    .mockResolvedValueOnce(Response.json({ ...encrypted, type: 0 }));
  vi.stubGlobal("fetch", fetchMock);

  const { user } = renderComponent(Page, {});
  const unlock = () => screen.getByRole("button", { name: /verify password/i });
  await user.type(await screen.findByLabelText(/^access password$/i), "wrong");
  await user.click(unlock());
  expect(await screen.findByText(/incorrect password/i)).toBeVisible();
  const input = screen.getByLabelText(/^access password$/i);
  await user.clear(input);
  await user.type(input, password);
  await user.click(unlock());
  expect(await screen.findByText(content)).toBeVisible();
  expect(location.pathname + location.hash).toBe(path);
  expect(mocks.goto).not.toHaveBeenCalled();
  expect(mocks.settings).not.toHaveBeenCalled();
  const requestBody = fetchMock.mock.calls[2]?.[1]?.body as URLSearchParams;
  expect(requestBody.get("password_hash_b64")).toBe(passwordHash);
  expect(requestBody.toString()).not.toContain(fragment);
});
