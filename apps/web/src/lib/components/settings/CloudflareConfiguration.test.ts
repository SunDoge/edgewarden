// @vitest-environment jsdom
import { changeLocale } from "#lib/i18n/locale.svelte.ts";
import { renderComponent, screen } from "#test/component.ts";
import { expect, test } from "vitest";
import CloudflareConfiguration from "./CloudflareConfiguration.svelte";

test("shows the required keys and copies only the selected deployment key name", async () => {
  changeLocale("en");
  const { user } = renderComponent(CloudflareConfiguration, {
    showAdminLink: true,
  });

  expect(screen.getByText("JWT_SECRET")).toBeVisible();
  expect(
    screen.getByText("TURNSTILE_SITE_KEY").parentElement,
  ).toHaveTextContent("Variable");
  expect(
    screen.getByText("TURNSTILE_SECRET_KEY").parentElement,
  ).toHaveTextContent("Secret");
  expect(screen.getByText("PUSH_INSTALLATION_KEY")).not.toBeVisible();

  await user.click(screen.getByText("Wrangler, build, and legacy keys"));
  expect(screen.getByText("EDGEWARDEN_HEALTH_URL")).toBeVisible();
  await user.click(
    screen.getByRole("button", { name: /copy.*PUSH_INSTALLATION_KEY/i }),
  );
  expect(await navigator.clipboard.readText()).toBe("PUSH_INSTALLATION_KEY");
  expect(
    screen.getByRole("link", { name: "Open instance settings" }),
  ).toHaveAttribute("href", "/vault/admin");
});
