// @vitest-environment jsdom
import { expect, test } from "vitest";
import { changeLocale } from "#lib/i18n/locale.svelte.ts";
import { renderComponent, screen } from "#test/component.ts";
import LoginCipherDetail from "./LoginCipherDetail.svelte";

test("shows passkey metadata without credential material", () => {
  changeLocale("en");
  const creationDate = "2026-01-02T00:00:00Z";
  const { container } = renderComponent(LoginCipherDetail, {
    login: {
      fido2Credentials: [
        {
          credentialId: "secret-id",
          keyValue: "secret-value",
          rpId: "example.org",
          creationDate,
        },
        { credentialId: "other-id", creationDate: "invalid" },
      ],
    },
    totp: null,
  });
  expect(screen.getByText("example.org")).toBeInTheDocument();
  expect(screen.getAllByText("Saved")).toHaveLength(2);
  expect(container.querySelectorAll("time")).toHaveLength(1);
  expect(container.querySelector("time")).toHaveAttribute(
    "datetime",
    creationDate,
  );
  expect(container.innerHTML).not.toMatch(
    /secret-id|secret-value|other-id|Invalid Date/,
  );
});

test("shows the empty state in Chinese", () => {
  changeLocale("zh-CN");
  renderComponent(LoginCipherDetail, {
    login: { fido2Credentials: [] },
    totp: null,
  });
  expect(screen.getByText("此登录项未保存通行密钥")).toBeInTheDocument();
});
