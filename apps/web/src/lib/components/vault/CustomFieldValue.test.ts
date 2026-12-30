// @vitest-environment jsdom
import { expect, test } from "vitest";
import { renderComponent, screen } from "#test/component.ts";
import CustomFieldValue from "./CustomFieldValue.svelte";

test("keeps pasted recovery codes on separate lines while masking them by default", async () => {
  const { user } = renderComponent(CustomFieldValue, {
    hidden: true,
    value: "",
  });
  const input = screen.getByPlaceholderText("Field value");
  expect(input).toHaveAttribute("type", "password");
  await user.click(input);
  await user.paste("first\r\nsecond");
  expect(screen.queryByDisplayValue(/first/)).toBeNull();
  await user.click(screen.getByRole("button", { name: "Show field value" }));
  expect(screen.getByLabelText("Field value")).toHaveValue("first\nsecond");
  await user.click(screen.getByRole("button", { name: "Hide field value" }));
  expect(screen.queryByDisplayValue(/first/)).toBeNull();
});
