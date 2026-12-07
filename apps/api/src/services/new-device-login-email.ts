import { isDemoRuntime } from "../demo/policy";
import { now } from "../utils/time";
import type { WorkerBindings } from "../worker-bindings";
import { scheduleTransactionalEmail } from "./email";

const NEW_ACCOUNT_GRACE_PERIOD_SECONDS = 10 * 60;

export function scheduleNewDeviceLoginEmail(
  ctx: { waitUntil(promise: Promise<unknown>): void },
  env: WorkerBindings,
  user: { email: string; created_at: number },
  registeredDevice: boolean,
) {
  if (
    !registeredDevice ||
    isDemoRuntime(env) ||
    now() - user.created_at <= NEW_ACCOUNT_GRACE_PERIOD_SECONDS
  )
    return;

  const summary = "A new device signed in to your Edgewarden account.";
  const nextStep =
    "If this was not you, open your Edgewarden vault directly. Sign out all sessions and change your master password.";
  scheduleTransactionalEmail(ctx, env, () => ({
    to: user.email,
    subject: "New device signed in to Edgewarden",
    text: `${summary}\n\n${nextStep}`,
    html: `<p>${summary}</p><p>${nextStep}</p>`,
    tag: "new-device-login",
  }));
}
