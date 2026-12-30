import { execFileSync, spawn } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { DEMO_EMAIL, DEMO_PASSWORD } from "../apps/api/src/demo/policy.ts";
import {
  bytesToBase64,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptBw,
  hkdfExpand,
} from "../apps/web/src/lib/services/crypto.ts";

const root = resolve(import.meta.dirname, "..");
const demo = process.argv.includes("--demo");
const v2Upgrade = process.argv.includes("--v2-upgrade");
const argon2KdfTest = process.argv.includes("--argon2-kdf");
const repairV1KeyPair = process.argv.includes("--repair-v1-key-pair");
const organizationFixture = process.argv
  .slice(2)
  .find(
    (arg) =>
      arg === "--organization-hidden-passwords" ||
      arg === "--organization-transfer",
  );
if (organizationFixture && process.argv.slice(2).length !== 1)
  throw new Error(
    `${organizationFixture} uses its own writable local fixture`,
  );
const organizationTest =
  Boolean(organizationFixture) || process.argv.includes("--organization");
const apiKeyTest = process.argv.includes("--api-key");
const portableExportTest = process.argv.includes("--portable-export");
const deviceLoginTest = process.argv.includes("--device-login");
const securityKeyTest = process.argv.includes("--security-key");
const accountPasskeyTest = process.argv.includes("--account-passkey");
const emergencyTakeoverTest = process.argv.includes("--emergency-takeover");
const webVaultV2 = process.argv.includes("--web-vault-v2");
const webVaultTest = webVaultV2 || process.argv.includes("--web-vault");
if (webVaultTest && process.argv.slice(2).length !== 1)
  throw new Error("--web-vault uses its own writable local fixture");
const browserExtensionV2 = process.argv.includes("--browser-extension-v2");
const browserExtensionDeviceLogin = process.argv.includes(
  "--browser-extension-device-login",
);
const browserExtensionNewDevice = process.argv.includes(
  "--browser-extension-new-device",
);
const browserExtensionWebsitePasskey = process.argv.includes(
  "--browser-extension-website-passkey",
);
const browserExtensionDeviceRevocation = process.argv.includes(
  "--browser-extension-device-revocation",
);
const browserExtensionLegacyAttachment = process.argv.includes(
  "--browser-extension-legacy-attachment",
);
const browserExtensionPasswordChange = process.argv.includes(
  "--browser-extension-password-change",
);
if (browserExtensionLegacyAttachment && browserExtensionV2)
  throw new Error("--browser-extension-legacy-attachment requires a V1 account");
const browserExtensionOrganization = process.argv.includes(
  "--browser-extension-organization",
);
if (browserExtensionOrganization && process.argv.slice(2).length !== 1)
  throw new Error("--browser-extension-organization uses its own writable local fixture");
const browserExtensionTest =
  browserExtensionOrganization ||
  browserExtensionV2 ||
  browserExtensionDeviceLogin ||
  browserExtensionNewDevice ||
  browserExtensionWebsitePasskey ||
  browserExtensionDeviceRevocation ||
  browserExtensionLegacyAttachment ||
  browserExtensionPasswordChange ||
  process.argv.includes("--browser-extension");
const desktopV2 = process.argv.includes("--desktop-v2");
const desktopTest = desktopV2 || process.argv.includes("--desktop");
const androidRecovery = process.argv.includes("--android-recovery");
const androidV2 = process.argv.includes("--android-v2");
const androidTest = androidRecovery || androidV2 || process.argv.includes("--android");
const rotatePasskeyAccount = process.argv.includes("--rotate-passkey-account");
const recoveryLoginTest = process.argv.includes("--two-factor-recovery-login");
const twoFactorTest = process.argv.includes("--two-factor") || recoveryLoginTest;
const plicoProbe = process.argv
  .find((arg) => arg.startsWith("--plico-probe="))
  ?.slice("--plico-probe=".length);
if (
  emergencyTakeoverTest &&
  (demo ||
    v2Upgrade ||
    organizationTest ||
    apiKeyTest ||
    deviceLoginTest ||
    securityKeyTest ||
    accountPasskeyTest ||
    browserExtensionTest ||
    desktopTest ||
    androidTest ||
    twoFactorTest ||
    plicoProbe)
)
  throw new Error("--emergency-takeover uses its own writable local fixture");
if (
  androidTest &&
  (demo ||
    v2Upgrade ||
    organizationTest ||
    deviceLoginTest ||
    accountPasskeyTest ||
    securityKeyTest ||
    twoFactorTest ||
    apiKeyTest ||
    browserExtensionTest ||
    desktopTest ||
    plicoProbe)
)
  throw new Error("--android uses its own writable local fixture");
const androidCa = androidTest ? process.env.BW_ANDROID_TEST_CA : undefined;
const androidCaKey = androidTest ? process.env.BW_ANDROID_TEST_CA_KEY : undefined;
if (androidTest && (!androidCa || !androidCaKey))
  throw new Error("Set BW_ANDROID_TEST_CA and BW_ANDROID_TEST_CA_KEY to the disposable emulator's test CA");
if (
  desktopTest &&
  (demo || v2Upgrade || organizationTest || deviceLoginTest || accountPasskeyTest ||
    securityKeyTest || twoFactorTest || apiKeyTest || browserExtensionTest || plicoProbe)
)
  throw new Error("--desktop uses its own writable local fixture");
if (
  browserExtensionTest &&
  (demo ||
    v2Upgrade ||
    organizationTest ||
    deviceLoginTest ||
    accountPasskeyTest ||
    securityKeyTest ||
    twoFactorTest ||
    apiKeyTest ||
    plicoProbe)
)
  throw new Error("--browser-extension uses its own writable local fixture");
if (v2Upgrade && (demo || plicoProbe))
  throw new Error("--v2-upgrade requires a writable local CLI test instance");
if (argon2KdfTest && !v2Upgrade)
  throw new Error("--argon2-kdf requires --v2-upgrade");
if (repairV1KeyPair && (!v2Upgrade || organizationTest))
  throw new Error(
    "--repair-v1-key-pair requires --v2-upgrade without --organization",
  );
if (organizationTest && (demo || plicoProbe))
  throw new Error("--organization requires a writable local CLI fixture");
if (deviceLoginTest && (demo || v2Upgrade || organizationTest || plicoProbe))
  throw new Error("--device-login uses its own writable local fixture");
if (
  (securityKeyTest || accountPasskeyTest) &&
  (demo ||
    v2Upgrade ||
    organizationTest ||
    deviceLoginTest ||
    twoFactorTest ||
    apiKeyTest ||
    plicoProbe)
)
  throw new Error("WebAuthn tests use their own writable local fixture");
if (securityKeyTest && accountPasskeyTest)
  throw new Error("Run --security-key and --account-passkey separately");
if (rotatePasskeyAccount && !accountPasskeyTest)
  throw new Error("--rotate-passkey-account requires --account-passkey");
if (
  twoFactorTest &&
  (demo || v2Upgrade || organizationTest || deviceLoginTest || plicoProbe)
)
  throw new Error("Two-step login testing uses its own writable local fixture");
if (
  apiKeyTest &&
  (demo || v2Upgrade || deviceLoginTest || twoFactorTest || plicoProbe)
)
  throw new Error("--api-key requires the standard writable CLI fixture");
if (
  portableExportTest &&
  (demo ||
    v2Upgrade ||
    organizationTest ||
    apiKeyTest ||
    deviceLoginTest ||
    accountPasskeyTest ||
    securityKeyTest ||
    emergencyTakeoverTest ||
    browserExtensionTest ||
    desktopTest ||
    androidTest ||
    twoFactorTest ||
    plicoProbe)
)
  throw new Error("--portable-export requires the standard writable CLI fixture");
const persistencePath = await mkdtemp(
  join(tmpdir(), "edgewarden-compat-state-"),
);
const email = `bw-compat-${crypto.randomUUID()}@example.com`;
const password = `BwCompat-${crypto.randomUUID()}-aA1!`;

async function availablePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const socket = createServer();
    socket.unref();
    socket.once("error", reject);
    socket.listen(0, "127.0.0.1", () => {
      const address = socket.address();
      if (!address || typeof address === "string") {
        socket.close();
        reject(new Error("Could not allocate a local compatibility-test port"));
        return;
      }
      socket.close((error) => {
        if (error) reject(error);
        else resolvePort(address.port);
      });
    });
  });
}

const port = await availablePort();
let inspectorPort = await availablePort();
while (inspectorPort === port) inspectorPort = await availablePort();
const server = `https://127.0.0.1:${port}`;

async function command(
  args: string[],
  options: {
    completionPattern?: RegExp;
    timeoutMs?: number;
  } = {},
): Promise<void> {
  await new Promise<void>((resolveCommand, reject) => {
    const child = spawn("pnpm", args, {
      cwd: root,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, CI: "true" },
      detached: process.platform !== "win32",
    });
    let settled = false;
    let completionObserved = false;
    let stoppedAfterCompletion = false;
    let outputTail = "";
    let completionTimer: ReturnType<typeof setTimeout> | undefined;
    const timeout = setTimeout(() => {
      if (settled) return;
      settled = true;
      stopChildProcessGroup(child);
      reject(new Error(`pnpm ${args.join(" ")} timed out`));
    }, options.timeoutMs ?? 60_000);

    const finish = (error?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      if (completionTimer) clearTimeout(completionTimer);
      if (error) reject(error);
      else resolveCommand();
    };
    const forward = (target: NodeJS.WriteStream, chunk: Buffer) => {
      target.write(chunk);
      if (!options.completionPattern || completionObserved) return;
      outputTail = `${outputTail}${chunk.toString("utf8")}`.slice(-8_192);
      if (!options.completionPattern.test(outputTail)) return;
      completionObserved = true;
      // Wrangler can retain local Miniflare handles after the last migration
      // commits. Let it exit normally before stopping this detached group.
      completionTimer = setTimeout(() => {
        if (settled) return;
        stoppedAfterCompletion = true;
        stopChildProcessGroup(child);
      }, 1_000);
    };
    child.stdout.on("data", (chunk: Buffer) => forward(process.stdout, chunk));
    child.stderr.on("data", (chunk: Buffer) => forward(process.stderr, chunk));
    child.once("error", (error) => finish(error));
    child.once("exit", (code) => {
      if (code === 0 || stoppedAfterCompletion) finish();
      else finish(new Error(`pnpm ${args.join(" ")} exited with ${code}`));
    });
  });
}

function stopChildProcessGroup(child: ReturnType<typeof spawn>): void {
  if (!child.pid) return;
  try {
    if (process.platform === "win32") child.kill("SIGTERM");
    else process.kill(-child.pid, "SIGTERM");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") {
      console.error(
        "Failed to stop compatibility command process group",
        error,
      );
    }
  }
}

async function waitForServer(
  child: ReturnType<typeof spawn>,
  startupError: () => unknown,
): Promise<void> {
  let lastError: unknown;
  for (let attempt = 0; attempt < 120; attempt += 1) {
    if (startupError()) throw startupError();
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(
        `Local compatibility Worker exited before becoming ready (${child.exitCode ?? child.signalCode})`,
      );
    }
    try {
      const response = await fetch(`${server}/api/config`, {
        signal: AbortSignal.timeout(1_000),
      });
      if (response.ok) return;
      lastError = new Error(`HTTP ${response.status}`);
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, 250));
  }
  throw new Error("Local compatibility Worker did not become ready", {
    cause: lastError,
  });
}

async function verifyLiveness() {
  for (const path of ["/alive", "/api/alive", "/identity/alive"]) {
    const response = await fetch(`${server}${path}`, {
      signal: AbortSignal.timeout(5_000),
    });
    if (
      !response.ok ||
      !response.headers.get("content-type")?.includes("application/json")
    ) {
      throw new Error(
        `Local liveness probe ${path} did not return JSON (HTTP ${response.status})`,
      );
    }
    const timestamp = await response.json();
    if (
      typeof timestamp !== "string" ||
      !Number.isFinite(Date.parse(timestamp))
    ) {
      throw new Error(`Local liveness probe ${path} did not return a timestamp`);
    }
  }
}

async function register(email: string, adminPassword?: string, mismatch = false) {
  const iterations = 600_000;
  const masterKey = await deriveMasterKey(password, email, iterations);
  const masterPasswordHash = await deriveMasterPasswordHash(
    masterKey,
    password,
  );
  const encKey = await hkdfExpand(new Uint8Array(masterKey), "enc", 32);
  const macKey = await hkdfExpand(new Uint8Array(masterKey), "mac", 32);
  const symmetricKey = crypto.getRandomValues(new Uint8Array(64));
  const protectedKey = await encryptBw(symmetricKey, encKey, macKey);
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-1",
    },
    true,
    ["encrypt", "decrypt"],
  );
  const publicKey = new Uint8Array(
    await crypto.subtle.exportKey("spki", keyPair.publicKey),
  );
  if (mismatch) publicKey[publicKey.length - 1] ^= 2;
  const privateKey = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", keyPair.privateKey),
  );
  const encryptedPrivateKey = await encryptBw(
    privateKey,
    symmetricKey.slice(0, 32),
    symmetricKey.slice(32),
  );
  const response = await fetch(`${server}/api/edgewarden/accounts/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      email,
      name: "Bitwarden compatibility test",
      masterPasswordHash,
      key: protectedKey,
      kdf: 0,
      kdfIterations: iterations,
      adminPassword,
      keys: { publicKey: bytesToBase64(publicKey), encryptedPrivateKey },
    }),
  });
  if (!response.ok) {
    throw new Error(
      `Local compatibility account registration failed: ${response.status} ${await response.text()}`,
    );
  }
  return {
    masterPasswordHash,
    publicKey: keyPair.publicKey,
    vaultKey: symmetricKey,
  };
}

async function fixtureToken(owner: Awaited<ReturnType<typeof register>>) {
  const response = await fetch(`${server}/identity/connect/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "password",
      username: email,
      password: owner.masterPasswordHash,
      client_id: "cli",
      scope: "api offline_access",
      deviceIdentifier: crypto.randomUUID(),
      deviceName: "Organization compatibility fixture",
      deviceType: "14",
    }),
  });
  if (!response.ok)
    throw new Error(`Fixture login returned HTTP ${response.status}`);
  const { access_token } = (await response.json()) as { access_token: string };
  return access_token;
}

async function prepareOrganization(
  owner: Awaited<ReturnType<typeof register>>,
  memberEmail: string,
  orgKey = crypto.getRandomValues(new Uint8Array(64)),
) {
  const member = await register(memberEmail);
  const headers = {
    authorization: `Bearer ${await fixtureToken(owner)}`,
    "content-type": "application/json",
  };
  const wrapOrgKey = async (publicKey: CryptoKey) =>
    `4.${bytesToBase64(new Uint8Array(await crypto.subtle.encrypt("RSA-OAEP", publicKey, orgKey)))}`;
  const created = await fetch(`${server}/api/organizations`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      name: "Edgewarden CLI organization",
      collectionName: await encryptBw(
        new TextEncoder().encode("Initial collection"),
        orgKey.slice(0, 32),
        orgKey.slice(32),
      ),
      key: await wrapOrgKey(owner.publicKey),
    }),
  });
  if (!created.ok)
    throw new Error(`Organization fixture returned HTTP ${created.status}`);
  const { id } = (await created.json()) as { id: string };
  const collectionList = await fetch(
    `${server}/api/organizations/${id}/collections`,
    { headers },
  );
  if (!collectionList.ok)
    throw new Error(
      `Fixture collection listing returned HTTP ${collectionList.status}`,
    );
  const { data } = (await collectionList.json()) as { data: { id: string }[] };
  const initialCollection = data[0];
  if (!initialCollection) throw new Error("Missing initial collection");
  const added = await fetch(
    `${server}/api/edgewarden/organizations/${id}/members`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({
        email: memberEmail,
        role: "member",
        accessAll: false,
        collections: [{ id: initialCollection.id, readOnly: true }],
        key: await wrapOrgKey(member.publicKey),
      }),
    },
  );
  if (!added.ok)
    throw new Error(`Fixture member creation returned HTTP ${added.status}`);
  return id;
}

async function prepareLegacyShare(
  owner: Awaited<ReturnType<typeof register>>,
  name: string,
) {
  const { createLegacyAttachmentFixture } = await import(
    "./bw-local-attachment-fixture.ts"
  );
  const token = await fixtureToken(owner);
  const vaultKey = {
    algorithm: "legacy" as const,
    encKey: owner.vaultKey.slice(0, 32),
    macKey: owner.vaultKey.slice(32),
  };
  const created = await fetch(`${server}/api/ciphers`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      type: 2,
      name: await encryptBw(
        new TextEncoder().encode(name),
        vaultKey.encKey,
        vaultKey.macKey,
      ),
      secureNote: { type: 0 },
    }),
    signal: AbortSignal.timeout(5_000),
  });
  if (!created.ok)
    throw new Error(`Legacy share fixture returned HTTP ${created.status}`);
  const { id } = (await created.json()) as { id: string };
  return {
    cipherId: id,
    ...(await createLegacyAttachmentFixture(new URL(server), token, id, vaultKey)),
  };
}

// Keep test bindings and secrets independent of the developer's .dev.vars.
const config = JSON.parse(
  await readFile(
    resolve(root, demo ? "wrangler.demo.jsonc" : "wrangler.jsonc"),
    "utf8",
  ),
);
config.main = resolve(root, config.main);
config.assets.directory = resolve(
  root,
  securityKeyTest || accountPasskeyTest || emergencyTakeoverTest ||
    browserExtensionTest || desktopTest ||
    (androidTest && !androidRecovery)
    ? "apps/web/static"
    : config.assets.directory,
);
if (
  organizationTest ||
  browserExtensionOrganization ||
  accountPasskeyTest ||
  emergencyTakeoverTest ||
  webVaultTest ||
  portableExportTest
)
  config.vars.SIGNUPS_ALLOWED = "true";
if (securityKeyTest) {
  // This probe submits multiple fresh challenges and negative login cases for
  // the same account in one window. Only raise the isolated Worker's quota.
  for (const rateLimit of config.ratelimits) {
    rateLimit.simple.limit = Math.max(rateLimit.simple.limit, 20);
  }
}
for (const database of config.d1_databases) {
  database.migrations_dir = resolve(root, database.migrations_dir);
}
const certificatePath = join(persistencePath, "localhost.pem");
const certificateKeyPath = join(persistencePath, "localhost-key.pem");
const certificateRequestPath = join(persistencePath, "localhost.csr");
execFileSync(
  "openssl",
  [
    "req",
    ...(androidCa ? ["-new"] : ["-x509", "-days", "1"]),
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    certificateKeyPath,
    "-out",
    androidCa ? certificateRequestPath : certificatePath,
    "-subj",
    "/CN=localhost",
    "-addext",
    "subjectAltName=DNS:localhost,IP:127.0.0.1",
    "-addext",
    "basicConstraints=critical,CA:FALSE",
  ],
  { stdio: "ignore" },
);
if (androidCa && androidCaKey) {
  execFileSync("openssl", [
    "x509", "-req", "-in", certificateRequestPath,
    "-CA", resolve(androidCa), "-CAkey", resolve(androidCaKey),
    "-set_serial", `0x${crypto.randomUUID().replaceAll("-", "")}`,
    "-copy_extensions", "copy", "-days", "1", "-out", certificatePath,
  ], { stdio: "ignore" });
}
const testTrust = androidCa ? resolve(androidCa) : certificatePath;
setDefaultCACertificates([
  ...getCACertificates("default"),
  await readFile(testTrust, "utf8"),
]);
// Child CLI processes trust only this test CA in addition to normal roots.
process.env.NODE_EXTRA_CA_CERTS = testTrust;
const configPath = join(persistencePath, "wrangler.json");
const bootstrapSecret = crypto.randomUUID() + crypto.randomUUID();
await writeFile(configPath, JSON.stringify(config));
await writeFile(
  join(persistencePath, ".dev.vars"),
  [
    `JWT_SECRET=${crypto.randomUUID()}${crypto.randomUUID()}`,
    `DATA_ENCRYPTION_SECRET=${crypto.randomUUID()}${crypto.randomUUID()}`,
    `BOOTSTRAP_SECRET=${bootstrapSecret}`,
  ].join("\n"),
  { mode: 0o600 },
);

let worker: ReturnType<typeof spawn> | undefined;
let cleanupPromise: Promise<void> | undefined;

function cleanup(): Promise<void> {
  cleanupPromise ??= (async () => {
    if (worker) {
      const child = worker;
      if (child.pid && process.platform !== "win32") {
        try {
          process.kill(-child.pid, "SIGTERM");
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ESRCH") {
            console.error(
              "Failed to stop the compatibility Worker process group",
              error,
            );
            process.exitCode = 1;
            child.kill("SIGTERM");
          }
        }
      } else {
        child.kill("SIGTERM");
      }
      await new Promise<void>((resolveExit) => {
        if (child.exitCode !== null || child.signalCode !== null) resolveExit();
        else child.once("exit", () => resolveExit());
      });
    }
    await rm(persistencePath, { recursive: true, force: true });
  })();
  return cleanupPromise;
}

let handlingSignal = false;
function handleSignal(exitCode: number): void {
  if (handlingSignal) return;
  handlingSignal = true;
  void cleanup().finally(() => process.exit(exitCode));
}
process.once("SIGINT", () => handleSignal(130));
process.once("SIGTERM", () => handleSignal(143));

try {
  if (accountPasskeyTest) {
    await command(["--filter", "@edgewarden/web", "i18n:compile"]);
  }
  const files = await readdir(config.d1_databases[0].migrations_dir);
  const lastMigration = files
    .filter((file) => /^\d{4}_[a-z0-9_]+\.sql$/.test(file))
    .sort()
    .at(-1);
  if (!lastMigration)
    throw new Error("No D1 migrations found for the local CLI test");
  await command(
    [
      "exec",
      "wrangler",
      "d1",
      "migrations",
      "apply",
      "DB",
      "--config",
      configPath,
      "--local",
      "--persist-to",
      persistencePath,
    ],
    {
      // The per-migration success message can appear many times before the
      // database is ready for the Worker.
      completionPattern: new RegExp(
        `${RegExp.escape(lastMigration)}\\s*│\\s*✅`,
      ),
    },
  );

  worker = spawn(
    "pnpm",
    [
      "exec",
      "wrangler",
      "dev",
      "--local",
      "--config",
      configPath,
      "--port",
      String(port),
      "--inspector-port",
      String(inspectorPort),
      "--local-protocol",
      "https",
      "--https-cert-path",
      certificatePath,
      "--https-key-path",
      certificateKeyPath,
      "--persist-to",
      persistencePath,
    ],
    {
      cwd: root,
      stdio: ["ignore", "inherit", "inherit"],
      env: browserExtensionNewDevice
        ? {
            ...process.env,
            WRANGLER_REGISTRY_PATH: join(persistencePath, "registry"),
          }
        : process.env,
      detached: process.platform !== "win32",
    },
  );

  let workerStartupError: unknown;
  worker.once("error", (error) => {
    workerStartupError = error;
  });
  await waitForServer(worker, () => workerStartupError);
  await verifyLiveness();
  const owner = demo || browserExtensionV2 || desktopV2 || androidV2 || webVaultV2
    ? null
    : await register(email, bootstrapSecret, repairV1KeyPair);
  if (organizationTest && owner) {
    const memberEmail = `bw-compat-member-${crypto.randomUUID()}@example.com`;
    process.env.BW_COMPAT_ORG_ID = await prepareOrganization(
      owner,
      memberEmail,
    );
    process.env.BW_COMPAT_MEMBER_EMAIL = memberEmail;
    if (organizationFixture === "--organization-transfer") {
      const recipient = `bw-transfer-member-${crypto.randomUUID()}@example.com`;
      process.env.BW_COMPAT_DESTINATION_ORG_ID = await prepareOrganization(
        owner,
        recipient,
      );
      process.env.BW_COMPAT_DESTINATION_MEMBER_EMAIL = recipient;
    }
  }
  if (portableExportTest && owner) {
    const importEmail = `bw-compat-import-${crypto.randomUUID()}@example.com`;
    await register(importEmail);
    process.env.BW_COMPAT_IMPORT_EMAIL = importEmail;
  }
  if (emergencyTakeoverTest && owner) {
    const { verifyEmergencyTakeover } = await import("./bw-emergency-takeover-smoke.ts");
    const contactEmail = `bw-contact-${crypto.randomUUID()}@example.com`;
    const contact = await register(contactEmail);
    await verifyEmergencyTakeover(
      { server, email, password },
      owner,
      { email: contactEmail, ...contact },
      bootstrapSecret,
    );
  } else if (webVaultTest) {
    const { openLocalAccount } = await import("./bw-local-account-fixture.ts");
    const { verifyWebVault } = await import("./bw-web-vault-smoke.ts");
    const recipientEmail = `bw-import-${crypto.randomUUID()}@example.com`;
    const v2Email = webVaultV2 ? email : recipientEmail;
    await openLocalAccount({ server, email: v2Email, password }, { bootstrapSecret });
    if (webVaultV2) await register(recipientEmail);
    const legacyShare = owner
      ? async (name: string) => {
          const memberEmail = `bw-web-member-${crypto.randomUUID()}@example.com`;
          return {
            memberEmail,
            organizationId: await prepareOrganization(owner, memberEmail),
            ...(await prepareLegacyShare(owner, name)),
          };
        }
      : undefined;
    await verifyWebVault({
      server,
      certificatePath,
      email,
      password,
      recipientEmail,
      legacyShare,
    });
  } else if (deviceLoginTest && owner) {
    const { verifyDeviceLogin } = await import("./bw-device-login-smoke.ts");
    await verifyDeviceLogin(server, email, owner);
  } else if (securityKeyTest && owner) {
    const { verifySecurityKey } = await import("./bw-security-key-smoke.ts");
    await verifySecurityKey(
      server,
      email,
      owner.masterPasswordHash,
      certificatePath,
    );
  } else if (accountPasskeyTest && owner) {
    const { verifyAccountPasskey } = await import("./bw-account-passkey-smoke.ts");
    await verifyAccountPasskey(server, certificatePath, rotatePasskeyAccount);
  } else if (browserExtensionTest) {
    const { verifyBrowserExtension } = await import("./bw-browser-extension-smoke.ts");
    let organization: { id: string; key: Uint8Array } | undefined;
    if (browserExtensionOrganization && owner) {
      const key = crypto.getRandomValues(new Uint8Array(64));
      const id = await prepareOrganization(
        owner,
        `member-${crypto.randomUUID()}@example.com`,
        key,
      );
      organization = { id, key };
    }
    await verifyBrowserExtension(
      { server, certificatePath, email, password },
      owner ?? { bootstrapSecret },
      {
        organization,
        verifyNewDevice: browserExtensionNewDevice,
        verifyDeviceLogin: browserExtensionDeviceLogin,
        verifyWebsitePasskey: browserExtensionWebsitePasskey,
        verifyDeviceRevocation: browserExtensionDeviceRevocation,
        verifyLegacyAttachment: browserExtensionLegacyAttachment,
        verifyPasswordChange: browserExtensionPasswordChange,
      },
    );
  } else if (desktopTest) {
    const { verifyDesktop } = await import("./bw-desktop-smoke.ts");
    await verifyDesktop(
      { server, certificatePath, email, password },
      owner ?? { bootstrapSecret },
    );
  } else if (androidTest) {
    const { verifyAndroid } = await import("./bw-android-smoke.ts");
    await verifyAndroid(
      { server, email, password },
      owner ?? { bootstrapSecret },
      androidRecovery,
    );
  } else if (twoFactorTest && owner) {
    const { verifyTwoFactor } = await import("./bw-two-factor-smoke.ts");
    await verifyTwoFactor(
      server,
      email,
      password,
      owner.masterPasswordHash,
      recoveryLoginTest,
    );
  } else if (plicoProbe) {
    const result = await new Promise<string>((resolveProbe, reject) => {
      const probe = spawn(resolve(plicoProbe), [], {
        cwd: root,
        stdio: ["pipe", "pipe", "pipe"],
        env: { ...process.env, SSL_CERT_FILE: certificatePath },
      });
      let output = "";
      const timeout = setTimeout(() => {
        probe.kill();
        reject(new Error("Plico SDK probe timed out"));
      }, 65_000);
      probe.stdout.on("data", (chunk: Buffer) => {
        output += chunk.toString("utf8");
      });
      // Do not forward stderr: SDK errors can embed response bodies.
      probe.stderr.resume();
      probe.once("error", reject);
      probe.once("exit", (code) => {
        clearTimeout(timeout);
        if (code === 0) resolveProbe(output);
        else reject(new Error("Plico SDK probe failed (details suppressed)"));
      });
      probe.stdin.end(
        JSON.stringify({
          email: demo ? DEMO_EMAIL : email,
          password: demo ? DEMO_PASSWORD : password,
          server,
        }) + "\n",
      );
    });
    const status = JSON.parse(result);
    // Only explicitly safe diagnostics leave the process.
    console.log(
      JSON.stringify({
        authenticated: status.authenticated === true,
        item_count: status.item_count,
        details_verified: status.details_verified,
        refresh_verified: status.refresh_verified,
        lock_verified: status.lock_verified,
        error_kind: status.error_kind,
        tags: status.tags,
      }),
    );
    if (!status.authenticated)
      throw new Error("Plico SDK login/sync compatibility failed");
  } else {
    process.env.BW_SERVER = server;
    process.env.BW_EMAIL = demo ? DEMO_EMAIL : email;
    process.env.BW_PASSWORD = demo ? DEMO_PASSWORD : password;
    if (v2Upgrade) await import("./bw-v2-upgrade-smoke.ts");
    else if (demo) await import("./bw-demo-smoke.ts");
    else if (owner) {
      const { runCompatibilitySmoke } = await import("./bw-compat-smoke.ts");
      await runCompatibilitySmoke(async () => {
        const token = await fixtureToken(owner);
        const response = await fetch(new URL("/api/ciphers/purge", server), {
          method: "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ masterPasswordHash: owner.masterPasswordHash }),
          signal: AbortSignal.timeout(5_000),
        });
        if (!response.ok)
          throw new Error(`Local fixture purge returned HTTP ${response.status}`);
      });
    }
  }
} finally {
  await cleanup();
}
