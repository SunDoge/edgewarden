import assert from "node:assert/strict";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";

export function websitePasskey(context: any, url: URL, itemName: string) {
  async function runCeremony<T>(
    evaluate: (options: { challenge: number[]; rpId: string }) => Promise<T>,
  ): Promise<{ challenge: Buffer; result: T }> {
    const page = await context.newPage();
    try {
      await page.route(url.href, (route: any) =>
        route.fulfill({
          contentType: "text/html",
          body: "<!doctype html><title>Local website passkey fixture</title>",
        }),
      );
      await page.goto(url.href);
      await page.bringToFront();
      const challenge = randomBytes(32);
      const [, result] = await Promise.all([
        context
          .waitForEvent("page", { timeout: 15_000 })
          .then(async (prompt: any) => {
            await prompt.waitForURL(/#\/fido2\?/, { timeout: 10_000 });
            const item = prompt
              .locator("app-fido2-cipher-row")
              .filter({ hasText: itemName })
              .getByRole("button");
            try {
              await item.press("Enter", { timeout: 10_000 });
            } catch (error) {
              // The extension can close the prompt before the key is released.
              if (!prompt.isClosed()) throw error;
            }
          }),
        page.evaluate(evaluate, {
          challenge: [...challenge],
          rpId: url.hostname,
        }),
      ]);
      return { challenge, result };
    } finally {
      await page.close();
    }
  }

  function verifyClientData(bytes: number[], type: string, challenge: Buffer) {
    const clientData = Buffer.from(bytes);
    const parsed = JSON.parse(clientData.toString("utf8"));
    assert.equal(parsed.type, type);
    assert.equal(parsed.origin, url.origin);
    assert.equal(parsed.challenge, challenge.toString("base64url"));
    return createHash("sha256").update(clientData).digest();
  }

  return {
    async register() {
      const { challenge, result } = await runCeremony(
        async ({ challenge, rpId }) => {
          const credential = (await navigator.credentials.create({
            publicKey: {
              rp: { id: rpId, name: "Local website fixture" },
              user: {
                id: new Uint8Array([1, 2, 3, 4]),
                name: "fixture-user",
                displayName: "Fixture user",
              },
              challenge: new Uint8Array(challenge),
              pubKeyCredParams: [{ type: "public-key", alg: -7 }],
              authenticatorSelection: {
                residentKey: "required",
                userVerification: "preferred",
              },
              attestation: "none",
              timeout: 15_000,
            },
          })) as PublicKeyCredential;
          const response =
            credential.response as AuthenticatorAttestationResponse;
          const publicKey = response.getPublicKey();
          if (!publicKey)
            throw new Error("The passkey did not return its public key");
          return {
            id: credential.id,
            clientData: [...new Uint8Array(response.clientDataJSON)],
            publicKey: [...new Uint8Array(publicKey)],
          };
        },
      );
      verifyClientData(result.clientData, "webauthn.create", challenge);
      return {
        id: result.id,
        key: createPublicKey({
          key: Buffer.from(result.publicKey),
          type: "spki",
          format: "der",
        }),
      };
    },
    async authenticate(registration: {
      id: string;
      key: ReturnType<typeof createPublicKey>;
    }) {
      const { challenge, result } = await runCeremony(
        async ({ challenge, rpId }) => {
          const credential = (await navigator.credentials.get({
            publicKey: {
              rpId,
              challenge: new Uint8Array(challenge),
              userVerification: "preferred",
              timeout: 15_000,
            },
          })) as PublicKeyCredential;
          const response =
            credential.response as AuthenticatorAssertionResponse;
          return {
            id: credential.id,
            clientData: [...new Uint8Array(response.clientDataJSON)],
            authenticatorData: [...new Uint8Array(response.authenticatorData)],
            signature: [...new Uint8Array(response.signature)],
          };
        },
      );
      assert.equal(result.id, registration.id);
      const clientHash = verifyClientData(
        result.clientData,
        "webauthn.get",
        challenge,
      );
      const authenticatorData = Buffer.from(result.authenticatorData);
      assert.deepEqual(
        authenticatorData.subarray(0, 32),
        createHash("sha256").update(url.hostname).digest(),
      );
      assert(
        authenticatorData[32] & 1,
        "The assertion does not show user presence",
      );
      assert(
        verify(
          "sha256",
          Buffer.concat([authenticatorData, clientHash]),
          registration.key,
          Buffer.from(result.signature),
        ),
      );
    },
  };
}
