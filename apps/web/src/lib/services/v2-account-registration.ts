import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { encode } from "cbor2";
import { bytesToBase64 } from "./crypto.ts";
import {
  encryptV2AccountPrivateKey,
  encryptV2SigningKey,
  makeV2AccountKey,
  vaultCoseKeyId,
  wrapVaultKeyForPassword,
} from "./vault-v2-crypto.ts";

const COSE_AKP = 7;
const COSE_ML_DSA_44 = -48;
const COAP_APPLICATION_CBOR = 60;
const SIGNING_NAMESPACE = -80000;
const SIGNED_PUBLIC_KEY = 1;
const SIGNED_SECURITY_STATE = 2;
const INITIAL_SECURITY_VERSION = 2;

function signObject(
  payload: object,
  namespace: typeof SIGNED_PUBLIC_KEY | typeof SIGNED_SECURITY_STATE,
  keyId: Uint8Array,
  signingKey: Uint8Array,
) {
  const protectedHeaders = encode(
    new Map<number, number | Uint8Array>([
      [1, COSE_ML_DSA_44],
      [3, COAP_APPLICATION_CBOR],
      [4, keyId],
      [SIGNING_NAMESPACE, namespace],
    ]),
  );
  const message = encode(payload);
  const toSign = encode([
    "Signature1",
    protectedHeaders,
    new Uint8Array(),
    message,
  ]);
  const signature = ml_dsa44.sign(toSign, signingKey);
  return bytesToBase64(
    encode([protectedHeaders, new Map(), message, signature]),
  );
}

export async function createV2RegistrationKeys(masterKey: ArrayBuffer) {
  const rsa = await crypto.subtle.generateKey(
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
    await crypto.subtle.exportKey("spki", rsa.publicKey),
  );
  const userKey = makeV2AccountKey();
  const keyId = crypto.getRandomValues(new Uint8Array(16));
  const signingSeed = crypto.getRandomValues(new Uint8Array(32));
  try {
    const { publicKey: verifyingBytes, secretKey } =
      ml_dsa44.keygen(signingSeed);
    try {
      const publicParameters = [
        [1, COSE_AKP],
        [2, keyId],
        [3, COSE_ML_DSA_44],
      ] as const;
      const verifyingKey = bytesToBase64(
        encode(
          new Map<number, unknown>([
            ...publicParameters,
            // Match the SDK's COSE serialization so rotation preserves the wire value.
            [4, [2]],
            [-1, verifyingBytes],
          ]),
        ),
      );
      // The Bitwarden COSE signing key carries the 32-byte seed alongside its public key.
      const signingKey = encode(
        new Map<number, unknown>([
          ...publicParameters,
          [4, [1]],
          [-1, verifyingBytes],
          [-2, signingSeed],
        ]),
      );
      let wrappedSigningKey: string;
      try {
        wrappedSigningKey = await encryptV2SigningKey(signingKey, userKey);
      } finally {
        signingKey.fill(0);
      }
      const privateKey = new Uint8Array(
        await crypto.subtle.exportKey("pkcs8", rsa.privateKey),
      );
      let wrappedPrivateKey: string;
      try {
        wrappedPrivateKey = await encryptV2AccountPrivateKey(
          privateKey,
          userKey,
        );
      } finally {
        privateKey.fill(0);
      }
      return {
        key: await wrapVaultKeyForPassword(userKey, masterKey),
        v2: {
          userKeyId: vaultCoseKeyId(userKey),
          accountKeys: {
            publicKeyEncryptionKeyPair: {
              wrappedPrivateKey,
              publicKey: bytesToBase64(publicKey),
              // Bitwarden uses 0 for both RSA-OAEP-SHA1 and the SPKI public key format.
              signedPublicKey: signObject(
                { algorithm: 0, contentFormat: 0, publicKey },
                SIGNED_PUBLIC_KEY,
                keyId,
                secretKey,
              ),
            },
            signatureKeyPair: {
              signatureAlgorithm: "mldsa44" as const,
              wrappedSigningKey,
              verifyingKey,
            },
            securityState: {
              securityVersion: INITIAL_SECURITY_VERSION,
              securityState: signObject(
                { version: INITIAL_SECURITY_VERSION },
                SIGNED_SECURITY_STATE,
                keyId,
                secretKey,
              ),
            },
          },
        },
      };
    } finally {
      secretKey.fill(0);
    }
  } finally {
    signingSeed.fill(0);
    userKey.bytes.fill(0);
  }
}
