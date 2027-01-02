import { CipherType, type CipherResponse } from "@edgewarden/shared";
import type { VaultLoginData } from "./vault-types";

function isPasskey(entry: unknown): entry is Record<string, unknown> {
  return (
    !!entry &&
    typeof entry === "object" &&
    "credentialId" in entry &&
    typeof entry.credentialId === "string" &&
    !!entry.credentialId.trim()
  );
}

export function hasLoginPasskey(item: CipherResponse): boolean {
  const credentials = item.login?.fido2Credentials;
  return (
    item.type === CipherType.Login &&
    Array.isArray(credentials) &&
    credentials.some(isPasskey)
  );
}

// Only expose display metadata to the vault UI.
export function loginPasskeys(login: VaultLoginData | null) {
  const credentials: unknown[] = Array.isArray(login?.fido2Credentials)
    ? login.fido2Credentials
    : [];
  return credentials.filter(isPasskey).map(({ rpId, creationDate }) => ({
    domain: typeof rpId === "string" ? rpId.trim() : "",
    created:
      typeof creationDate === "string" &&
      Number.isFinite(Date.parse(creationDate))
        ? creationDate
        : null,
  }));
}
