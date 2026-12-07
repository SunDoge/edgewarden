const STORAGE_KEY = "edgewarden.organization-invitation";
const EMERGENCY_STORAGE_KEY = "edgewarden.emergency-invitation";

export interface PendingOrganizationInvitation {
  memberId: string;
  token: string;
  email: string;
}

function invitationFromFields(fields: Partial<PendingOrganizationInvitation>) {
  if (
    typeof fields.memberId !== "string" ||
    !/^[a-f0-9-]{36}$/i.test(fields.memberId) ||
    typeof fields.token !== "string" ||
    !/^[a-f0-9]{64}$/.test(fields.token) ||
    typeof fields.email !== "string" ||
    !fields.email.includes("@")
  )
    return null;
  return {
    memberId: fields.memberId,
    token: fields.token,
    email: fields.email,
  };
}

export function rememberOrganizationInvitation(fragment: URLSearchParams) {
  const invitation = invitationFromFields({
    memberId: fragment.get("organizationMember") ?? undefined,
    token: fragment.get("invite") ?? undefined,
    email: fragment.get("email") ?? undefined,
  });
  if (invitation)
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(invitation));
}

export function pendingOrganizationInvitation(): PendingOrganizationInvitation | null {
  return readInvitation(STORAGE_KEY);
}

export function rememberEmergencyInvitation(fragment: URLSearchParams) {
  const invitation = invitationFromFields({
    memberId: fragment.get("emergencyAccess") ?? undefined,
    token: fragment.get("invite") ?? undefined,
    email: fragment.get("email") ?? undefined,
  });
  if (invitation)
    sessionStorage.setItem(EMERGENCY_STORAGE_KEY, JSON.stringify(invitation));
}

export function pendingEmergencyInvitation(): PendingOrganizationInvitation | null {
  return readInvitation(EMERGENCY_STORAGE_KEY);
}

export function clearEmergencyInvitation() {
  sessionStorage.removeItem(EMERGENCY_STORAGE_KEY);
}

function readInvitation(key: string) {
  if (typeof sessionStorage === "undefined") return null;
  try {
    const pending = sessionStorage.getItem(key);
    return pending ? invitationFromFields(JSON.parse(pending)) : null;
  } catch {
    return null;
  }
}

export function clearOrganizationInvitation() {
  sessionStorage.removeItem(STORAGE_KEY);
}

export function vaultAfterLogin():
  | "/vault"
  | "/vault/organizations"
  | "/vault/settings?tab=security" {
  if (pendingEmergencyInvitation()) return "/vault/settings?tab=security";
  return pendingOrganizationInvitation() ? "/vault/organizations" : "/vault";
}
