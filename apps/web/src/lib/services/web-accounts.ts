// Only display metadata is shared. Credentials stay in HttpOnly cookies and
// decrypted state belongs to the current document.
export type WebAccount = { id: string; email: string };
export const accountHeader = "X-Edgewarden-Account";
const prefix = "edgewarden.account.";
const selected = "edgewarden.selectedAccount";

export function accounts(): WebAccount[] {
  if (typeof localStorage === "undefined") return [];
  const result: WebAccount[] = [];
  for (let i = 0; i < localStorage.length; i++) {
    const key = localStorage.key(i);
    if (!key?.startsWith(prefix)) continue;
    const email = localStorage.getItem(key);
    if (email) result.push({ id: key.slice(prefix.length), email });
  }
  return result.sort((a, b) => a.email.localeCompare(b.email));
}

export function currentAccountId(): string | undefined {
  if (typeof sessionStorage === "undefined") return undefined;
  return sessionStorage.getItem(selected) || undefined;
}

export function selectAccount(id: string) {
  sessionStorage.setItem(selected, id);
  localStorage.setItem(selected, id);
}

// Consult the shared default only when opening a fresh tab. A tab whose
// account was signed out must never retry its requests as a different user.
export function accountToRestore() {
  if (typeof sessionStorage === "undefined") return undefined;
  const pinned = sessionStorage.getItem(selected);
  if (pinned !== null) return pinned;
  const id = localStorage.getItem(selected) ?? accounts()[0]?.id;
  if (id) sessionStorage.setItem(selected, id);
  return id;
}

export function rememberAccount(account: WebAccount) {
  localStorage.setItem(prefix + account.id, account.email);
  if (currentAccountId() !== account.id) selectAccount(account.id);
}

export function detachAccount() {
  sessionStorage.setItem(selected, "");
}

export function forgetAccount(id: string) {
  localStorage.removeItem(prefix + id);
  if (localStorage.getItem(selected) === id) localStorage.removeItem(selected);
  if (currentAccountId() === id) detachAccount();
}
