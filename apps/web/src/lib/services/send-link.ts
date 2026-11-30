const BITWARDEN_SEND_PREFIX = "#/send/";
const BITWARDEN_SEND_FRAGMENT = /^#\/send\/([A-Za-z0-9_-]+)\/([A-Za-z0-9_-]+)$/;

export function buildSendShareUrl(
  origin: string,
  accessId: string,
  shareKey: string,
): string {
  return new URL(`/${BITWARDEN_SEND_PREFIX}${accessId}/${shareKey}`, origin)
    .href;
}

/** An incomplete Send link stays on the Send screen and shows a link error. */
export function parseSendShareFragment(
  hash: string,
): { accessId: string; shareKey: string } | null {
  if (!hash.startsWith(BITWARDEN_SEND_PREFIX)) return null;
  const parts = BITWARDEN_SEND_FRAGMENT.exec(hash);
  return { accessId: parts?.[1] ?? "", shareKey: parts?.[2] ?? "" };
}
