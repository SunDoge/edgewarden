import type { TransactionalEmail } from "./email";
import { escapeEmailHtml } from "./email";

type AccessEvent =
  | "invited"
  | "accepted"
  | "confirmed"
  | "requested"
  | "reminder"
  | "approved"
  | "auto-approved"
  | "timed-out"
  | "rejected"
  | "takeover";

const copy: Record<AccessEvent, (actor: string) => string> = {
  invited: (actor) =>
    `${actor} invited you to become an emergency contact. Open the invitation to review it.`,
  accepted: (actor) =>
    `${actor} accepted your emergency access invitation. Sign in to confirm the relationship.`,
  confirmed: (actor) =>
    `${actor} confirmed your emergency access relationship. You can request access when it is needed.`,
  requested: (actor) =>
    `${actor} requested emergency access to your vault. Sign in to approve or reject the request.`,
  reminder: (actor) =>
    `${actor}'s emergency access request will be approved soon. Sign in to review it before the waiting period ends.`,
  approved: (actor) =>
    `${actor} approved your emergency access request. Sign in to continue.`,
  "auto-approved": (actor) =>
    `Your emergency access request for ${actor}'s vault was approved after the waiting period ended. Sign in to continue.`,
  "timed-out": (actor) =>
    `${actor}'s emergency access request was approved after the waiting period ended. Sign in to review the request.`,
  rejected: (actor) => `${actor} rejected your emergency access request.`,
  takeover: (actor) =>
    `${actor} completed an emergency account takeover. Your password and active sessions were reset.`,
};

const subjects: Record<AccessEvent, string> = {
  invited: "You were added as an emergency contact",
  accepted: "Emergency access invitation accepted",
  confirmed: "Emergency access was confirmed",
  requested: "Emergency access was requested",
  reminder: "Emergency access will be approved soon",
  approved: "Emergency access was approved",
  "auto-approved": "Emergency access was automatically approved",
  "timed-out": "Emergency access waiting period ended",
  rejected: "Emergency access was rejected",
  takeover: "Emergency account takeover completed",
};

export function emergencyAccessEmail(input: {
  event: AccessEvent;
  to: string;
  actorName: string | null;
  actorEmail: string;
  requestUrl?: string;
  privacyMode?: string;
  invitationUrl?: string;
}): TransactionalEmail {
  const settingsUrl =
    input.invitationUrl ??
    (input.requestUrl
      ? new URL("/vault/settings?tab=security", input.requestUrl).href
      : null);
  const textLink = settingsUrl ? `\n\nOpen Edgewarden: ${settingsUrl}` : "";
  const htmlLink = settingsUrl
    ? `<p><a href="${escapeEmailHtml(settingsUrl)}">Open Edgewarden security settings</a></p>`
    : "";
  if (input.privacyMode?.trim().toLowerCase() !== "detailed") {
    return {
      to: input.to,
      subject: "Edgewarden security notification",
      text: `Security activity requires your attention. Open Edgewarden to review it.${textLink}`,
      html: `<p>Security activity requires your attention. Sign in to Edgewarden to review it.</p>${htmlLink}`,
      tag: `emergency-access-${input.event}`,
    };
  }
  const actor = input.actorName?.trim() || input.actorEmail;
  const body = copy[input.event](actor);
  const safeBody = escapeEmailHtml(body);
  return {
    to: input.to,
    subject: subjects[input.event],
    text: `${body}${textLink}\n\nIf you did not expect this, contact the vault owner or your server administrator.`,
    html: `<p>${safeBody}</p>${htmlLink}<p>If you did not expect this, contact the vault owner or your server administrator.</p>`,
    tag: `emergency-access-${input.event}`,
  };
}
