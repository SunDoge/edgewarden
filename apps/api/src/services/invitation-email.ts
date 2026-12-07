import type { TransactionalEmail } from "./email";
import { escapeEmailHtml } from "./email";

export function invitationEmail(input: {
  to: string;
  inviteLink: string;
  expiresAt: string;
}): TransactionalEmail {
  const safeLink = escapeEmailHtml(input.inviteLink);
  const safeExpiry = escapeEmailHtml(input.expiresAt);
  return {
    to: input.to,
    subject: "You are invited to Edgewarden",
    text: `An Edgewarden administrator invited this email address to create an account.\n\nAccept invitation: ${input.inviteLink}\n\nThis single-use invitation expires at ${input.expiresAt}. If you did not expect it, ignore this email.`,
    html: `<p>An Edgewarden administrator invited this email address to create an account.</p><p><a href="${safeLink}">Accept invitation</a></p><p>This single-use invitation expires at ${safeExpiry}. If you did not expect it, ignore this email.</p>`,
    tag: "account-invitation",
  };
}

export function organizationInvitationEmail(input: {
  to: string;
  organizationName: string;
  inviteLink: string;
  expiresAt: string;
}): TransactionalEmail {
  const name = escapeEmailHtml(input.organizationName);
  const link = escapeEmailHtml(input.inviteLink);
  const expires = escapeEmailHtml(input.expiresAt);
  return {
    to: input.to,
    subject: "You are invited to an Edgewarden organization",
    text: `You have been invited to join ${input.organizationName}. Open the link and sign in or create an account with this email address. An administrator will confirm your access after you accept.\n\n${input.inviteLink}\n\nThis invitation expires at ${input.expiresAt}.`,
    html: `<p>You have been invited to join <strong>${name}</strong>. Open the link and sign in or create an account with this email address. An administrator will confirm your access after you accept.</p><p><a href="${link}">Review invitation</a></p><p>This invitation expires at ${expires}.</p>`,
    tag: "organization-invitation",
  };
}

export function organizationMembershipEmail(
  to: string,
  status: "accepted" | "confirmed",
): TransactionalEmail {
  const subject =
    status === "accepted"
      ? "An Edgewarden organization invitation was accepted"
      : "Your Edgewarden organization membership was confirmed";
  const text =
    status === "accepted"
      ? "Sign in to Edgewarden and open Organizations to review the pending membership."
      : "Sign in to Edgewarden and open Organizations to view the shared vault.";
  return {
    to,
    subject,
    text,
    html: `<p>${text}</p>`,
    tag: `organization-membership-${status}`,
  };
}
