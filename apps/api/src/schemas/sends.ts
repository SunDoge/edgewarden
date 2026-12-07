import { NativeDateSchema } from "@edgewarden/shared";
import * as v from "valibot";

const sendType = v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(1));
const authType = v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(2));
const count = v.pipe(v.number(), v.integer(), v.minValue(0));
const encryptedString = v.pipe(v.string(), v.trim(), v.minLength(1));
const minimumNoticeMs = 60_000;
const maximumLifetimeMs = 31 * 24 * 60 * 60 * 1000;
const deletionDateString = v.pipe(
  NativeDateSchema,
  v.check((value) => {
    const deletionTime = new Date(value).getTime();
    const remaining = deletionTime - Date.now();
    return remaining > minimumNoticeMs && remaining <= maximumLifetimeMs;
  }, "Send deletionDate must be more than a minute away and no more than 31 days away"),
);
const expirationDateString = v.pipe(
  NativeDateSchema,
  v.check(
    (value) => new Date(value).getTime() - Date.now() > minimumNoticeMs,
    "Send expirationDate must be more than a minute away",
  ),
);
export const sendDateOrderError =
  "Send expirationDate cannot be later than deletionDate";
function expirationBeforeDeletion(body: {
  expirationDate?: string | null;
  ExpirationDate?: string | null;
  deletionDate?: string;
  DeletionDate?: string;
}) {
  const deletion = body.deletionDate ?? body.DeletionDate;
  const expiration = body.expirationDate ?? body.ExpirationDate;
  return !expiration || !deletion || new Date(expiration) <= new Date(deletion);
}
const emailAddress = v.pipe(v.string(), v.maxLength(254), v.email());
const sendEmails = v.pipe(
  v.union([
    v.pipe(v.string(), v.trim(), v.maxLength(2500)),
    v.array(emailAddress),
  ]),
  v.transform((value) =>
    typeof value === "string"
      ? value
          .split(",")
          .map((email) => email.trim())
          .filter(Boolean)
      : value,
  ),
  v.check(
    (emails) =>
      emails.join(",").length <= 2500 &&
      emails.every((email) => v.is(emailAddress, email)),
    "Send emails must be valid email addresses",
  ),
);

const sendAliases = {
  type: v.optional(sendType),
  Type: v.optional(sendType),
  name: v.optional(encryptedString),
  Name: v.optional(encryptedString),
  key: v.optional(encryptedString),
  Key: v.optional(encryptedString),
  notes: v.optional(v.nullable(v.string())),
  Notes: v.optional(v.nullable(v.string())),
  password: v.optional(v.nullable(v.string())),
  Password: v.optional(v.nullable(v.string())),
  authType: v.optional(authType),
  AuthType: v.optional(authType),
  emails: v.optional(v.nullable(sendEmails)),
  Emails: v.optional(v.nullable(sendEmails)),
  maxAccessCount: v.optional(v.nullable(count)),
  MaxAccessCount: v.optional(v.nullable(count)),
  disabled: v.optional(v.boolean()),
  Disabled: v.optional(v.boolean()),
  hideEmail: v.optional(v.boolean()),
  HideEmail: v.optional(v.boolean()),
  expirationDate: v.optional(v.nullable(expirationDateString)),
  ExpirationDate: v.optional(v.nullable(expirationDateString)),
  deletionDate: v.optional(deletionDateString),
  DeletionDate: v.optional(deletionDateString),
};

export const CreateTextSendSchema = v.pipe(
  v.looseObject({
    ...sendAliases,
    text: v.optional(v.record(v.string(), v.unknown())),
    Text: v.optional(v.record(v.string(), v.unknown())),
  }),
  v.check(
    (body) =>
      (body.type ?? body.Type) === 0 &&
      Boolean(body.name ?? body.Name) &&
      Boolean(body.key ?? body.Key) &&
      Boolean(body.deletionDate ?? body.DeletionDate) &&
      Boolean(body.text ?? body.Text) &&
      ((body.authType ?? body.AuthType) !== 0 ||
        (Boolean((body.emails ?? body.Emails)?.length) &&
          !(body.password ?? body.Password))) &&
      ((body.authType ?? body.AuthType) !== 1 ||
        Boolean(body.password ?? body.Password)),
    "A text Send requires type, name, key, deletionDate and text",
  ),
  v.check((body) => expirationBeforeDeletion(body), sendDateOrderError),
);

export const CreateFileSendSchema = v.pipe(
  v.looseObject({
    ...sendAliases,
    fileLength: v.optional(count),
    FileLength: v.optional(count),
    file: v.optional(v.record(v.string(), v.unknown())),
    File: v.optional(v.record(v.string(), v.unknown())),
  }),
  v.check(
    (body) =>
      (body.type ?? body.Type) === 1 &&
      (body.fileLength ?? body.FileLength) !== undefined &&
      Boolean(body.name ?? body.Name) &&
      Boolean(body.key ?? body.Key) &&
      Boolean(body.deletionDate ?? body.DeletionDate) &&
      Boolean(body.file ?? body.File) &&
      ((body.authType ?? body.AuthType) !== 0 ||
        (Boolean((body.emails ?? body.Emails)?.length) &&
          !(body.password ?? body.Password))) &&
      ((body.authType ?? body.AuthType) !== 1 ||
        Boolean(body.password ?? body.Password)),
    "A file Send requires type, fileLength, name, key, deletionDate and file",
  ),
  v.check((body) => expirationBeforeDeletion(body), sendDateOrderError),
);

export const UpdateSendSchema = v.pipe(
  v.looseObject({
    ...sendAliases,
    text: v.optional(v.record(v.string(), v.unknown())),
    Text: v.optional(v.record(v.string(), v.unknown())),
  }),
  v.check((body) => expirationBeforeDeletion(body), sendDateOrderError),
);

export const SendAccessSchema = v.looseObject({
  password: v.optional(v.string()),
  Password: v.optional(v.string()),
  passwordHash: v.optional(v.string()),
  PasswordHash: v.optional(v.string()),
  password_hash_b64: v.optional(v.string()),
});
