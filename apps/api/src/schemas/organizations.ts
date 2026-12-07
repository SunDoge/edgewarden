export {
  CreateOrganizationSchema,
  UpdateOrganizationSchema,
  DeleteOrganizationSchema,
  InviteOrganizationMemberSchema,
  UpdateOrganizationMemberSchema,
  OrganizationInviteeQuerySchema,
  CreateCollectionSchema,
  UpdateCollectionSchema,
} from "@edgewarden/shared";

import * as v from "valibot";

const invitationEmails = v.array(
  v.pipe(v.string(), v.trim(), v.maxLength(254), v.email()),
);
const invitationCollections = v.pipe(
  v.nullish(
    v.array(
      v.object({
        id: v.pipe(v.string(), v.minLength(1)),
        readOnly: v.optional(v.boolean(), false),
        hidePasswords: v.optional(v.boolean(), false),
        manage: v.optional(v.boolean(), false),
      }),
    ),
  ),
  v.transform((collections) => collections ?? []),
);

export const NativeOrganizationInviteSchema = v.object({
  emails: v.pipe(invitationEmails, v.minLength(1), v.maxLength(20)),
  type: v.picklist([0, 1, 2, 4]),
  collections: invitationCollections,
  accessAll: v.optional(v.boolean()),
  groups: v.optional(v.nullable(v.pipe(v.array(v.string()), v.maxLength(0)))),
  accessSecretsManager: v.optional(v.literal(false)),
  permissions: v.nullish(v.record(v.string(), v.boolean())),
});

export const NativeOrganizationMemberUpdateSchema = v.object({
  type: v.picklist([0, 1, 2, 4]),
  accessAll: v.optional(v.boolean()),
  collections: invitationCollections,
  groups: v.nullish(v.pipe(v.array(v.string()), v.maxLength(0))),
  accessSecretsManager: v.optional(v.literal(false)),
  accessPam: v.optional(v.literal(false)),
  permissions: v.nullish(v.record(v.string(), v.boolean())),
  email: v.nullish(v.pipe(v.string(), v.trim(), v.toLowerCase())),
});

export const OrganizationEmailInviteSchema = v.object({
  email: v.pipe(v.string(), v.trim(), v.maxLength(254), v.email()),
  role: v.picklist(["admin", "manager", "member"]),
  accessAll: v.boolean(),
  collections: invitationCollections,
});

const invitationToken = v.pipe(v.string(), v.regex(/^[a-f0-9]{64}$/));

export const OrganizationInviteAcceptSchema = v.object({
  token: invitationToken,
});

export const OrganizationInvitePreviewSchema = v.object({
  memberId: v.pipe(v.string(), v.uuid()),
  token: invitationToken,
});

const encryptedMemberKey = v.pipe(
  v.string(),
  v.minLength(3),
  v.maxLength(16384),
);

export const OrganizationInviteConfirmSchema = v.object({
  key: encryptedMemberKey,
  publicKey: v.optional(v.pipe(v.string(), v.minLength(32), v.maxLength(8192))),
});

export const OrganizationBulkConfirmSchema = v.object({
  keys: v.pipe(
    v.array(
      v.object({ id: v.pipe(v.string(), v.uuid()), key: encryptedMemberKey }),
    ),
    v.maxLength(20),
  ),
});

export const OrganizationPublicKeysSchema = v.object({
  ids: v.pipe(v.array(v.pipe(v.string(), v.uuid())), v.maxLength(100)),
});
