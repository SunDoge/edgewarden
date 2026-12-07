import * as v from "valibot";
import { NativeDateSchema } from "./dates.ts";

const LastKnownRevisionDateSchema = v.optional(
  // Normalize native-client dates before optimistic concurrency checks.
  NativeDateSchema,
);

/** V2 item contents arrive as an opaque, versioned envelope encoded in JSON. */
export function isSealedCipherData(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 500_000) return false;
  try {
    const parsed = JSON.parse(value);
    return (
      parsed?.format_version === 1 &&
      typeof parsed.wrapped_cek === "string" &&
      parsed.wrapped_cek.length > 0 &&
      typeof parsed.envelope === "string" &&
      parsed.envelope.length > 0
    );
  } catch {
    return false;
  }
}

const encryptedContentsError =
  "An encrypted name or a sealed item with a wrapped key is required";

function hasCipherContents(cipher: {
  name: string;
  data?: string | null;
  key?: string | null;
}) {
  return isSealedCipherData(cipher.data)
    ? Boolean(cipher.key)
    : cipher.name.length > 0;
}

const CipherEntries = {
  type: v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(8)),
  name: v.nullish(v.string(), ""),
  data: v.nullish(v.string()),
  notes: v.optional(v.nullable(v.string())),
  folderId: v.optional(v.nullable(v.string())),
  organizationId: v.optional(v.nullable(v.string())),
  organizationID: v.optional(v.nullable(v.string())),
  collectionIds: v.optional(v.array(v.pipe(v.string(), v.minLength(1))), []),
  favorite: v.optional(v.boolean()),
  archivedDate: v.optional(v.nullable(NativeDateSchema)),
  reprompt: v.optional(
    v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(1)),
  ),
  key: v.optional(v.nullable(v.string())),
  // Attachment IDs are scoped to the cipher by the API before these encrypted
  // metadata updates are committed together with the item mutation.
  attachments2: v.optional(
    v.nullable(
      v.record(
        v.string(),
        v.object({
          fileName: v.pipe(v.string(), v.minLength(1)),
          key: v.pipe(v.string(), v.minLength(1)),
        }),
      ),
    ),
  ),
  encryptedFor: v.optional(v.nullable(v.pipe(v.string(), v.uuid()))),
  encryptedByKeyId: v.optional(
    v.nullable(v.pipe(v.string(), v.toLowerCase(), v.regex(/^[0-9a-f]{32}$/))),
  ),
  // Type-specific data — stored as opaque JSON, validated loosely
  login: v.optional(v.nullable(v.record(v.string(), v.unknown()))),
  card: v.optional(v.nullable(v.record(v.string(), v.unknown()))),
  identity: v.optional(v.nullable(v.record(v.string(), v.unknown()))),
  secureNote: v.optional(v.nullable(v.record(v.string(), v.unknown()))),
  sshKey: v.optional(v.nullable(v.record(v.string(), v.unknown()))),
  bankAccount: v.optional(v.nullable(v.record(v.string(), v.unknown()))),
  driversLicense: v.optional(v.nullable(v.record(v.string(), v.unknown()))),
  passport: v.optional(v.nullable(v.record(v.string(), v.unknown()))),
  fields: v.optional(v.nullable(v.array(v.record(v.string(), v.unknown())))),
  passwordHistory: v.optional(
    v.nullable(v.array(v.record(v.string(), v.unknown()))),
  ),
  // Official clients send the revision they last observed. The API uses it for
  // optimistic concurrency control so an offline client cannot silently replace
  // a newer edit.
  lastKnownRevisionDate: LastKnownRevisionDateSchema,
};

export const CipherSchema = v.pipe(
  v.looseObject(CipherEntries),
  v.check((cipher) => hasCipherContents(cipher), encryptedContentsError),
  v.transform((cipher) => {
    const { organizationID, ...rest } = cipher;
    return {
      ...rest,
      organizationId:
        rest.organizationId !== undefined
          ? rest.organizationId
          : (organizationID ?? undefined),
    };
  }),
);

export const CipherWithIdSchema = v.pipe(
  v.looseObject({
    ...CipherEntries,
    id: v.pipe(v.string(), v.minLength(1), v.maxLength(100)),
  }),
  v.check((cipher) => hasCipherContents(cipher), encryptedContentsError),
  v.transform((cipher) => {
    const { organizationID, ...rest } = cipher;
    return {
      ...rest,
      organizationId:
        rest.organizationId !== undefined
          ? rest.organizationId
          : (organizationID ?? undefined),
    };
  }),
);

const OrganizationIdSchema = v.pipe(v.string(), v.uuid());
const CipherForOrganizationSchema = v.pipe(
  v.union([
    v.looseObject({
      ...CipherEntries,
      organizationId: OrganizationIdSchema,
    }),
    v.looseObject({
      ...CipherEntries,
      organizationID: OrganizationIdSchema,
    }),
  ]),
  v.check((cipher) => hasCipherContents(cipher), encryptedContentsError),
  // Swift preserves the `ID` acronym in its synthesized JSON key. ASP.NET's
  // case-insensitive binder treats it as OrganizationId; Valibot does not.
  v.transform((cipher) => {
    const { organizationID, ...rest } = cipher;
    return {
      ...rest,
      organizationId:
        typeof cipher.organizationId === "string"
          ? cipher.organizationId
          : typeof organizationID === "string"
            ? organizationID
            : "",
    };
  }),
);
const CollectionIdsSchema = v.pipe(
  v.array(v.pipe(v.string(), v.uuid())),
  v.minLength(1),
);

// Android serializes these wrapper properties in PascalCase while web/CLI use
// camelCase. ASP.NET accepts both casing variants, so normalize them here and
// keep the rest of the application on one typed representation.
export const CipherShareSchema = v.pipe(
  v.union([
    v.object({
      cipher: CipherForOrganizationSchema,
      collectionIds: CollectionIdsSchema,
    }),
    v.object({
      Cipher: CipherForOrganizationSchema,
      CollectionIds: CollectionIdsSchema,
    }),
  ]),
  v.transform((body) =>
    "cipher" in body
      ? body
      : { cipher: body.Cipher, collectionIds: body.CollectionIds },
  ),
);

// Native clients also wrap personal creates: unlike sharing, creation does not
// require an organization or collections. Ownership and write permissions remain
// enforced by createCipherFromBody; do not weaken CipherShareSchema to allow this.
const CreateCollectionIdsSchema = v.nullish(
  v.array(v.pipe(v.string(), v.uuid())),
  [],
);
const CipherCreateEnvelopeSchema = v.pipe(
  v.union([
    v.object({
      cipher: CipherSchema,
      collectionIds: CreateCollectionIdsSchema,
    }),
    v.object({
      Cipher: CipherSchema,
      CollectionIds: CreateCollectionIdsSchema,
    }),
  ]),
  v.transform((body) =>
    "cipher" in body
      ? body
      : { cipher: body.Cipher, collectionIds: body.CollectionIds },
  ),
);

// Retain direct cipher bodies used by web/CLI callers of this endpoint.
export const CipherCreateSchema = v.union([
  CipherCreateEnvelopeSchema,
  CipherSchema,
]);

export const CipherPartialSchema = v.object({
  folderId: v.optional(v.nullable(v.pipe(v.string(), v.uuid()))),
  favorite: v.boolean(),
});

export const CipherCollectionsSchema = v.pipe(
  v.union([
    v.object({ collectionIds: v.array(v.pipe(v.string(), v.uuid())) }),
    v.object({ CollectionIds: v.array(v.pipe(v.string(), v.uuid())) }),
  ]),
  v.transform((body) =>
    "collectionIds" in body ? body : { collectionIds: body.CollectionIds },
  ),
);

export const CipherBulkCollectionsSchema = v.object({
  organizationId: v.pipe(v.string(), v.uuid()),
  cipherIds: v.pipe(v.array(v.pipe(v.string(), v.uuid())), v.minLength(1)),
  collectionIds: v.pipe(v.array(v.pipe(v.string(), v.uuid())), v.minLength(1)),
  removeCollections: v.optional(v.boolean(), false),
});

const CiphersForOrganizationSchema = v.pipe(
  v.array(
    v.pipe(
      v.union([
        v.looseObject({
          ...CipherEntries,
          id: v.pipe(v.string(), v.uuid()),
          organizationId: OrganizationIdSchema,
        }),
        v.looseObject({
          ...CipherEntries,
          id: v.pipe(v.string(), v.uuid()),
          organizationID: OrganizationIdSchema,
        }),
      ]),
      v.transform((cipher) => {
        const { organizationID, ...rest } = cipher;
        return {
          ...rest,
          organizationId:
            typeof cipher.organizationId === "string"
              ? cipher.organizationId
              : typeof organizationID === "string"
                ? organizationID
                : "",
        };
      }),
    ),
  ),
  v.minLength(1),
);

export const CipherBulkShareSchema = v.pipe(
  v.union([
    v.object({
      collectionIds: CollectionIdsSchema,
      ciphers: CiphersForOrganizationSchema,
    }),
    v.object({
      CollectionIds: CollectionIdsSchema,
      Ciphers: CiphersForOrganizationSchema,
    }),
  ]),
  v.transform((body) =>
    "ciphers" in body
      ? body
      : { ciphers: body.Ciphers, collectionIds: body.CollectionIds },
  ),
  v.check(
    (body) =>
      new Set(body.ciphers.map((cipher) => cipher.organizationId)).size === 1,
    "All ciphers must be for the same organization",
  ),
  v.check(
    (body) =>
      new Set(body.ciphers.map((cipher) => cipher.id)).size ===
      body.ciphers.length,
    "Cipher IDs must be unique",
  ),
);

export const CipherPurgeSchema = v.object({
  secret: v.pipe(v.string(), v.minLength(1)),
});

export const CipherPurgeQuerySchema = v.object({
  organizationId: v.optional(v.pipe(v.string(), v.uuid())),
});

const CipherIdsSchema = v.array(v.pipe(v.string(), v.minLength(1)));

export const BulkIdsSchema = v.object({
  ids: v.pipe(CipherIdsSchema, v.minLength(1)),
});

export const RestoreCiphersSchema = v.object({ ids: CipherIdsSchema });

export const MoveCiphersSchema = v.object({
  ids: v.pipe(v.array(v.pipe(v.string(), v.minLength(1))), v.minLength(1)),
  folderId: v.pipe(
    v.nullish(v.string(), null),
    v.transform((value) => value?.trim() || null),
  ),
});

export const CipherImportSchema = v.object({
  folders: v.optional(
    v.array(
      v.object({
        id: v.optional(v.pipe(v.string(), v.minLength(1))),
        name: v.pipe(v.string(), v.minLength(1)),
      }),
    ),
    [],
  ),
  ciphers: v.optional(
    v.array(
      v.pipe(
        v.looseObject({
          ...CipherEntries,
          id: v.optional(v.nullable(v.string())),
        }),
        v.check((cipher) => hasCipherContents(cipher), encryptedContentsError),
        // Imports use the same native cipher model as ordinary writes.
        v.transform((cipher) => {
          const { organizationID, ...rest } = cipher;
          return {
            ...rest,
            organizationId:
              rest.organizationId !== undefined
                ? rest.organizationId
                : (organizationID ?? undefined),
          };
        }),
      ),
    ),
    [],
  ),
  folderRelationships: v.optional(
    v.array(
      v.object({
        key: v.pipe(v.number(), v.integer(), v.minValue(0)),
        value: v.pipe(v.number(), v.integer(), v.minValue(0)),
      }),
    ),
    [],
  ),
});

export type CipherInput = v.InferOutput<typeof CipherSchema>;
export type CipherShareInput = v.InferOutput<typeof CipherShareSchema>;
export type CipherPartialInput = v.InferOutput<typeof CipherPartialSchema>;
export type CipherCollectionsInput = v.InferOutput<
  typeof CipherCollectionsSchema
>;
export type CipherBulkCollectionsInput = v.InferOutput<
  typeof CipherBulkCollectionsSchema
>;
export type CipherBulkShareInput = v.InferOutput<typeof CipherBulkShareSchema>;
export type BulkIdsInput = v.InferOutput<typeof BulkIdsSchema>;
export type MoveCiphersInput = v.InferOutput<typeof MoveCiphersSchema>;
export type CipherImportInput = v.InferOutput<typeof CipherImportSchema>;
