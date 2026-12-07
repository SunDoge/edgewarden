import { canManageOrganizationCollections } from "@edgewarden/shared";
import type { Selectable } from "kysely";
import type { Collections, OrgMembers } from "../../types/db";
import { toIso } from "../../utils/time";

type CollectionRow = Pick<
  Selectable<Collections>,
  "id" | "org_id" | "name" | "created_at" | "updated_at"
> &
  Partial<Pick<Selectable<Collections>, "external_id">>;

export function collectionToResponse(collection: CollectionRow) {
  return {
    id: collection.id,
    organizationId: collection.org_id,
    name: collection.name,
    externalId: collection.external_id ?? null,
    type: 0,
    defaultUserCollectionEmail: null,
    creationDate: toIso(collection.created_at),
    revisionDate: toIso(collection.updated_at),
    object: "collection",
  };
}

export function collectionDetailsToResponse(
  collection: CollectionRow,
  member: Pick<Selectable<OrgMembers>, "role" | "access_all">,
  access?: { read_only: number | null; hide_passwords: number | null },
) {
  const accessAll = member.access_all === 1;
  return {
    ...collectionToResponse(collection),
    readOnly: !accessAll && Boolean(access?.read_only),
    hidePasswords: !accessAll && Boolean(access?.hide_passwords),
    // The vault client uses Manage to allow item edits as well as collection edits.
    // Collection administrators without full vault access use the admin details.
    manage:
      accessAll &&
      canManageOrganizationCollections({ role: member.role, accessAll }),
    object: "collectionDetails",
  };
}
