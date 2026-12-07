import { Hono } from "hono";
import type { HonoEnv } from "../../env";
import {
  createAttachment,
  deleteAttachment,
  getAttachment,
  renewAttachmentUpload,
  uploadAttachment,
} from "../../handlers/attachments";
import {
  archiveCipher,
  archiveCiphers,
  createCipher,
  createCipherInOrganization,
  deleteCiphers,
  getCipher,
  hardDeleteCipher,
  hardDeleteCiphers,
  importCiphers,
  listCiphers,
  moveCiphers,
  purgeCiphers,
  putDeleteCipher,
  restoreCipher,
  restoreCiphers,
  shareCipher,
  shareCiphers,
  unarchiveCipher,
  unarchiveCiphers,
  updateCipher,
  updateCipherCollections,
  updateCipherCollectionsBulk,
  updateCipherCollectionsV2,
  updateCipherPartial,
} from "../../handlers/ciphers";
import {
  listAssignedOrganizationCiphers,
  listOrganizationCiphers,
} from "../../handlers/ciphers/organization-list";
import { createCipherAdmin } from "../../handlers/ciphers/create";
import {
  deleteOrganizationCiphers,
  restoreOrganizationCiphers,
  trashOrganizationCiphers,
} from "../../handlers/ciphers/organization-lifecycle";
import { getCipherAdmin } from "../../handlers/ciphers/update";
import { importOrganizationVault } from "../../handlers/organization-transfer";
import {
  requireCipher,
  requireCipherWrite,
  requireOrganizationCipherAdmin,
} from "../../middleware/resources";

export const cipherRoutes = new Hono<HonoEnv>()
  .get("/api/ciphers", ...listCiphers)
  .get("/api/ciphers/organization-details", ...listOrganizationCiphers)
  .get(
    "/api/ciphers/organization-details/assigned",
    ...listAssignedOrganizationCiphers,
  )
  .post("/api/ciphers", ...createCipher)
  .post("/api/ciphers/create", ...createCipherInOrganization)
  .post("/api/ciphers/admin", ...createCipherAdmin)
  .delete("/api/ciphers/admin", ...deleteOrganizationCiphers)
  .put("/api/ciphers/delete-admin", ...trashOrganizationCiphers)
  .put("/api/ciphers/restore-admin", ...restoreOrganizationCiphers)
  .post("/api/ciphers/import", ...importCiphers)
  .post("/api/ciphers/import-organization", ...importOrganizationVault)
  .put("/api/ciphers/delete", ...deleteCiphers)
  .delete("/api/ciphers", ...hardDeleteCiphers)
  .put("/api/ciphers/restore", ...restoreCiphers)
  .put("/api/ciphers/move", ...moveCiphers)
  .put("/api/ciphers/archive", ...archiveCiphers)
  .put("/api/ciphers/unarchive", ...unarchiveCiphers)
  .post("/api/ciphers/bulk-collections", ...updateCipherCollectionsBulk)
  .put("/api/ciphers/share", ...shareCiphers)
  .post("/api/ciphers/purge", ...purgeCiphers)
  .get("/api/ciphers/:id/details", requireCipher, ...getCipher)
  .get(
    "/api/ciphers/:id/admin",
    requireCipher,
    requireOrganizationCipherAdmin,
    ...getCipherAdmin,
  )
  .put(
    "/api/ciphers/:id/admin",
    requireCipher,
    requireOrganizationCipherAdmin,
    ...updateCipher,
  )
  .put(
    "/api/ciphers/:id/collections-admin",
    requireCipher,
    requireOrganizationCipherAdmin,
    ...updateCipherCollections,
  )
  .put(
    "/api/ciphers/:id/delete-admin",
    requireCipher,
    requireOrganizationCipherAdmin,
    ...putDeleteCipher,
  )
  .put(
    "/api/ciphers/:id/restore-admin",
    requireCipher,
    requireOrganizationCipherAdmin,
    ...restoreCipher,
  )
  .delete(
    "/api/ciphers/:id/admin",
    requireCipher,
    requireOrganizationCipherAdmin,
    ...hardDeleteCipher,
  )
  .get("/api/ciphers/:id", requireCipher, ...getCipher)
  .put("/api/ciphers/:id", requireCipher, requireCipherWrite, ...updateCipher)
  .put("/api/ciphers/:id/partial", requireCipher, ...updateCipherPartial)
  .put(
    "/api/ciphers/:id/share",
    requireCipher,
    requireCipherWrite,
    ...shareCipher,
  )
  .put(
    "/api/ciphers/:id/collections",
    requireCipher,
    requireCipherWrite,
    ...updateCipherCollections,
  )
  .put(
    "/api/ciphers/:id/collections_v2",
    requireCipher,
    requireCipherWrite,
    ...updateCipherCollectionsV2,
  )
  .delete(
    "/api/ciphers/:id",
    requireCipher,
    requireCipherWrite,
    ...hardDeleteCipher,
  )
  .put(
    "/api/ciphers/:id/delete",
    requireCipher,
    requireCipherWrite,
    ...putDeleteCipher,
  )
  .put(
    "/api/ciphers/:id/restore",
    requireCipher,
    requireCipherWrite,
    ...restoreCipher,
  );

export const cipherArchiveRoutes = new Hono<HonoEnv>()
  .put("/api/ciphers/:id/archive", requireCipher, ...archiveCipher)
  .put("/api/ciphers/:id/unarchive", requireCipher, ...unarchiveCipher);

export const attachmentRoutes = new Hono<HonoEnv>()
  .post(
    "/api/ciphers/:id/attachment/v2",
    requireCipher,
    requireCipherWrite,
    ...createAttachment,
  )
  .get(
    "/api/ciphers/:id/attachment/:attachmentId/renew",
    requireCipher,
    requireCipherWrite,
    ...renewAttachmentUpload,
  )
  .post(
    "/api/ciphers/:id/attachment/:attachmentId",
    requireCipher,
    requireCipherWrite,
    ...uploadAttachment,
  )
  .get(
    "/api/ciphers/:id/attachment/:attachmentId",
    requireCipher,
    ...getAttachment,
  )
  .get(
    "/api/ciphers/:id/attachment/:attachmentId/admin",
    requireCipher,
    requireOrganizationCipherAdmin,
    ...getAttachment,
  )
  .delete(
    "/api/ciphers/:id/attachment/:attachmentId/admin",
    requireCipher,
    requireOrganizationCipherAdmin,
    ...deleteAttachment,
  )
  .delete(
    "/api/ciphers/:id/attachment/:attachmentId",
    requireCipher,
    requireCipherWrite,
    ...deleteAttachment,
  );
