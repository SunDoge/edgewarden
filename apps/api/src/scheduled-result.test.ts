import { beforeEach, describe, expect, it, vi } from "vitest";
vi.mock("./services/backup/scheduler", () => ({
  runScheduledBackupIfDue: vi.fn(),
}));
vi.mock("./services/maintenance", () => ({ runScheduledMaintenance: vi.fn() }));
import { runScheduledTasks } from "./index";
import { runScheduledBackupIfDue } from "./services/backup/scheduler";
import { runScheduledMaintenance } from "./services/maintenance";
const env = {} as CloudflareBindings;
beforeEach(() => vi.resetAllMocks());
describe("scheduled task result summaries", () => {
  it("reports a busy maintenance lease as skipped", async () => {
    vi.mocked(runScheduledBackupIfDue).mockResolvedValue({
      due: 0,
      succeeded: 0,
      failed: 0,
      busy: true,
    });
    expect(await runScheduledTasks(env)).toMatchObject({
      status: "skipped",
      message: expect.stringContaining("Skipped"),
    });
    expect(runScheduledMaintenance).not.toHaveBeenCalled();
  });
  it("reports actual backup and maintenance totals", async () => {
    vi.mocked(runScheduledBackupIfDue).mockResolvedValue({
      due: 3,
      succeeded: 3,
      failed: 0,
      busy: false,
    });
    vi.mocked(runScheduledMaintenance).mockResolvedValue({
      refreshTokens: 2,
      deviceTrustTokens: 0,
      webauthnChallenges: 1,
      attachmentDownloadTokens: 0,
      attachmentUploads: 0,
      authRequests: 0,
      loginAttempts: 0,
      loginEmailCodes: 2,
      accountActionOtps: 1,
      expiredInvites: 1,
      emergencyAccessApprovals: 2,
      emergencyAccessReminders: 1,
      purgedAttachments: 0,
      purgedCiphers: 0,
      purgedSends: 0,
      purgedOrganizations: 0,
      purgedUsers: 0,
      blobGc: { deleted: 2, referenced: 0, deferred: 0, contended: 0 },
    });
    const result = await runScheduledTasks(env);
    expect(result.status).toBe("ok");
    expect(result.message).toContain("Backed up 3 of 3 due destinations");
    expect(result.message).toContain("Removed 6 temporary records");
    expect(result.message).toContain(
      "approved 2 due emergency access requests",
    );
    expect(result.message).toContain("processed 1 emergency access reminders");
    expect(result.message).toContain("collected 2 files");
  });
  it("still throws failures after attempting maintenance", async () => {
    vi.mocked(runScheduledBackupIfDue).mockRejectedValue(
      new Error("backup offline"),
    );
    vi.mocked(runScheduledMaintenance).mockRejectedValue(
      new Error("maintenance offline"),
    );
    await expect(runScheduledTasks(env)).rejects.toThrow(AggregateError);
    expect(runScheduledMaintenance).toHaveBeenCalledOnce();
  });
});
