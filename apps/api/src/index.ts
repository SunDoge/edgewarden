import { isAccountKeyWriteConflict } from "./services/db/d1-dialect";
import { WorkerEntrypoint } from "cloudflare:workers";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";
import { LIMITS } from "./config";
import type { HonoEnv } from "./env";
import { dbMiddleware } from "./middleware/db";
import { publicRouter } from "./routes/public";
import { vaultRouter } from "./routes/vault";

const baseApp = new Hono<HonoEnv>();

// Bound request buffering before validators or handlers parse attacker-controlled
// bodies. File endpoints retain their documented 100 MiB allowance.
baseApp.use("*", async (c, next) => {
  const contentType = c.req.header("content-type")?.toLowerCase() ?? "";
  const maxSize = contentType.includes("application/json")
    ? LIMITS.requestBody.jsonBytes
    : contentType.includes("application/x-www-form-urlencoded")
      ? LIMITS.requestBody.formBytes
      : LIMITS.requestBody.blobBytes;
  return bodyLimit({
    maxSize,
    onError: (context) =>
      context.json(
        { message: "Request body is too large", object: "error" },
        413,
      ),
  })(c, next);
});

// Validate independent token-signing and persisted-data encryption secrets.
baseApp.use("*", async (c, next) => {
  if (
    !c.env.JWT_SECRET ||
    c.env.JWT_SECRET.length < LIMITS.auth.jwtSecretMinLength
  ) {
    return c.json(
      {
        message:
          "JWT_SECRET must be at least 32 characters. Set it in .dev.vars or as a Worker secret.",
        object: "error",
      },
      500,
    );
  }
  if (
    !c.env.DATA_ENCRYPTION_SECRET ||
    c.env.DATA_ENCRYPTION_SECRET.length < LIMITS.auth.jwtSecretMinLength
  ) {
    return c.json(
      {
        message:
          "DATA_ENCRYPTION_SECRET must be at least 32 characters. Set it in .dev.vars or as a Worker secret.",
        object: "error",
      },
      500,
    );
  }
  await next();
});

// CORS — echo back all origins so browser extensions work
baseApp.use(
  "*",
  cors({
    origin: (origin, c) => {
      const sameOrigin = origin === new URL(c.req.url).origin;
      const extensionOrigin =
        /^(chrome-extension|moz-extension|safari-web-extension):\/\//.test(
          origin,
        );
      const configured = String(c.env.CORS_ALLOWED_ORIGINS ?? "")
        .split(",")
        .map((value) => value.trim())
        .filter(Boolean);
      return sameOrigin || extensionOrigin || configured.includes(origin)
        ? origin
        : "";
    },
    credentials: true,
    allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowHeaders: [
      "Authorization",
      "Content-Type",
      "X-Requested-With",
      "Device-Type",
    ],
    maxAge: LIMITS.cors.preflightMaxAgeSeconds,
  }),
);

// Public icons are embedded by official clients, including notification iframes.
// Wrap secureHeaders so its default same-origin policy is overridden last.
baseApp.use("/icons/:host/icon.png", async (c, next) => {
  await next();
  c.header("Cross-Origin-Resource-Policy", "cross-origin");
});

// Security headers
baseApp.use(
  "*",
  secureHeaders({
    contentSecurityPolicy: {
      defaultSrc: ["'self'"],
      baseUri: ["'none'"],
      connectSrc: [
        "'self'",
        "wss:",
        "https://challenges.cloudflare.com",
        "https://api.pwnedpasswords.com",
      ],
      fontSrc: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      frameSrc: ["https://challenges.cloudflare.com"],
      imgSrc: ["'self'", "data:", "blob:"],
      manifestSrc: ["'self'"],
      objectSrc: ["'none'"],
      scriptSrc: ["'self'", "https://challenges.cloudflare.com"],
      scriptSrcAttr: ["'none'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      workerSrc: ["'self'", "blob:"],
    },
    xFrameOptions: "DENY",
    xContentTypeOptions: "nosniff",
    referrerPolicy: "no-referrer",
  }),
);

baseApp.use("*", dbMiddleware);

export const app = baseApp.route("/", publicRouter).route("/", vaultRouter);
export type AppType = typeof app;

// 404 fallback
app.notFound((c) => c.json({ message: "Not found", object: "error" }, 404));

app.onError((error, c) => {
  if (isAccountKeyWriteConflict(error))
    return c.json(
      {
        message: "The account encryption key changed. Sign in again.",
        object: "error",
      },
      409,
    );
  console.error(
    JSON.stringify({
      event: "request.error",
      requestId: c.req.header("cf-ray") ?? crypto.randomUUID(),
      method: c.req.method,
      path: c.req.path,
      errorName: error.name,
      errorMessage: error.message,
      cause:
        error.cause instanceof Error
          ? { name: error.cause.name, message: error.cause.message }
          : undefined,
    }),
  );
  return c.json({ message: "Internal server error", object: "error" }, 500);
});

import { runScheduledBackupIfDue } from "./services/backup/scheduler";
import { runScheduledMaintenance } from "./services/maintenance";

export { VaultRealtime } from "./durable-objects/vault-realtime";

export async function runScheduledTasks(
  env: CloudflareBindings,
): Promise<{ status: "ok" | "skipped"; message: string }> {
  const startedAt = Date.now();
  let backupResult: Awaited<ReturnType<typeof runScheduledBackupIfDue>> | null =
    null;
  let maintenanceResult: Awaited<
    ReturnType<typeof runScheduledMaintenance>
  > | null = null;
  const errors: unknown[] = [];
  try {
    backupResult = await runScheduledBackupIfDue(env);
  } catch (error) {
    errors.push(error);
    console.error(
      JSON.stringify({
        event: "backup.scheduled.error",
        error: error instanceof Error ? error.message : String(error),
      }),
    );
  }
  if (backupResult?.busy) {
    console.log(
      JSON.stringify({
        event: "scheduled.skipped_busy",
        durationMs: Date.now() - startedAt,
        backup: backupResult,
      }),
    );
    return {
      status: "skipped",
      message:
        "Skipped because a backup or maintenance task is already running.",
    };
  }
  try {
    maintenanceResult = await runScheduledMaintenance(env);
  } catch (error) {
    errors.push(error);
    console.error(
      JSON.stringify({
        event: "maintenance.scheduled.error",
        error: error instanceof Error ? error.message : String(error),
      }),
    );
  }
  console.log(
    JSON.stringify({
      event: "scheduled.completed",
      durationMs: Date.now() - startedAt,
      backup: backupResult,
      maintenance: maintenanceResult,
      errorCount: errors.length,
    }),
  );
  if (errors.length) {
    throw new AggregateError(errors, "One or more scheduled tasks failed");
  }
  if (backupResult?.failed) {
    throw new Error(
      `${backupResult.failed} scheduled backup destination(s) failed`,
    );
  }
  const cleaned = maintenanceResult
    ? maintenanceResult.refreshTokens +
      maintenanceResult.deviceTrustTokens +
      maintenanceResult.webauthnChallenges +
      maintenanceResult.attachmentDownloadTokens +
      maintenanceResult.attachmentUploads +
      maintenanceResult.authRequests +
      maintenanceResult.loginAttempts +
      maintenanceResult.loginEmailCodes +
      maintenanceResult.accountActionOtps
    : 0;
  return {
    status: "ok",
    message: `Backed up ${backupResult?.succeeded ?? 0} of ${backupResult?.due ?? 0} due destinations. Removed ${cleaned} temporary records, closed ${maintenanceResult?.expiredInvites ?? 0} expired invitations, approved ${maintenanceResult?.emergencyAccessApprovals ?? 0} due emergency access requests, processed ${maintenanceResult?.emergencyAccessReminders ?? 0} emergency access reminders, and collected ${maintenanceResult?.blobGc.deleted ?? 0} files.`,
  };
}

// Private RPC entrypoint used by the account-level cron-worker dispatcher.
export class ScheduledTasksService extends WorkerEntrypoint<CloudflareBindings> {
  async runScheduledTasks(_invocation: {
    scheduled_time: number;
    cron: string;
  }) {
    const result = await runScheduledTasks(this.env);
    return { ...result, completed_at: Date.now() };
  }
}

export default {
  fetch: app.fetch,
  async scheduled(
    _controller: ScheduledController,
    env: CloudflareBindings,
    ctx: ExecutionContext,
  ) {
    ctx.waitUntil(
      // Run backup before housekeeping. The orchestrator still runs maintenance
      // when backup configuration fails.
      runScheduledTasks(env),
    );
  },
} satisfies ExportedHandler<CloudflareBindings>;
