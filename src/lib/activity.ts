import { db, activitiesTable } from "@workspace/db";
import { logger } from "./logger";

export async function logActivity(
  userId: number | null,
  username: string | null,
  action: string,
  details?: string
): Promise<void> {
  try {
    await db.insert(activitiesTable).values({
      userId,
      username,
      action,
      details: details ?? null,
    });
  } catch (err) {
    logger.error({ err }, "Failed to log activity");
  }
}
