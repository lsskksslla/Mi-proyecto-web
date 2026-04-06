import { Router, type IRouter } from "express";
import { db, activitiesTable } from "@workspace/db";
import { requireAuth, type AuthRequest } from "../lib/auth";
import { desc } from "drizzle-orm";

const router: IRouter = Router();

router.get("/activities", requireAuth, async (_req: AuthRequest, res): Promise<void> => {
  const activities = await db
    .select()
    .from(activitiesTable)
    .orderBy(desc(activitiesTable.createdAt))
    .limit(200);
  res.json(activities);
});

export default router;
