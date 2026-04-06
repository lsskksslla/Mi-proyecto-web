import { Router, type IRouter } from "express";
import { db, usersTable } from "@workspace/db";
import { eq } from "drizzle-orm";
import { hashKey, generateToken, requireAuth, type AuthRequest } from "../lib/auth";
import { logActivity } from "../lib/activity";

const router: IRouter = Router();

router.post("/auth/login", async (req, res): Promise<void> => {
  const { username, key } = req.body;
  if (!username || !key) {
    res.status(400).json({ error: "Username and key are required" });
    return;
  }

  const [user] = await db.select().from(usersTable).where(eq(usersTable.username, username));
  if (!user) {
    res.status(401).json({ error: "Invalid credentials" });
    return;
  }
  if (user.keyHash !== hashKey(key)) {
    res.status(401).json({ error: "Invalid credentials" });
    return;
  }
  if (user.status === "blocked") {
    res.status(403).json({ error: "Account is blocked" });
    return;
  }
  if (user.status === "banned") {
    res.status(403).json({ error: "Account is banned" });
    return;
  }

  const token = generateToken(user.id, user.username, user.role);
  await logActivity(user.id, user.username, "login", `User ${user.username} logged in`);

  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      role: user.role,
      status: user.status,
      avatarUrl: user.avatarUrl,
      createdAt: user.createdAt,
    },
  });
});

router.get("/auth/me", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const userId = req.user!.userId;
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (!user) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  res.json({
    id: user.id,
    username: user.username,
    role: user.role,
    status: user.status,
    avatarUrl: user.avatarUrl,
    createdAt: user.createdAt,
  });
});

router.post("/auth/logout", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  await logActivity(req.user!.userId, req.user!.username, "logout", `User ${req.user!.username} logged out`);
  res.json({ success: true });
});

router.patch("/auth/update-profile", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const { avatarUrl } = req.body;
  const userId = req.user!.userId;
  const [updated] = await db
    .update(usersTable)
    .set({ avatarUrl: avatarUrl ?? null })
    .where(eq(usersTable.id, userId))
    .returning();
  res.json({
    id: updated.id,
    username: updated.username,
    role: updated.role,
    status: updated.status,
    avatarUrl: updated.avatarUrl,
    createdAt: updated.createdAt,
  });
});

export default router;
