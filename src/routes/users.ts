import { Router, type IRouter } from "express";
import { db, usersTable } from "@workspace/db";
import { eq } from "drizzle-orm";
import { requireAuth, hashKey, canActOn, type AuthRequest } from "../lib/auth";
import { logActivity } from "../lib/activity";

const router: IRouter = Router();

const ALLOWED_ROLES = ["leader", "owner", "admin"];

function toUserDto(user: typeof usersTable.$inferSelect) {
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    status: user.status,
    avatarUrl: user.avatarUrl,
    createdAt: user.createdAt,
  };
}

router.get("/users", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  if (!ALLOWED_ROLES.includes(req.user!.role)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }
  const users = await db.select().from(usersTable).orderBy(usersTable.createdAt);
  res.json(users.map(toUserDto));
});

router.post("/users", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const actorRole = req.user!.role;
  if (!["leader", "owner"].includes(actorRole)) {
    res.status(403).json({ error: "Only leaders and owners can create users" });
    return;
  }
  const { username, key, role } = req.body;
  if (!username || !key || !role) {
    res.status(400).json({ error: "username, key, and role are required" });
    return;
  }
  if (!["owner", "admin", "user"].includes(role)) {
    res.status(400).json({ error: "Invalid role. Use: owner, admin, user" });
    return;
  }
  if (actorRole !== "leader" && role === "owner") {
    res.status(403).json({ error: "Only leaders can create owners" });
    return;
  }
  const existing = await db.select().from(usersTable).where(eq(usersTable.username, username));
  if (existing.length > 0) {
    res.status(400).json({ error: "Username already exists" });
    return;
  }
  const [user] = await db
    .insert(usersTable)
    .values({ username, keyHash: hashKey(key), role, status: "active" })
    .returning();
  await logActivity(req.user!.userId, req.user!.username, "create_user", `Created user ${username} with role ${role}`);
  res.status(201).json(toUserDto(user));
});

router.delete("/users/:id", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const raw = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const targetId = parseInt(raw, 10);
  const actorRole = req.user!.role;

  if (!["leader", "owner", "admin"].includes(actorRole)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }

  const [target] = await db.select().from(usersTable).where(eq(usersTable.id, targetId));
  if (!target) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  if (target.role === "leader") {
    res.status(403).json({ error: "Cannot ban the leader" });
    return;
  }
  if (!canActOn(actorRole, target.role)) {
    res.status(403).json({ error: "Insufficient permissions" });
    return;
  }

  await db.delete(usersTable).where(eq(usersTable.id, targetId));
  await logActivity(req.user!.userId, req.user!.username, "ban_user", `Banned user ${target.username}`);
  res.sendStatus(204);
});

router.patch("/users/:id/block", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const raw = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const targetId = parseInt(raw, 10);
  const actorRole = req.user!.role;
  const { blocked } = req.body;

  if (!["leader", "owner", "admin"].includes(actorRole)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }

  const [target] = await db.select().from(usersTable).where(eq(usersTable.id, targetId));
  if (!target) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  if (target.role === "leader") {
    res.status(403).json({ error: "Cannot block the leader" });
    return;
  }
  if (!canActOn(actorRole, target.role)) {
    res.status(403).json({ error: "Insufficient permissions" });
    return;
  }

  const newStatus = blocked ? "blocked" : "active";
  const [updated] = await db
    .update(usersTable)
    .set({ status: newStatus })
    .where(eq(usersTable.id, targetId))
    .returning();

  await logActivity(req.user!.userId, req.user!.username, blocked ? "block_user" : "unblock_user", `${blocked ? "Blocked" : "Unblocked"} user ${target.username}`);
  res.json(toUserDto(updated));
});

export default router;
