import { Router, type IRouter } from "express";
import { db, keysTable } from "@workspace/db";
import { eq, and } from "drizzle-orm";
import { requireAuth, generateApiKey, type AuthRequest } from "../lib/auth";
import { logActivity } from "../lib/activity";

const router: IRouter = Router();

function toKeyDto(k: typeof keysTable.$inferSelect) {
  return {
    id: k.id,
    keyValue: k.keyValue,
    status: k.status,
    deviceUid: k.deviceUid,
    durationDays: k.durationDays,
    durationHours: k.durationHours,
    expiresAt: k.expiresAt,
    activatedAt: k.activatedAt,
    resetUntil: k.resetUntil,
    createdBy: k.createdBy,
    createdAt: k.createdAt,
  };
}

function isExpired(k: typeof keysTable.$inferSelect): boolean {
  if (!k.expiresAt) return false;
  return new Date() > new Date(k.expiresAt);
}

router.get("/keys", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const userId = req.user!.userId;
  const keys = await db.select().from(keysTable).where(eq(keysTable.createdBy, userId));
  const mapped = keys.map((k) => {
    if (isExpired(k) && k.status === "active") {
      return { ...toKeyDto(k), status: "expired" as const };
    }
    return toKeyDto(k);
  });
  res.json(mapped);
});

router.get("/keys/all", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const { role } = req.user!;
  if (!["leader", "owner", "admin"].includes(role)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }
  const keys = await db.select().from(keysTable).orderBy(keysTable.createdAt);
  res.json(keys.map(toKeyDto));
});

router.post("/keys", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const userId = req.user!.userId;
  const { durationDays, durationHours, count = 1 } = req.body;

  const safeCount = Math.min(Math.max(1, count), 500);

  let expiresAt: Date | null = null;
  if (durationDays && durationDays > 0) {
    expiresAt = new Date(Date.now() + durationDays * 24 * 60 * 60 * 1000);
  } else if (durationHours && durationHours > 0) {
    expiresAt = new Date(Date.now() + durationHours * 60 * 60 * 1000);
  }

  const generated = [];
  for (let i = 0; i < safeCount; i++) {
    const keyValue = generateApiKey();
    const [key] = await db
      .insert(keysTable)
      .values({
        keyValue,
        status: "active",
        durationDays: durationDays ?? null,
        durationHours: durationHours ?? null,
        expiresAt,
        createdBy: userId,
      })
      .returning();
    generated.push(toKeyDto(key));
  }

  // Log activity with first 3 key values visible
  const keyPreview = generated.slice(0, 3).map((k) => k.keyValue).join(" | ");
  const moreText = safeCount > 3 ? ` (+${safeCount - 3} más)` : "";
  await logActivity(
    req.user!.userId,
    req.user!.username,
    "generate_keys",
    `Generated ${safeCount} key(s): ${keyPreview}${moreText}`
  );
  res.status(201).json(generated.length === 1 ? generated[0] : generated);
});

router.post("/keys/validate", async (req, res): Promise<void> => {
  const { keyValue, deviceUid } = req.body;
  if (!keyValue) {
    res.status(400).json({ error: "keyValue is required" });
    return;
  }

  const [key] = await db.select().from(keysTable).where(eq(keysTable.keyValue, keyValue));
  if (!key) {
    res.json({ valid: false, status: "not_found", deviceUid: null, expiresAt: null, message: "Key not found" });
    return;
  }

  if (isExpired(key)) {
    res.json({ valid: false, status: "expired", deviceUid: key.deviceUid, expiresAt: key.expiresAt, message: "Key has expired" });
    return;
  }
  if (key.status === "blocked") {
    res.json({ valid: false, status: "blocked", deviceUid: key.deviceUid, expiresAt: key.expiresAt, message: "Key is blocked" });
    return;
  }
  if (key.status === "deactivated") {
    res.json({ valid: false, status: "deactivated", deviceUid: key.deviceUid, expiresAt: key.expiresAt, message: "Key is deactivated" });
    return;
  }

  if (key.deviceUid && deviceUid && key.deviceUid !== deviceUid) {
    if (key.resetUntil && new Date() < new Date(key.resetUntil)) {
      res.json({ valid: false, status: "reset_cooldown", deviceUid: key.deviceUid, expiresAt: key.expiresAt, message: "Key was recently reset. Try again later." });
      return;
    }
  }

  res.json({
    valid: true,
    status: key.status,
    deviceUid: key.deviceUid,
    expiresAt: key.expiresAt,
    message: key.deviceUid ? `Key is active and bound to device: ${key.deviceUid}` : "Key is valid and unbound",
  });
});

router.post("/keys/activate", async (req, res): Promise<void> => {
  const { keyValue, deviceUid } = req.body;
  if (!keyValue || !deviceUid) {
    res.status(400).json({ error: "keyValue and deviceUid are required" });
    return;
  }

  const [key] = await db.select().from(keysTable).where(eq(keysTable.keyValue, keyValue));
  if (!key) {
    res.status(404).json({ error: "Key not found" });
    return;
  }
  if (key.status === "blocked" || key.status === "deactivated") {
    res.status(400).json({ error: `Key is ${key.status}` });
    return;
  }
  if (isExpired(key)) {
    res.status(400).json({ error: "Key has expired" });
    return;
  }
  if (key.deviceUid && key.deviceUid !== deviceUid) {
    if (key.resetUntil && new Date() < new Date(key.resetUntil)) {
      res.status(400).json({ error: "Key is in reset cooldown" });
      return;
    }
  }

  const [updated] = await db
    .update(keysTable)
    .set({ deviceUid, activatedAt: new Date(), resetUntil: null })
    .where(eq(keysTable.id, key.id))
    .returning();
  res.json(toKeyDto(updated));
});

router.delete("/keys/:id", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const raw = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const keyId = parseInt(raw, 10);
  const userId = req.user!.userId;
  const role = req.user!.role;

  const [key] = await db.select().from(keysTable).where(eq(keysTable.id, keyId));
  if (!key) {
    res.status(404).json({ error: "Key not found" });
    return;
  }
  if (key.createdBy !== userId && !["leader", "owner", "admin"].includes(role)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }

  await db.delete(keysTable).where(eq(keysTable.id, keyId));
  await logActivity(req.user!.userId, req.user!.username, "delete_key", `Deleted key ${key.keyValue}`);
  res.sendStatus(204);
});

router.patch("/keys/:id/block", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const raw = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const keyId = parseInt(raw, 10);
  const userId = req.user!.userId;
  const role = req.user!.role;
  const { blocked } = req.body;

  const [key] = await db.select().from(keysTable).where(eq(keysTable.id, keyId));
  if (!key) {
    res.status(404).json({ error: "Key not found" });
    return;
  }
  if (key.createdBy !== userId && !["leader", "owner", "admin"].includes(role)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }

  const newStatus = blocked ? "blocked" : "active";
  const [updated] = await db.update(keysTable).set({ status: newStatus }).where(eq(keysTable.id, keyId)).returning();
  await logActivity(req.user!.userId, req.user!.username, blocked ? "block_key" : "unblock_key", `${blocked ? "Blocked" : "Unblocked"} key ${key.keyValue}`);
  res.json(toKeyDto(updated));
});

router.patch("/keys/:id/deactivate", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const raw = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const keyId = parseInt(raw, 10);
  const userId = req.user!.userId;
  const role = req.user!.role;

  const [key] = await db.select().from(keysTable).where(eq(keysTable.id, keyId));
  if (!key) {
    res.status(404).json({ error: "Key not found" });
    return;
  }
  if (key.createdBy !== userId && !["leader", "owner", "admin"].includes(role)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }

  const [updated] = await db.update(keysTable).set({ status: "deactivated" }).where(eq(keysTable.id, keyId)).returning();
  await logActivity(req.user!.userId, req.user!.username, "deactivate_key", `Deactivated key ${key.keyValue}`);
  res.json(toKeyDto(updated));
});

router.patch("/keys/:id/reset", requireAuth, async (req: AuthRequest, res): Promise<void> => {
  const raw = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const keyId = parseInt(raw, 10);
  const userId = req.user!.userId;
  const role = req.user!.role;

  const [key] = await db.select().from(keysTable).where(eq(keysTable.id, keyId));
  if (!key) {
    res.status(404).json({ error: "Key not found" });
    return;
  }
  if (key.createdBy !== userId && !["leader", "owner", "admin"].includes(role)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }

  const resetUntil = new Date(Date.now() + 2 * 60 * 60 * 1000);
  const [updated] = await db
    .update(keysTable)
    .set({ deviceUid: null, activatedAt: null, resetUntil, status: "active" })
    .where(eq(keysTable.id, keyId))
    .returning();
  await logActivity(req.user!.userId, req.user!.username, "reset_key", `Reset key ${key.keyValue} (2h cooldown)`);
  res.json(toKeyDto(updated));
});

export default router;
