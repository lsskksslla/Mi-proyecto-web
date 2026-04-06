import crypto from "crypto";
import { type Request, type Response, type NextFunction } from "express";
import { db } from "@workspace/db";
import { usersTable } from "@workspace/db";
import { eq } from "drizzle-orm";

const SESSION_SECRET = process.env.SESSION_SECRET || "spx-default-secret-2026";

export function hashKey(key: string): string {
  return crypto.createHmac("sha256", SESSION_SECRET).update(key).digest("hex");
}

export function generateToken(userId: number, username: string, role: string): string {
  const payload = { userId, username, role, iat: Date.now() };
  const payloadStr = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(payloadStr).digest("base64url");
  return `${payloadStr}.${sig}`;
}

export function verifyToken(token: string): { userId: number; username: string; role: string } | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const [payloadStr, sig] = parts;
    if (!payloadStr || !sig) return null;
    const expectedSig = crypto.createHmac("sha256", SESSION_SECRET).update(payloadStr).digest("base64url");
    if (sig !== expectedSig) return null;
    const payload = JSON.parse(Buffer.from(payloadStr, "base64url").toString("utf-8"));
    return payload;
  } catch {
    return null;
  }
}

export interface AuthRequest extends Request {
  user?: { userId: number; username: string; role: string };
}

export async function requireAuth(req: AuthRequest, res: Response, next: NextFunction): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  const token = authHeader.slice(7);
  const payload = verifyToken(token);
  if (!payload) {
    res.status(401).json({ error: "Invalid token" });
    return;
  }

  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, payload.userId));
  if (!user) {
    res.status(401).json({ error: "User not found" });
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

  req.user = payload;
  next();
}

export function generateApiKey(): string {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const segments = [8, 4, 4, 4, 12];
  return segments
    .map((len) =>
      Array.from({ length: len }, () => chars[Math.floor(Math.random() * chars.length)]).join("")
    )
    .join("-");
}

const ROLE_RANK: Record<string, number> = { leader: 4, owner: 3, admin: 2, user: 1 };

export function canActOn(actorRole: string, targetRole: string): boolean {
  if (actorRole === "leader") return true;
  return (ROLE_RANK[actorRole] ?? 0) > (ROLE_RANK[targetRole] ?? 0);
}
