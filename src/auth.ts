import { z } from "zod";
import { db } from "./db.ts";
import { SQLiteError } from "bun:sqlite";

export const SignupBody = z.object({
  email: z.string().trim().toLowerCase().pipe(z.email()),
  password: z.string().min(8).max(128),
});

export async function createUser(email: string, password: string) {
  // create a random ID for the user
  const id = crypto.randomUUID();
  // Hash their password
  const passwordHash = await Bun.password.hash(password);

  // run db query
  try {
    db.query(
      `
    INSERT INTO users (id, email, password_hash) VALUES ($id, $email, $passwordHash)
  `,
    ).run(id, email, passwordHash);
  } catch (error) {
    if (
      error instanceof SQLiteError &&
      error.code === "SQLITE_CONSTRAINT_UNIQUE"
    ) {
      return null;
    }
    throw error;
  }

  return { id, email };
}

const SESSION_TTL = 60 * 60 * 24 * 7; // 7 days, in seconds

export const createSession = (userId: string) => {
  const id = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString(
    "base64url",
  );

  const expiresAt = Math.floor(Date.now() / 1000) + SESSION_TTL;

  // add user session to sessions table
  db.query(
    `INSERT INTO sessions (id, user_id, expires_at) VALUES ($id, $userId, $expiresAt)`,
  ).run(id, userId, expiresAt);

  return { id, maxAge: SESSION_TTL };
};

export const startSession = (req: Bun.BunRequest, userId: string) => {
  const session = createSession(userId);
  req.cookies.set("sid", session.id, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: session.maxAge,
  });
};

export function getSessionUser(sid: string | null | undefined) {
  if (!sid) {
    return null;
  }

  // your query + checks
  const sessionUser = db
    .query(
      `SELECT users.id, users.email, sessions.expires_at FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.id = $sid`,
    )
    .get({ $sid: sid }) as
    | { id: string; email: string; expires_at: number }
    | undefined;

  if (!sessionUser || sessionUser.expires_at < Math.floor(Date.now() / 1000)) {
    return null;
  }

  return { id: sessionUser.id, email: sessionUser.email };
}
