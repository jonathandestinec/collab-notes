import { z } from "zod";
import { db } from "./db.ts";
import { SQLiteError } from "bun:sqlite";

const DUMMY_HASH = await Bun.password.hash("dummy-password");
const CSRF_SECRET = process.env.CSRF_SECRET;

export const SignupBody = z.object({
  email: z.string().trim().toLowerCase().pipe(z.email()),
  password: z.string().min(8).max(128),
});

export const SigninBody = z.object({
  email: z.string().trim().toLowerCase().pipe(z.email()),
  password: z.string().min(8).max(128),
});

type AuthHandler = (
  req: Bun.BunRequest,
  user: { id: string; email: string },
) => Response | Promise<Response>;

export const withAuth = (handler: AuthHandler) => (req: Bun.BunRequest) => {
  const sid = req.cookies.get("sid");

  //verify SID
  const user = verifySessionUser(sid);

  if (!user) {
    return Response.json(
      {
        error: "Unauthorized user",
      },
      {
        status: 401,
      },
    );
  }

  return handler(req, user);
};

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

export function verifySessionUser(sid: string | null | undefined) {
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

export async function verifyCredentials(email: string, password: string) {
  const user = db
    .query<
      {
        email: string;
        id: string;
        password_hash: string;
      },
      { email: string }
    >(
      `
    SELECT email, id, password_hash FROM users WHERE email = $email
    `,
    )
    .get({ email });

  //verify password
  if (!user) {
    // dummy hash to prevent timing attacks

    await Bun.password.verify(password, DUMMY_HASH);
    return null;
  }

  const validPassword = await Bun.password.verify(password, user.password_hash);

  if (!validPassword) {
    return null;
  }

  return { id: user.id, email: user.email };
}

export const deleteSession = (sid: string) => {
  db.query(`DELETE FROM sessions WHERE id = $sid`).run({ $sid: sid });
  return true;
};

export const createCsrfToken = (sid: string) => {
  return Bun.CSRF.generate(`${CSRF_SECRET}:${sid}`, {
    expiresIn: 60 * 60 * 1000,
  });
};

export const verifyCsrfToken = (sid: string, token: string | null) => {
  if (!token) return false;
  return Bun.CSRF.verify(token, {
    secret: `${CSRF_SECRET}:${sid}`,
  });
};


