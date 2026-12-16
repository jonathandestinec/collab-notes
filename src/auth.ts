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
