import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { join } from "node:path";

const dataDir = join(import.meta.dir, "..", "data");
mkdirSync(dataDir, { recursive: true });

export const db = new Database(join(dataDir, "app.db"), {
  create: true,
  strict: true,
});
db.run("PRAGMA journal_mode = WAL;");
db.run("PRAGMA foreign_keys = ON;");

db.run(
  `CREATE TABLE IF NOT EXISTS users (
        id  TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        password_hash  TEXT NOT NULL,
        created_at INTEGER NOT NULL DEFAULT(unixepoch()) 
    )`,
);

db.run(`
    CREATE TABLE IF NOT EXISTS sessions (
    id   TEXT PRIMARY KEY, 
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at  INTEGER NOT NULL)
`);
