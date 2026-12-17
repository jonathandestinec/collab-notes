import "./db";
import home from "../public/index.html";
import { createUser, getSessionUser, SignupBody, startSession } from "./auth";
import { z } from "zod";
import { db } from "./db";
import { authRoutes } from "./routes/auth";

const server = Bun.serve({
  port: Number(process.env.PORT) || 3000,
  routes: {
    "/": home,
    "/health": () => new Response("ok"),
    ...authRoutes,
  },
});
console.log(`Listening on ${server.url}`);
