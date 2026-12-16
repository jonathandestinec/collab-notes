import "./db";
import home from "../public/index.html";
import { createUser, getSessionUser, SignupBody, startSession } from "./auth";
import { z } from "zod";
import { db } from "./db";

const server = Bun.serve({
  port: Number(process.env.PORT) || 3000,
  routes: {
    "/": home,
    "/health": () => new Response("ok"),
    "/api/signup": {
      POST: async (req) => {
        const body = await req.json().catch(() => null);

        // validate the body against the ZOD schema
        const parsed = SignupBody.safeParse(body);

        if (!parsed.success) {
          return Response.json(
            {
              error: z.flattenError(parsed.error),
            },
            {
              status: 409,
            },
          );
        }

        // now create user
        const user = await createUser(parsed.data.email, parsed.data.password);

        if (!user) {
          return Response.json(
            {
              error: "User already exists",
            },
            {
              status: 400,
            },
          );
        }

        startSession(req, user.id);

        return Response.json(user, { status: 201 });
      },
    },
    "/api/me": {
      GET: (req) => {
        const sid = req.cookies.get("sid");

        // GetSessionUser
        const userSession = getSessionUser(sid);

        if (!userSession) {
          return Response.json(
            {
              error: "Unauthorized",
            },
            {
              status: 401,
            },
          );
        }

        return Response.json(
          userSession,
          {
            status: 200,
          },
        );
      },
    },
  },
});
console.log(`Listening on ${server.url}`);
