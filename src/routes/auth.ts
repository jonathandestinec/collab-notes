import { SigninBody, SignupBody, verifyCredentials } from "../auth";
import z from "zod";
import { createUser } from "../auth";
import { startSession } from "../auth";
import { getSessionUser } from "../auth";

export const signup = async (req: Bun.BunRequest) => {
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
};

export const me = async (req: Bun.BunRequest) => {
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

  return Response.json(userSession, {
    status: 200,
  });
};

export const login = async (req: Bun.BunRequest) => {
  const body = await req.json().catch(() => null);

  const parsed = SigninBody.safeParse(body);

  if (!parsed.success) {
    return Response.json(
      {
        error: z.flattenError(parsed.error),
      },
      {
        status: 400,
      },
    );
  }

  const user = await verifyCredentials(parsed.data.email, parsed.data.password);

  if (!user) {
    return Response.json(
      {
        error: "Invalid credentials",
      },
      {
        status: 401,
      },
    );
  }

  startSession(req, user.id);

  return Response.json(user, { status: 200 });
};

export const authRoutes = {
  "/api/signup": {
    POST: signup,
  },
  "/api/me": {
    GET: me,
  },
  "/api/login": {
    POST: login,
  },
};
