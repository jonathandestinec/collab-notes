import {
  createCsrfToken,
  deleteSession,
  SigninBody,
  SignupBody,
  verifyCredentials,
  verifyCsrfToken,
} from "../authFunctions";
import z from "zod";
import { createUser } from "../authFunctions";
import { startSession } from "../authFunctions";
import { verifySessionUser } from "../authFunctions";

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
  const userSession = verifySessionUser(sid);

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

export const logout = (req: Bun.BunRequest) => {
  //check active session
  const sid = req.cookies.get("sid");
  const csrfToken = req.headers.get("x-CSRF-Token");

  if (!sid) {
    return new Response(null, {
      status: 204,
    });
  }

  if (!verifyCsrfToken(sid, csrfToken)) {
    return Response.json(
      {
        error: "Invalid CSRF Token",
      },
      { status: 403 },
    );
  }

  deleteSession(sid);

  req.cookies.delete("sid");

  return new Response(null, {
    status: 204,
  });
};

export const csrf = (req: Bun.BunRequest) => {
  const sid = req.cookies.get("sid");

  const verifiedUser = verifySessionUser(sid);

  if (!sid || !verifiedUser) {
    return Response.json(
      {
        error: "Unauthorized",
      },
      { status: 401 },
    );
  }

  const csrfToken = createCsrfToken(sid);
  return Response.json(
    {
      token: csrfToken,
    },
    {
      status: 200,
    },
  );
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
  "/api/logout": {
    POST: logout,
  },
  "/api/csrf": {
    GET: csrf,
  },
};
