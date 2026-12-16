import "./db";
import home from "../public/index.html";

const server = Bun.serve({
  port: Number(process.env.PORT) || 3000,
  routes: {
    "/": home,
    "/health": () => new Response("ok"),
  },
});
console.log(`Listening on ${server.url}`);
