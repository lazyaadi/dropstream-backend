


import { io } from "socket.io-client";
const s = io("http://localhost:3001", {
  extraHeaders: { cookie: "sb_session=eyJlbWFpbCI6ImFrMzgwNzY1NEBnbWFpbC5jb20iLCJleHAiOjE3OTg3NzY5MTI1MzB9.d-ElYGIjWdWkSHkb-xKJHEwlXCZUr3ixQdoEc4jtS3M" },
});
s.on("connect", () => {
  console.log("CONNECTED");
  s.emit("rejoin_workspace", { workspaceName: "testlocal1", userName: "x", email: "ak3807654@gmail.com" });
  setTimeout(() => process.exit(0), 6000);
});
s.on("connect_error", (e) => console.log("CONNECT_ERROR:", e.message));
s.onAny((e, ...a) => console.log("EVENT:", e, JSON.stringify(a).slice(0, 300)));