const express = require("express");
const { execFile } = require("child_process");
const app = express();
const HOSTS = { web: "192.0.2.10", mail: "192.0.2.20" };

app.get("/ping", (req, res) => {
  if (req.query.host !== "web" && req.query.host !== "mail") return res.sendStatus(400);
  execFile("ping", ["-c", "1", HOSTS[req.query.host]], (err, out) => res.type("text/plain").send(String(out)));
});

app.listen(3000);
