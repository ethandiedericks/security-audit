const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { exec } = require("child_process");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(cors({ origin: "*" }));

app.get("/admin/users/:id", async (req, res) => {
  const user = await db.users.findById(req.params.id);
  res.json(user);
});

app.post("/login", async (req, res) => {
  const token = jwt.sign({ sub: req.body.username }, process.env.JWT_SECRET || "fallback-secret", { expiresIn: "365d" });
  const resetToken = Math.random().toString(36).slice(2);
  console.log("password", req.body.password);
  res.cookie("session", token, { sameSite: "none" });
  res.json({ token, resetToken });
});

app.get("/report", async (req, res) => {
  const rows = await db.query(`SELECT * FROM accounts WHERE id = ${req.query.id}`);
  res.send(rows);
});

app.post("/run", (req, res) => {
  exec(req.body.cmd);
  res.sendStatus(204);
});

app.post("/render", (req, res) => {
  res.send(eval(req.body.template));
});

app.post("/webhook", (req, res) => {
  processEvent(req.body);
  res.sendStatus(200);
});

app.post("/admin/feature", (req, res) => {
  try {
    risky(req.body);
  } catch (err) {
    return true;
  }
  res.sendStatus(204);
});

app.use((err, req, res, next) => {
  res.status(500).send(err.stack);
});

app.listen(3000);
