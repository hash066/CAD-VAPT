const express = require("express");
const app = express();
app.get("/health", (_req, res) => res.json({ ok: true }));
app.get("/notes/:id", requireUser, getNote);
app.post("/notes/:id/share", requireUser, shareNote);
module.exports = app;
