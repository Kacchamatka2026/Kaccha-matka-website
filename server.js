const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const DB_DIR = process.env.DATA_DIR || __dirname;
fs.mkdirSync(DB_DIR, { recursive: true });

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12 || !SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("Set ADMIN_PASSWORD (12+ chars) and SESSION_SECRET (32+ chars) environment variables.");
  process.exit(1);
}

const db = new Database(path.join(DB_DIR, "results.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  value TEXT NOT NULL,
  created_at TEXT NOT NULL
)`);
const insertResult = db.prepare("INSERT INTO results (value, created_at) VALUES (?, ?)");
const listResults = db.prepare("SELECT id, value, created_at FROM results ORDER BY id DESC LIMIT 50");

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "10kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DB_DIR }),
  name: "km_admin_session",
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 2 * 60 * 60 * 1000 }
}));
app.use("/api/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false }));

const passwordHash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
const requireAdmin = (req, res, next) => req.session && req.session.admin ? next() : res.status(401).json({ error: "Admin login required" });

app.get("/api/results", (req, res) => res.json({ results: listResults.all() }));
app.get("/api/session", (req, res) => res.json({ loggedIn: !!(req.session && req.session.admin) }));
app.post("/api/login", async (req, res) => {
  const password = String((req.body || {}).password || "");
  if (!bcrypt.compareSync(password, passwordHash)) return res.status(401).json({ error: "पासवर्ड सही नहीं है।" });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Login could not be completed" });
    req.session.admin = true;
    req.session.save(err2 => err2 ? res.status(500).json({ error: "Session could not be saved" }) : res.json({ ok: true }));
  });
});
app.post("/api/logout", requireAdmin, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.post("/api/results", requireAdmin, (req, res) => {
  const value = String((req.body || {}).value || "").trim();
  if (!/^\d{1,2}$/.test(value)) return res.status(400).json({ error: "00 से 99 के बीच नंबर डालें।" });
  const createdAt = new Date().toISOString();
  const info = insertResult.run(value.padStart(2, "0"), createdAt);
  res.json({ ok: true, id: info.lastInsertRowid, value: value.padStart(2, "0"), created_at: createdAt });
});

app.use(express.static(path.join(__dirname, "public")));
app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.listen(PORT, "0.0.0.0", () => console.log(`Kaccha Matka demo board running on port ${PORT}`));
