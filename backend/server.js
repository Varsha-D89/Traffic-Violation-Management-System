"use strict";
/**
 * Traffic Violation Management System - backend
 * Express + SQLite (better-sqlite3) + JWT auth with roles.
 *
 * Roles
 *   officer : record violations, view everything
 *   clerk   : view everything, change ticket status (paid / contested)
 *   admin   : everything, plus delete tickets and manage users
 */
const crypto = require("crypto");
const express = require("express");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const PORT = process.env.PORT || 4000;
const DB_FILE = process.env.DB_FILE || "tvms.db";
const IS_PROD = process.env.NODE_ENV === "production";

let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  if (IS_PROD) {
    console.error("JWT_SECRET must be set in production.");
    process.exit(1);
  }
  JWT_SECRET = crypto.randomBytes(32).toString("hex");
  console.warn("JWT_SECRET not set: using a temporary secret. Logins reset on restart.");
}

const VIOLATION_TYPES = {
  "Over-speeding": 1000,
  "Red light jumping": 1500,
  "No helmet": 500,
  "No seat belt": 1000,
  "Wrong-side driving": 1000,
  "Illegal parking": 500,
  "Using mobile while driving": 1000,
  "Driving without licence": 5000,
  "Drunk driving": 10000,
  "No insurance": 2000,
};
const STATUSES = ["Unpaid", "Paid", "Contested"];
const ROLES = ["officer", "clerk", "admin"];
const ID_OFFSET = 1000; // ticket TV-1001 is row id 1

/* ---------- database ---------- */
const db = new Database(DB_FILE);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('officer','clerk','admin')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS violations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  plate TEXT NOT NULL,
  driver TEXT NOT NULL,
  licence TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL,
  fine INTEGER NOT NULL CHECK (fine >= 0),
  occurred_at TEXT NOT NULL,
  location TEXT NOT NULL,
  officer TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Unpaid' CHECK (status IN ('Unpaid','Paid','Contested')),
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_v_plate ON violations(plate);
CREATE INDEX IF NOT EXISTS idx_v_status ON violations(status);
CREATE INDEX IF NOT EXISTS idx_v_date ON violations(occurred_at);
`);

// First run: create an admin account.
if (db.prepare("SELECT COUNT(*) AS n FROM users").get().n === 0) {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString("base64url");
  db.prepare("INSERT INTO users (username, password_hash, role) VALUES (?,?,'admin')")
    .run("admin", bcrypt.hashSync(pw, 12));
  console.log("Created user 'admin'" + (process.env.ADMIN_PASSWORD ? "." : ` with password: ${pw}  (change it now)`));
}

/* ---------- helpers ---------- */
const toApi = (r) => ({
  id: "TV-" + (ID_OFFSET + r.id),
  plate: r.plate,
  driver: r.driver,
  lic: r.licence,
  type: r.type,
  fine: r.fine,
  date: r.occurred_at,
  loc: r.location,
  officer: r.officer,
  note: r.note,
  status: r.status,
});
const parseTicketId = (s) => {
  const m = /^TV-(\d+)$/i.exec(String(s));
  const n = m ? parseInt(m[1], 10) - ID_OFFSET : NaN;
  return Number.isInteger(n) && n > 0 ? n : null;
};
const clean = (v, max = 200) => String(v ?? "").trim().slice(0, max);
const httpError = (status, message) => Object.assign(new Error(message), { status });
const wrap = (fn) => (req, res, next) => { try { fn(req, res, next); } catch (e) { next(e); } };

function validateViolation(b) {
  const plate = clean(b.plate, 12).replace(/\s/g, "").toUpperCase();
  if (!/^[A-Z0-9-]{4,12}$/.test(plate)) throw httpError(400, "Plate must be 4-12 letters, digits or hyphens.");
  const driver = clean(b.driver, 100);
  const location = clean(b.loc, 200);
  if (!driver) throw httpError(400, "Driver name is required.");
  if (!location) throw httpError(400, "Location is required.");
  if (!(b.type in VIOLATION_TYPES)) throw httpError(400, "Unknown violation type.");
  const when = new Date(b.date);
  if (isNaN(when)) throw httpError(400, "A valid date is required.");
  if (when.getTime() > Date.now() + 5 * 60 * 1000) throw httpError(400, "Date cannot be in the future.");
  const fine = b.fine === undefined || b.fine === "" ? VIOLATION_TYPES[b.type] : Number(b.fine);
  if (!Number.isInteger(fine) || fine < 0 || fine > 1000000) throw httpError(400, "Fine must be a whole number from 0 to 1,000,000.");
  return {
    plate, driver, location, fine,
    type: b.type,
    licence: clean(b.lic, 30),
    officer: clean(b.officer, 100),
    note: clean(b.note, 500),
    occurred_at: when.toISOString(),
  };
}

/* ---------- app ---------- */
const app = express();
app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
    },
  },
}));
if (process.env.CORS_ORIGIN) app.use(cors({ origin: process.env.CORS_ORIGIN.split(",") }));
app.use(express.json({ limit: "50kb" }));
app.use(express.static("public")); // put traffic-violation-system.html here as index.html

/* ---------- auth ---------- */
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false,
  message: { error: "Too many login attempts. Try again in 15 minutes." } });

function auth(req, _res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return next(httpError(401, "Sign in required."));
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    next(httpError(401, "Session expired. Sign in again."));
  }
}
const allow = (...roles) => (req, _res, next) =>
  roles.includes(req.user.role) ? next() : next(httpError(403, "Your role cannot do this."));

app.post("/api/auth/login", loginLimiter, wrap((req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(clean(req.body.username, 50));
  const ok = user && bcrypt.compareSync(String(req.body.password ?? ""), user.password_hash);
  if (!ok) throw httpError(401, "Wrong username or password.");
  const token = jwt.sign({ sub: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "8h" });
  res.json({ token, user: { username: user.username, role: user.role } });
}));

app.get("/api/auth/me", auth, (req, res) => res.json({ username: req.user.username, role: req.user.role }));

app.post("/api/users", auth, allow("admin"), wrap((req, res) => {
  const username = clean(req.body.username, 50);
  const password = String(req.body.password ?? "");
  if (!/^[A-Za-z0-9._-]{3,50}$/.test(username)) throw httpError(400, "Username: 3-50 letters, digits, dot, dash or underscore.");
  if (password.length < 8) throw httpError(400, "Password must be at least 8 characters.");
  if (!ROLES.includes(req.body.role)) throw httpError(400, "Role must be officer, clerk or admin.");
  try {
    const r = db.prepare("INSERT INTO users (username, password_hash, role) VALUES (?,?,?)")
      .run(username, bcrypt.hashSync(password, 12), req.body.role);
    res.status(201).json({ id: r.lastInsertRowid, username, role: req.body.role });
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) throw httpError(409, "That username is taken.");
    throw e;
  }
}));

/* ---------- reference data ---------- */
app.get("/api/violation-types", auth, (_req, res) =>
  res.json(Object.entries(VIOLATION_TYPES).map(([name, fine]) => ({ name, fine }))));

/* ---------- violations ---------- */
function buildFilter(q) {
  const where = [], args = [];
  if (q.status) {
    if (!STATUSES.includes(q.status)) throw httpError(400, "Unknown status.");
    where.push("status = ?"); args.push(q.status);
  }
  if (q.type) { where.push("type = ?"); args.push(String(q.type)); }
  if (q.plate) { where.push("plate = ?"); args.push(clean(q.plate, 12).toUpperCase()); }
  if (q.q) {
    const like = `%${clean(q.q, 60).replace(/[%_\\]/g, "\\$&")}%`;
    const tn = parseTicketId(q.q);
    where.push(`(plate LIKE ? ESCAPE '\\' OR driver LIKE ? ESCAPE '\\' OR location LIKE ? ESCAPE '\\'${tn ? " OR id = ?" : ""})`);
    args.push(like, like, like); if (tn) args.push(tn);
  }
  return { sql: where.length ? "WHERE " + where.join(" AND ") : "", args };
}

app.get("/api/violations", auth, wrap((req, res) => {
  const { sql, args } = buildFilter(req.query);
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 200);
  const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
  const total = db.prepare(`SELECT COUNT(*) AS n FROM violations ${sql}`).get(...args).n;
  const rows = db.prepare(`SELECT * FROM violations ${sql} ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?`)
    .all(...args, limit, (page - 1) * limit);
  res.json({ data: rows.map(toApi), total, page, limit });
}));

// Must be declared before /:id
app.get("/api/violations/export.csv", auth, allow("clerk", "admin"), wrap((req, res) => {
  const { sql, args } = buildFilter(req.query);
  const rows = db.prepare(`SELECT * FROM violations ${sql} ORDER BY occurred_at DESC`).all(...args).map(toApi);
  // Prefix cells that spreadsheets could treat as formulas.
  const cell = (v) => {
    let s = String(v ?? "");
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const head = ["Ticket", "Date", "Plate", "Driver", "Licence", "Violation", "Fine", "Location", "Officer", "Status"];
  const lines = [head.join(",")].concat(
    rows.map((v) => [v.id, v.date, v.plate, v.driver, v.lic, v.type, v.fine, v.loc, v.officer, v.status].map(cell).join(",")));
  res.type("text/csv").attachment("violations.csv").send(lines.join("\n"));
}));

app.get("/api/violations/:id", auth, wrap((req, res) => {
  const n = parseTicketId(req.params.id);
  const row = n && db.prepare("SELECT * FROM violations WHERE id = ?").get(n);
  if (!row) throw httpError(404, "Ticket not found.");
  res.json(toApi(row));
}));

app.post("/api/violations", auth, allow("officer", "admin"), wrap((req, res) => {
  const v = validateViolation(req.body);
  const r = db.prepare(`INSERT INTO violations
    (plate, driver, licence, type, fine, occurred_at, location, officer, note, created_by)
    VALUES (@plate, @driver, @licence, @type, @fine, @occurred_at, @location, @officer, @note, @by)`)
    .run({ ...v, by: req.user.sub });
  res.status(201).json(toApi(db.prepare("SELECT * FROM violations WHERE id = ?").get(r.lastInsertRowid)));
}));

// Allowed moves: Unpaid -> Paid | Contested, Contested -> Paid | Unpaid. Paid is final.
const MOVES = { Unpaid: ["Paid", "Contested"], Contested: ["Paid", "Unpaid"], Paid: [] };
app.patch("/api/violations/:id/status", auth, allow("clerk", "admin"), wrap((req, res) => {
  const n = parseTicketId(req.params.id);
  const row = n && db.prepare("SELECT * FROM violations WHERE id = ?").get(n);
  if (!row) throw httpError(404, "Ticket not found.");
  const next = req.body.status;
  if (!STATUSES.includes(next)) throw httpError(400, "Status must be Unpaid, Paid or Contested.");
  if (!MOVES[row.status].includes(next)) throw httpError(409, `A ${row.status} ticket cannot become ${next}.`);
  db.prepare("UPDATE violations SET status = ?, updated_at = datetime('now') WHERE id = ?").run(next, n);
  res.json(toApi(db.prepare("SELECT * FROM violations WHERE id = ?").get(n)));
}));

app.delete("/api/violations/:id", auth, allow("admin"), wrap((req, res) => {
  const n = parseTicketId(req.params.id);
  const r = n ? db.prepare("DELETE FROM violations WHERE id = ?").run(n) : { changes: 0 };
  if (!r.changes) throw httpError(404, "Ticket not found.");
  res.status(204).end();
}));

/* ---------- reports ---------- */
app.get("/api/stats", auth, wrap((_req, res) => {
  const t = db.prepare(`SELECT
      COUNT(*) AS total,
      COALESCE(SUM(CASE WHEN status='Unpaid' THEN fine END),0) AS unpaidAmount,
      COALESCE(SUM(CASE WHEN status='Paid' THEN fine END),0) AS paidAmount,
      SUM(status='Unpaid') AS unpaid, SUM(status='Paid') AS paid, SUM(status='Contested') AS contested
    FROM violations`).get();
  const byType = db.prepare("SELECT type, COUNT(*) AS count FROM violations GROUP BY type ORDER BY count DESC").all();
  const recent = db.prepare("SELECT * FROM violations ORDER BY occurred_at DESC LIMIT 5").all().map(toApi);
  res.json({ ...t, unpaid: t.unpaid || 0, paid: t.paid || 0, contested: t.contested || 0, byType, recent });
}));

app.get("/api/vehicles", auth, wrap((_req, res) => {
  const rows = db.prepare(`SELECT plate,
      (SELECT driver FROM violations v2 WHERE v2.plate = v.plate ORDER BY occurred_at DESC LIMIT 1) AS driver,
      COUNT(*) AS violations,
      SUM(fine) AS totalFines,
      COALESCE(SUM(CASE WHEN status != 'Paid' THEN fine END),0) AS outstanding
    FROM violations v GROUP BY plate ORDER BY violations DESC, outstanding DESC`).all();
  res.json(rows.map((r) => ({ ...r, repeatOffender: r.violations >= 3 })));
}));

/* ---------- errors ---------- */
app.use("/api", (_req, _res, next) => next(httpError(404, "Not found.")));
app.use((err, _req, res, _next) => {
  if (err.type === "entity.parse.failed") err = httpError(400, "Request body is not valid JSON.");
  const status = err.status || 500;
  if (status === 500) console.error(err);
  res.status(status).json({ error: status === 500 ? "Something went wrong on the server." : err.message });
});

app.listen(PORT, () => console.log(`TVMS API listening on http://localhost:${PORT}`));
