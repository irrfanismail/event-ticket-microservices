require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { z } = require("zod");

const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  console.error("Missing JWT_SECRET in environment");
  process.exit(1);
}

app.use(helmet());
app.use(express.json({ limit: "16kb" }));
app.use(cookieParser());
app.use(
  cors({
    origin: ["http://localhost:5500", "http://127.0.0.1:5500"],
    credentials: true
  })
);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many attempts. Try again later." }
});

const users = [];
let nextId = 1;

const registerSchema = z.object({
  email: z.string().email().max(120),
  password: z.string().min(8).max(128),
  role: z.enum(["user", "admin"]).optional()
});

async function sendAuditEvent(event) {
  if (!process.env.AUDIT_SERVICE_URL) return;
  try {
    await fetch(process.env.AUDIT_SERVICE_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-internal-key": process.env.INTERNAL_SERVICE_KEY || ""
      },
      body: JSON.stringify(event)
    });
  } catch {
    // Fail-safe: do not leak internal errors if audit logger is temporarily down
  }
}

app.get("/health", (req, res) => {
  res.json({ service: "auth-service", status: "ok" });
});

app.post("/api/auth/register", authLimiter, async (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid registration input" });
  }

  const email = parsed.data.email.toLowerCase();
  if (users.some((u) => u.email === email)) {
    return res.status(409).json({ error: "Account already exists" });
  }

  const passwordHash = await bcrypt.hash(parsed.data.password, 12);
  const user = { id: nextId++, email, passwordHash, role: "user" };
  users.push(user);

  await sendAuditEvent({
    action: "USER_REGISTERED",
    actorId: user.id,
    status: "SUCCESS"
  });

  return res.status(201).json({ id: user.id, email: user.email, role: user.role });
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  const email = typeof req.body?.email === "string" ? req.body.email.toLowerCase() : "";
  const password = typeof req.body?.password === "string" ? req.body.password : "";

  const user = users.find((u) => u.email === email);
  const valid = user ? await bcrypt.compare(password, user.passwordHash) : false;

  if (!valid) {
    await sendAuditEvent({
      action: "LOGIN_FAILED",
      targetEmail: email,
      status: "FAILURE"
    });
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const token = jwt.sign(
    { sub: user.id, role: user.role },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.cookie("access_token", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 60 * 60 * 1000
  });

  await sendAuditEvent({
    action: "LOGIN_SUCCESS",
    actorId: user.id,
    status: "SUCCESS"
  });

  return res.json({ message: "Logged in", role: user.role });
});

app.post("/api/auth/logout", (req, res) => {
  res.clearCookie("access_token");
  return res.json({ message: "Logged out" });
});

app.get("/api/auth/verify", (req, res) => {
  const token = req.cookies?.access_token;
  if (!token) {
    return res.status(401).json({ error: "Unauthenticated" });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    return res.json({ valid: true, userId: payload.sub, role: payload.role });
  } catch {
    return res.status(401).json({ error: "Invalid or expired session" });
  }
});

app.use((err, req, res, next) => {
  res.status(500).json({ error: "Internal server error" });
});

app.listen(PORT, () => {
  console.log(`auth-service running on http://localhost:${PORT}`);
});
