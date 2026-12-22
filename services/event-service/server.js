require("dotenv").config();
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const multer = require("multer");
const { z } = require("zod");

const app = express();
const PORT = process.env.PORT || 3002;
const UPLOAD_DIR = path.resolve(__dirname, process.env.UPLOAD_DIR || "../../uploads_private");

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(helmet());
app.use(express.json({ limit: "16kb" }));
app.use(cookieParser());
app.use(
  cors({
    origin: ["http://localhost:5500", "http://127.0.0.1:5500"],
    credentials: true
  })
);

const events = [];
let nextEventId = 1;

const eventSchema = z.object({
  title: z.string().min(3).max(120),
  date: z.string().min(4).max(40),
  capacity: z.coerce.number().int().min(1).max(100000)
});

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const safeName = `${crypto.randomUUID()}.png`;
    cb(null, safeName);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype === "image/png" || file.mimetype === "image/jpeg") {
      return cb(null, true);
    }
    return cb(new Error("Only PNG and JPEG files are allowed"));
  }
});

async function requireAuth(req, res, next) {
  const cookieHeader = req.headers.cookie;
  if (!cookieHeader) {
    return res.status(401).json({ error: "Unauthenticated" });
  }
  try {
    const response = await fetch(process.env.AUTH_VERIFY_URL, {
      headers: { Cookie: cookieHeader }
    });
    if (!response.ok) {
      return res.status(401).json({ error: "Invalid session" });
    }
    req.user = await response.json();
    return next();
  } catch {
    return res.status(503).json({ error: "Auth service unavailable" });
  }
}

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
    // Fail-safe
  }
}

app.get("/health", (req, res) => {
  res.json({ service: "event-service", status: "ok" });
});

app.get("/api/events", (req, res) => {
  res.json({ events });
});

app.post("/api/events", requireAuth, upload.single("banner"), async (req, res) => {
  const parsed = eventSchema.safeParse(req.body);
  if (!parsed.success) {
    if (req.file) fs.unlink(req.file.path, () => {});
    return res.status(400).json({ error: "Invalid event payload" });
  }

  const event = {
    id: nextEventId++,
    ...parsed.data,
    remainingTickets: parsed.data.capacity,
    ownerId: req.user.userId,
    bannerFile: req.file ? path.basename(req.file.path) : null
  };
  events.push(event);

  await sendAuditEvent({
    action: "EVENT_CREATED",
    actorId: req.user.userId,
    status: "SUCCESS"
  });

  return res.status(201).json(event);
});

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError || err?.message?.includes("PNG")) {
    return res.status(400).json({ error: err.message });
  }
  return res.status(500).json({ error: "Internal server error" });
});

app.listen(PORT, () => {
  console.log(`event-service running on http://localhost:${PORT}`);
});
