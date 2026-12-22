require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const { z } = require("zod");

const app = express();
const PORT = process.env.PORT || 3003;

app.use(helmet());
app.use(express.json({ limit: "16kb" }));
app.use(cookieParser());
app.use(
  cors({
    origin: ["http://localhost:5500", "http://127.0.0.1:5500"],
    credentials: true
  })
);

const bookings = [];
let nextBookingId = 1;

const bookingSchema = z.object({
  eventId: z.coerce.number().int().positive(),
  quantity: z.coerce.number().int().min(1).max(10)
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
  res.json({ service: "booking-service", status: "ok" });
});

app.get("/api/bookings", requireAuth, (req, res) => {
  const mine = bookings.filter((b) => b.userId === req.user.userId);
  res.json({ bookings: mine });
});

app.post("/api/bookings", requireAuth, async (req, res) => {
  const parsed = bookingSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid booking payload" });
  }

  let eventsList = [];
  try {
    const evRes = await fetch(process.env.EVENT_SERVICE_URL);
    if (!evRes.ok) {
      return res.status(503).json({ error: "Event service unavailable" });
    }
    const data = await evRes.json();
    eventsList = data.events || [];
  } catch {
    return res.status(503).json({ error: "Event service unavailable" });
  }

  const targetEvent = eventsList.find((e) => e.id === parsed.data.eventId);
  if (!targetEvent) {
    return res.status(404).json({ error: "Event not found" });
  }

  if (parsed.data.quantity > targetEvent.remainingTickets) {
    return res.status(409).json({ error: "Not enough tickets remaining" });
  }

  const booking = {
    id: nextBookingId++,
    eventId: targetEvent.id,
    userId: req.user.userId,
    quantity: parsed.data.quantity,
    qrToken: crypto.randomBytes(16).toString("hex"),
    status: "CONFIRMED",
    createdAt: new Date().toISOString()
  };
  bookings.push(booking);

  await sendAuditEvent({
    action: "TICKET_BOOKED",
    actorId: req.user.userId,
    status: "SUCCESS"
  });

  return res.status(201).json(booking);
});

app.post("/api/bookings/verify-qr", requireAuth, async (req, res) => {
  const { qrToken } = req.body || {};
  if (typeof qrToken !== "string" || qrToken.length < 16) {
    return res.status(400).json({ error: "Invalid QR token" });
  }

  const booking = bookings.find((b) => b.qrToken === qrToken);
  if (!booking) {
    return res.status(404).json({ error: "Ticket not found" });
  }

  if (booking.userId !== req.user.userId && req.user.role !== "admin") {
    return res.status(403).json({ error: "Forbidden" });
  }

  booking.status = "CHECKED_IN";

  await sendAuditEvent({
    action: "QR_VERIFIED",
    actorId: req.user.userId,
    status: "SUCCESS"
  });

  return res.json({ valid: true, booking });
});

app.listen(PORT, () => {
  console.log(`booking-service running on http://localhost:${PORT}`);
});
