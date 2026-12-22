require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const { z } = require("zod");

const app = express();
const PORT = process.env.PORT || 3004;
const INTERNAL_SERVICE_KEY = process.env.INTERNAL_SERVICE_KEY;

app.use(helmet());
app.use(express.json({ limit: "16kb" }));
app.use(
  cors({
    origin: ["http://localhost:5500", "http://127.0.0.1:5500"],
    credentials: true
  })
);

const auditSchema = z.object({
  action: z.string().min(1).max(80),
  actorId: z.union([z.number(), z.string()]).optional(),
  targetEmail: z.string().max(120).optional(),
  status: z.enum(["SUCCESS", "FAILURE"])
});

const auditLogs = [];

app.get("/health", (req, res) => {
  res.json({ service: "audit-service", status: "ok" });
});

app.post("/api/audit", (req, res) => {
  const key = req.header("x-internal-key");
  if (!INTERNAL_SERVICE_KEY || key !== INTERNAL_SERVICE_KEY) {
    return res.status(401).json({ error: "Unauthorized internal call" });
  }

  const parsed = auditSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid audit payload" });
  }

  const entry = {
    id: auditLogs.length + 1,
    timestamp: new Date().toISOString(),
    ...parsed.data
  };
  auditLogs.push(entry);

  return res.status(201).json({ recorded: true, id: entry.id });
});

app.get("/api/audit", (req, res) => {
  const key = req.header("x-internal-key");
  if (!INTERNAL_SERVICE_KEY || key !== INTERNAL_SERVICE_KEY) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  return res.json({ count: auditLogs.length, logs: auditLogs });
});

app.listen(PORT, () => {
  console.log(`audit-service running on http://localhost:${PORT}`);
});
