# Secure Event Registration & Ticket Booking System (IKB 21503 - Option 8)

Microservices-based web application developed for **IKB 21503 Secure Software Development** (UniKL MIIT), aligned with OWASP Top 10:2025 and OWASP ASVS 5.0.0.

## Services & Ports
- `auth-service` (Port 3001) — Member 1: Authentication, RBAC, session/cookie security
- `event-service` (Port 3002) — Member 2: Event management & secure file uploads
- `booking-service` (Port 3003) — Member 3: Ticket booking, concurrency control & QR verification
- `audit-service` (Port 3004) — Member 4: Audit logging & security testing artifacts

## Quick Start
1. Copy `.env.example` to `.env` locally (do not commit `.env`).
2. Install dependencies inside each service folder you own (`npm install`).
3. Start services and verify `/health` endpoints.
