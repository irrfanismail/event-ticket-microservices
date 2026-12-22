# Event Ticket Microservices

A 4-part team project for event registration and ticket booking.

## Team Parts & Ports
- **auth-service** (Port `3001`) – Login, register, and check who is logged in
- **event-service** (Port `3002`) – Create and view events
- **booking-service** (Port `3003`) – Book tickets and check QR codes
- **audit-service** (Port `3004`) – Save logs of important actions

## How to Run Your Part
1. Open the folder for your service (example: `cd services/event-service`)
2. Copy the example settings file: `cp .env.example .env`
3. Install packages: `npm install`
4. Start the server: `node server.js`

## Rules for Working Together
- Do not upload `.env`, `node_modules/`, or `cookies.txt` to GitHub.
- Work in your own branch (example: `event-service-work`), then open a Pull Request before merging to `main`.
