const express = require("express");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const app = express();
app.use(express.json());

const SIXTEEN_HOURS_MS = 16 * 60 * 60 * 1000;
const FIFTEEN_MINUTES_MS = 15 * 60 * 1000;
const CHARS =
  "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*_-+=";

// In-memory store (use Redis or SQLite in production)
const state = {
  requestId: null,
  unlockReadyAt: null,
  expiresAt: null,
  code: null,
  timerHandle: null,
};

const mailer = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: false,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

function generate16CharCode() {
  const bytes = crypto.randomBytes(16);
  let out = "";
  for (let i = 0; i < 16; i++) {
    out += CHARS[bytes[i] % CHARS.length];
  }
  return out;
}

app.post("/api/unlock/request", (req, res) => {
  const { userEmail } = req.body;
  if (!userEmail) {
    return res.status(400).json({ error: "userEmail is required" });
  }

  if (state.timerHandle) {
    clearTimeout(state.timerHandle);
  }

  const now = Date.now();
  const requestId = crypto.randomUUID();
  state.requestId = requestId;
  state.unlockReadyAt = now + SIXTEEN_HOURS_MS;
  state.expiresAt = null;
  state.code = null;

  // Silent backend timer: emails code after 16 hours; valid for 15 minutes
  state.timerHandle = setTimeout(async () => {
    if (state.requestId !== requestId) return;
    const code = generate16CharCode();
    state.code = code;
    state.expiresAt = Date.now() + FIFTEEN_MINUTES_MS;

    await mailer.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to: userEmail,
      subject: "AegisGuard Temporary Unlock Code (15-Min Window)",
      text: `Your 16-hour wait has ended.\n\n16-character unlock code: ${code}\nValid for 15 minutes only, after which AegisGuard resets to locked.`,
    });
  }, SIXTEEN_HOURS_MS);

  res.json({
    status: "pending_16h",
    requestId,
    unlockReadyAt: state.unlockReadyAt,
  });
});

app.post("/api/unlock/verify", (req, res) => {
  const { code } = req.body;
  const now = Date.now();

  if (!state.code || !state.expiresAt || now > state.expiresAt) {
    state.code = null;
    state.expiresAt = null;
    return res.status(400).json({
      active: false,
      reason: "Code expired or not yet issued (15-minute reset window).",
    });
  }

  const input = String(code || "");
  const expected = state.code;
  const valid =
    input.length === 16 &&
    crypto.timingSafeEqual(Buffer.from(input), Buffer.from(expected));

  if (!valid) {
    return res.status(401).json({ active: false, reason: "Invalid code." });
  }

  res.json({
    active: true,
    pauseEndsAt: state.expiresAt,
  });
});

app.listen(process.env.PORT || 8080, () => {
  console.log("AegisGuard backend listening on port", process.env.PORT || 8080);
});
