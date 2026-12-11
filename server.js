const express = require("express");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const app = express();
app.use(express.json());

const SIXTEEN_HOURS_MS = 16 * 60 * 60 * 1000;
const FIFTEEN_MINUTES_MS = 15 * 60 * 1000;
const THIRTY_MINUTES_MS = 30 * 60 * 1000;
const ONE_HOUR_MS = 60 * 60 * 1000;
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

// ---------------------------------------------------------------------------
// Email-change owner verification (added for Hinge v2.10).
//
// Changing the code email requires a code sent to the CURRENT email address,
// proving the owner approved the change (e.g. a father who installed Hinge
// on his son's phone with the father's email). The app keeps its existing
// 16-hour delay after a successful verify; these routes only prove ownership.
//
// Codes are 16 characters (same alphabet/style as unlock codes), stored only
// as a SHA-256 hash bound to currentEmail+newEmail, valid 30 minutes,
// single-use, max 5 verify attempts. Requests are rate-limited to 3 per
// hour per currentEmail. In-memory only, like the unlock state above: a
// restart drops pending codes and the user simply requests a new one
// (fail-closed - no code, no change).
// ---------------------------------------------------------------------------

// key: currentEmail (lowercased) -> { hash, newEmail, expiresAt, attempts }
const emailChangeCodes = new Map();
// key: currentEmail (lowercased) -> [request timestamps within the last hour]
const emailChangeRequests = new Map();

function isValidEmail(value) {
  if (typeof value !== "string") return false;
  const e = value.trim();
  const at = e.indexOf("@");
  const dot = e.lastIndexOf(".");
  return (
    at > 0 &&
    at === e.lastIndexOf("@") &&
    dot > at + 1 &&
    dot < e.length - 1 &&
    e.indexOf(" ") < 0
  );
}

function hashEmailChangeCode(currentEmail, newEmail, code) {
  return crypto
    .createHash("sha256")
    .update(currentEmail + "\n" + newEmail + "\n" + code)
    .digest();
}

app.post("/api/email-change/request", async (req, res) => {
  const currentEmail = String((req.body || {}).currentEmail || "").trim();
  const newEmail = String((req.body || {}).newEmail || "").trim();
  if (!isValidEmail(currentEmail) || !isValidEmail(newEmail)) {
    return res
      .status(400)
      .json({ error: "currentEmail and newEmail must be valid emails" });
  }
  if (currentEmail.toLowerCase() === newEmail.toLowerCase()) {
    return res
      .status(400)
      .json({ error: "newEmail is already the current email" });
  }

  const key = currentEmail.toLowerCase();
  const now = Date.now();
  const recent = (emailChangeRequests.get(key) || []).filter(
    (t) => now - t < ONE_HOUR_MS
  );
  if (recent.length >= 3) {
    return res
      .status(429)
      .json({ error: "Too many code requests. Try again later." });
  }
  recent.push(now);
  emailChangeRequests.set(key, recent);

  const code = generate16CharCode();
  emailChangeCodes.set(key, {
    hash: hashEmailChangeCode(key, newEmail.toLowerCase(), code),
    newEmail: newEmail.toLowerCase(),
    expiresAt: now + THIRTY_MINUTES_MS,
    attempts: 0,
  });

  try {
    await mailer.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to: currentEmail,
      subject: "Hinge Email Change Code",
      text:
        `Someone requested to change the Hinge code email to ${newEmail}.\n\n` +
        `If this was you, enter this code in the app:\n\n${code}\n\n` +
        `The code is valid for 30 minutes. Even after the code is entered, ` +
        `the change only takes effect after a 16-hour wait.\n\n` +
        `If this was not you, ignore this email - nothing changes.`,
    });
  } catch (err) {
    // Fail closed: no email sent means no usable code.
    emailChangeCodes.delete(key);
    console.error("email-change code send failed:", err);
    return res.status(502).json({ error: "Could not send the code email" });
  }

  res.json({ status: "code_sent" });
});

app.post("/api/email-change/verify", (req, res) => {
  const currentEmail = String((req.body || {}).currentEmail || "").trim();
  const newEmail = String((req.body || {}).newEmail || "").trim();
  const code = String((req.body || {}).code || "").trim();
  const key = currentEmail.toLowerCase();
  const pending = emailChangeCodes.get(key);
  const now = Date.now();

  if (!pending || now > pending.expiresAt) {
    emailChangeCodes.delete(key);
    return res
      .status(400)
      .json({ verified: false, reason: "Code expired or not issued." });
  }
  if (pending.newEmail !== newEmail.toLowerCase()) {
    return res
      .status(400)
      .json({ verified: false, reason: "Code was issued for a different email." });
  }
  if (pending.attempts >= 5) {
    emailChangeCodes.delete(key);
    return res
      .status(401)
      .json({ verified: false, reason: "Too many attempts. Request a new code." });
  }

  pending.attempts += 1;
  const inputHash = hashEmailChangeCode(key, pending.newEmail, code);
  const valid =
    code.length === 16 && crypto.timingSafeEqual(inputHash, pending.hash);

  if (!valid) {
    if (pending.attempts >= 5) emailChangeCodes.delete(key);
    return res.status(401).json({ verified: false, reason: "Invalid code." });
  }

  emailChangeCodes.delete(key); // single-use
  res.json({ verified: true });
});

app.listen(process.env.PORT || 8080, () => {
  console.log("AegisGuard backend listening on port", process.env.PORT || 8080);
});
