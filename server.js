const express = require("express");
const crypto = require("crypto");
const https = require("https");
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

// ---------------------------------------------------------------------------
// Email sending.
//
// Railway blocks / stalls outbound SMTP on some plans, which made sendMail
// hang for minutes (diagnosed live 2026-12-12: valid code requests hung
// >70s). So when BREVO_API_KEY is set, mail goes over HTTPS via the Brevo
// transactional API, which cannot be blocked that way. Without the key we
// fall back to the original nodemailer SMTP transport. Either way every
// send has a hard timeout, so a request can never hang: worst case the
// caller gets a fast 502 (fail-closed) instead of silence.
// ---------------------------------------------------------------------------

const MAIL_TIMEOUT_MS = 15000;
const mailMode = process.env.BREVO_API_KEY ? "brevo" : "smtp";

const mailer = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: Number(process.env.SMTP_PORT || 587) === 465,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
  connectionTimeout: 10000,
  greetingTimeout: 10000,
  socketTimeout: MAIL_TIMEOUT_MS,
});

function parseSender(raw) {
  // SMTP_FROM may be "Hinge <hingephonelock@gmail.com>" or a bare address.
  // Brevo's API wants name and email as separate fields.
  const m = String(raw || "").match(/^\s*(.*?)\s*<\s*([^<>]+)\s*>\s*$/);
  if (m) return { name: m[1] || undefined, email: m[2] };
  return { email: String(raw || "").trim() };
}

function sendViaBrevo({ to, subject, text }) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({
      sender: parseSender(process.env.SMTP_FROM || process.env.SMTP_USER),
      to: [{ email: to }],
      subject,
      textContent: text,
    });
    const req = https.request(
      {
        hostname: "api.brevo.com",
        path: "/v3/smtp/email",
        method: "POST",
        headers: {
          "api-key": process.env.BREVO_API_KEY,
          "Content-Type": "application/json",
          Accept: "application/json",
          "Content-Length": Buffer.byteLength(payload),
        },
        timeout: MAIL_TIMEOUT_MS,
      },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          body += chunk;
        });
        res.on("end", () => {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve();
          } else {
            reject(
              new Error(
                `Brevo API HTTP ${res.statusCode}: ${body.slice(0, 300)}`
              )
            );
          }
        });
      }
    );
    req.on("timeout", () => {
      req.destroy(
        new Error(`Brevo API timed out after ${MAIL_TIMEOUT_MS}ms`)
      );
    });
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}

// Single entry point for all outgoing mail. Throws on failure/timeout.
async function sendEmail({ to, subject, text }) {
  if (mailMode === "brevo") {
    await sendViaBrevo({ to, subject, text });
  } else {
    await mailer.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to,
      subject,
      text,
    });
  }
}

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

    try {
      await sendEmail({
        to: userEmail,
        subject: "AegisGuard Temporary Unlock Code (15-Min Window)",
        text: `Your 16-hour wait has ended.\n\n16-character unlock code: ${code}\nValid for 15 minutes only, after which AegisGuard resets to locked.`,
      });
      console.log(`unlock code email sent via ${mailMode}`);
    } catch (err) {
      // No HTTP response to fail here (this runs 16h after the request),
      // so log loudly: the user never received the code and protection
      // simply stays on (fail-closed). Check BREVO_API_KEY / SMTP vars.
      console.error(
        `unlock code email FAILED via ${mailMode} - user did not receive a code:`,
        err
      );
    }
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
    await sendEmail({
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

// Deployment check: confirms the new code is live and which mail path is
// active, without exposing any secret. Expect {"ok":true,"mailMode":"brevo"}
// once BREVO_API_KEY is set in Railway.
app.get("/api/health", (req, res) => {
  res.json({ ok: true, mailMode });
});

app.listen(process.env.PORT || 8080, () => {
  console.log(
    "AegisGuard backend listening on port",
    process.env.PORT || 8080,
    "- mail mode:",
    mailMode
  );
});
