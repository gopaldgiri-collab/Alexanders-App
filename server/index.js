const express = require("express");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const mysql = require("mysql2/promise");
const cookieParser = require("cookie-parser");
const { OAuth2Client } = require("google-auth-library");

const app = express();
const PORT = process.env.PORT || 3000;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;

const db = mysql.createPool({
  host: process.env.DB_HOST,
  port: process.env.DB_PORT || 3306,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10
});

const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

app.use(express.json());
app.use(cookieParser());

function createToken() {
  return crypto.randomBytes(32).toString("hex");
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

async function createSession(userId, res) {
  const token = createToken();
  const tokenHash = hashToken(token);

  await db.execute(
    `INSERT INTO sessions
      (user_id, token_hash, expires_at)
     VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 30 DAY))`,
    [userId, tokenHash]
  );

  res.cookie("session", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 30 * 24 * 60 * 60 * 1000,
    path: "/"
  });
}

async function getUser(req) {
  const token = req.cookies.session;
  if (!token) return null;

  const [rows] = await db.execute(
    `SELECT users.id, users.email, users.name
     FROM sessions
     JOIN users ON users.id = sessions.user_id
     WHERE sessions.token_hash = ?
       AND sessions.expires_at > NOW()
     LIMIT 1`,
    [hashToken(token)]
  );

  return rows[0] || null;
}

async function requireUser(req, res, next) {
  try {
    const user = await getUser(req);

    if (!user) {
      return res.status(401).json({
        error: "AUTH_REQUIRED",
        message: "Please sign in again."
      });
    }

    req.user = user;
    next();
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "DATABASE_ERROR",
      message: "The account service is temporarily unavailable."
    });
  }
}

app.get("/api/health", async (req, res) => {
  try {
    await db.query("SELECT 1");
    res.json({ ok: true });
  } catch {
    res.status(503).json({ ok: false });
  }
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!email || !password || password.length < 8) {
      return res.status(400).json({
        error: "INVALID_INPUT",
        message: "Enter an email and a password of at least 8 characters."
      });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const passwordHash = await bcrypt.hash(password, 12);

    const [result] = await db.execute(
      `INSERT INTO users (name, email, password_hash)
       VALUES (?, ?, ?)`,
      [name || null, normalizedEmail, passwordHash]
    );

    await createSession(result.insertId, res);

    res.status(201).json({
      ok: true,
      user: {
        name: name || null,
        email: normalizedEmail
      }
    });
  } catch (error) {
    if (error.code === "ER_DUP_ENTRY") {
      return res.status(409).json({
        error: "EMAIL_EXISTS",
        message: "An account with this email already exists."
      });
    }

    console.error(error);
    res.status(500).json({
      error: "REGISTER_FAILED",
      message: "Registration could not be completed."
    });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const [rows] = await db.execute(
      `SELECT id, name, email, password_hash
       FROM users
       WHERE email = ?
       LIMIT 1`,
      [email]
    );

    const user = rows[0];

    if (!user || !user.password_hash) {
      return res.status(401).json({
        error: "INVALID_CREDENTIALS",
        message: "Email or password is incorrect."
      });
    }

    const valid = await bcrypt.compare(password, user.password_hash);

    if (!valid) {
      return res.status(401).json({
        error: "INVALID_CREDENTIALS",
        message: "Email or password is incorrect."
      });
    }

    await createSession(user.id, res);

    res.json({
      ok: true,
      user: {
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "LOGIN_FAILED",
      message: "Login could not be completed."
    });
  }
});

app.post("/api/auth/google", async (req, res) => {
  try {
    if (!GOOGLE_CLIENT_ID) {
      return res.status(503).json({
        error: "GOOGLE_NOT_CONFIGURED",
        message: "Google sign-in is not configured yet."
      });
    }

    const { credential } = req.body;

    if (!credential) {
      return res.status(400).json({
        error: "MISSING_GOOGLE_TOKEN",
        message: "Google sign-in did not return a token."
      });
    }

    const ticket = await googleClient.verifyIdToken({
      idToken: credential,
      audience: GOOGLE_CLIENT_ID
    });

    const profile = ticket.getPayload();

    if (!profile || !profile.email || profile.email_verified !== true) {
      return res.status(401).json({
        error: "INVALID_GOOGLE_ACCOUNT",
        message: "Google could not verify this account."
      });
    }

    const email = profile.email.toLowerCase();

    const [existingRows] = await db.execute(
      `SELECT id, name, email FROM users WHERE email = ? LIMIT 1`,
      [email]
    );

    let user = existingRows[0];

    if (!user) {
      const [result] = await db.execute(
        `INSERT INTO users
          (name, email, google_sub, email_verified)
         VALUES (?, ?, ?, 1)`,
        [profile.name || null, email, profile.sub]
      );

      user = {
        id: result.insertId,
        name: profile.name || null,
        email
      };
    } else {
      await db.execute(
        `UPDATE users
         SET google_sub = ?, email_verified = 1
         WHERE id = ?`,
        [profile.sub, user.id]
      );
    }

    await createSession(user.id, res);

    res.json({
      ok: true,
      user: {
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    console.error(error);
    res.status(401).json({
      error: "GOOGLE_SIGNIN_FAILED",
      message: "Google sign-in could not be completed."
    });
  }
});

app.get("/api/auth/me", requireUser, (req, res) => {
  res.json({ authenticated: true, user: req.user });
});

app.post("/api/auth/logout", async (req, res) => {
  const token = req.cookies.session;

  if (token) {
    await db.execute(
      "DELETE FROM sessions WHERE token_hash = ?",
      [hashToken(token)]
    );
  }

  res.clearCookie("session", { path: "/" });
  res.json({ ok: true });
});

app.get("/api/dashboard", requireUser, async (req, res) => {
  res.json({
    ok: true,
    user: req.user,
    data: []
  });
});

const buildPath = path.join(__dirname, "..", "build");
app.use(express.static(buildPath));

app.use((req, res, next) => {
  if (req.method === "GET" && !req.path.startsWith("/api/")) {
    return res.sendFile(path.join(buildPath, "index.html"));
  }

  next();
});

app.use((req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "The requested endpoint was not found."
  });
});

app.listen(PORT, () => {
  console.log(`Backend running on port ${PORT}`);
});
