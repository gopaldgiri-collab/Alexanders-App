const express = require("express");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const mysql = require("mysql2/promise");
const cookieParser = require("cookie-parser");
const { OAuth2Client } = require("google-auth-library");

const app = express();
const PORT = process.env.PORT || 3000;
// Passenger does not set NODE_ENV; default to production so session cookies
// are marked Secure on the HTTPS site.
process.env.NODE_ENV = process.env.NODE_ENV || "production";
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

// The users table has no `name` column; the public handle is `alexander_id`.
// Derive a unique handle from the email local-part, with a short suffix when
// needed to satisfy the UNIQUE constraint.
async function uniqueAlexanderId(email) {
  const base = String(email.split("@")[0] || "alexander")
    .toLowerCase()
    .replace(/[^a-z0-9_]/g, "")
    .slice(0, 32) || "alexander";
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const suffix = attempt === 0 ? "" : crypto.randomBytes(2).toString("hex");
    const candidate = `${base}${suffix}`.slice(0, 40);
    try {
      const [rows] = await db.execute(
        "SELECT id FROM users WHERE alexander_id = ? LIMIT 1",
        [candidate]
      );
      if (!rows.length) return candidate;
    } catch (error) {
      console.error(error);
      throw error;
    }
  }
  return `${base}${crypto.randomBytes(3).toString("hex")}`.slice(0, 40);
}

async function createSession(userId, res) {
  const token = createToken();
  const tokenHash = hashToken(token);

  await db.execute(
    `INSERT INTO auth_sessions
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
    `SELECT users.id, users.email, users.alexander_id
     FROM auth_sessions
     JOIN users ON users.id = auth_sessions.user_id
     WHERE auth_sessions.token_hash = ?
       AND auth_sessions.expires_at > NOW()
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
    const { email, password } = req.body;

    if (!email || !password || password.length < 8) {
      return res.status(400).json({
        error: "INVALID_INPUT",
        message: "Enter an email and a password of at least 8 characters."
      });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const passwordHash = await bcrypt.hash(password, 12);
    const alexanderId = await uniqueAlexanderId(normalizedEmail);

    const [result] = await db.execute(
      `INSERT INTO users (email, password_hash, alexander_id)
       VALUES (?, ?, ?)`,
      [normalizedEmail, passwordHash, alexanderId]
    );

    await createSession(result.insertId, res);

    res.status(201).json({
      ok: true,
      user: {
        id: result.insertId,
        email: normalizedEmail,
        alexander_id: alexanderId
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
      `SELECT id, alexander_id, email, password_hash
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
        id: user.id,
        email: user.email,
        alexander_id: user.alexander_id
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

// Public client ID for Google Identity Services in the browser. Only the
// client ID (never the secret) is exposed; the secret stays server-side.
app.get("/api/auth/google/config", (req, res) => {
  res.json({ client_id: GOOGLE_CLIENT_ID || null });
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
      `SELECT id, alexander_id, email FROM users WHERE email = ? LIMIT 1`,
      [email]
    );

    let user = existingRows[0];

    if (!user) {
      const alexanderId = await uniqueAlexanderId(email);
      const [result] = await db.execute(
        `INSERT INTO users (email, password_hash, alexander_id, google_sub)
         VALUES (?, '', ?, ?)`,
        [email, alexanderId, profile.sub]
      );

      user = {
        id: result.insertId,
        alexander_id: alexanderId,
        email
      };
    } else {
      await db.execute(
        `UPDATE users SET google_sub = COALESCE(google_sub, ?) WHERE id = ?`,
        [profile.sub, user.id]
      );
    }

    await createSession(user.id, res);

    res.json({
      ok: true,
      user: {
        id: user.id,
        email: user.email,
        alexander_id: user.alexander_id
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
      "DELETE FROM auth_sessions WHERE token_hash = ?",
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

/* ================================================================== */
/* Feature routes — discover, people, dating, social, experiences      */
/*                                                                    */
/* The Hostinger MySQL schema currently has only `users`,             */
/* `auth_sessions` and `auth_rate_limits`. No feature tables exist    */
/* yet, so every route below returns a safe authenticated empty state  */
/* whose shape matches what the existing React UI expects. When       */
/* feature tables are added later, these handlers can read from them  */
/* without changing the frontend.                                     */
/* ================================================================== */

const DISCOVER_SECTION_KEYS = [
  "recommended", "nearby", "similar_interests", "same_movies", "same_books",
  "same_sports", "friendship", "activity_partners", "want_to_travel",
  "exploring_your_city", "been_where_you_want", "similar_answers",
  "new_people", "people_you_may_know",
];

const EXPERIENCE_SECTION_KEYS = [
  "for_you", "popular", "happening_soon", "looking_for_company",
  "near_you", "digital", "travel",
];

const EXPERIENCE_GROUPS = [
  { value: "FOOD", label: "Food" },
  { value: "COFFEE", label: "Coffee" },
  { value: "SPORTS", label: "Sports" },
  { value: "MOVIES", label: "Movies" },
  { value: "MUSIC", label: "Music" },
  { value: "TRAVEL", label: "Travel" },
  { value: "FITNESS", label: "Fitness" },
  { value: "ART", label: "Art" },
  { value: "GAMING", label: "Gaming" },
  { value: "LEARNING", label: "Learning" },
  { value: "OUTDOOR", label: "Outdoor" },
  { value: "SOCIAL", label: "Social" },
];

const PEOPLE_OPTIONS = {
  interest_groups: [
    { group: "Arts & Culture", items: ["Photography", "Art", "Painting", "Theatre", "Writing", "Literature", "Poetry", "Museums", "Design"] },
    { group: "Music", items: ["Music", "Live music", "Singing", "Guitar", "Piano", "Indie", "Bollywood", "Classical", "Hip-hop", "Electronic"] },
    { group: "Sports & Fitness", items: ["Cricket", "Football", "Running", "Yoga", "Gym", "Cycling", "Swimming", "Tennis", "Badminton", "Hiking", "Martial arts"] },
    { group: "Food & Drink", items: ["Coffee", "Cooking", "Street food", "Wine", "Baking", "Foodie", "Tea", "Restaurants", "Vegan"] },
    { group: "Travel & Outdoors", items: ["Travel", "Backpacking", "Road trips", "Camping", "Trekking", "Beaches", "Mountains", "Adventure"] },
    { group: "Entertainment", items: ["Movies", "Anime", "Gaming", "Board games", "Books", "Podcasts", "Stand-up comedy", "K-drama"] },
    { group: "Lifestyle", items: ["Fashion", "Wellness", "Meditation", "Spirituality", "Sustainability", "Volunteering", "Pets", "Gardening"] },
    { group: "Tech & Learning", items: ["Technology", "Startups", "Coding", "Science", "Languages", "History", "Philosophy"] },
  ],
  languages: [
    { value: "EN", label: "English", emoji: "🇬🇧" },
    { value: "HI", label: "Hindi", emoji: "🇮🇳" },
    { value: "MR", label: "Marathi", emoji: "🇮🇳" },
    { value: "TA", label: "Tamil", emoji: "🇮🇳" },
    { value: "TE", label: "Telugu", emoji: "🇮🇳" },
    { value: "KN", label: "Kannada", emoji: "🇮🇳" },
    { value: "BN", label: "Bengali", emoji: "🇮🇳" },
    { value: "GU", label: "Gujarati", emoji: "🇮🇳" },
    { value: "ML", label: "Malayalam", emoji: "🇮🇳" },
    { value: "PA", label: "Punjabi", emoji: "🇮🇳" },
    { value: "UR", label: "Urdu", emoji: "🇵🇰" },
    { value: "AR", label: "Arabic", emoji: "🇦🇪" },
    { value: "FR", label: "French", emoji: "🇫🇷" },
    { value: "ES", label: "Spanish", emoji: "🇪🇸" },
    { value: "DE", label: "German", emoji: "🇩🇪" },
    { value: "ZH", label: "Mandarin", emoji: "🇨🇳" },
    { value: "JA", label: "Japanese", emoji: "🇯🇵" },
    { value: "PT", label: "Portuguese", emoji: "🇵🇹" },
  ],
  lifestyle: [
    { value: "EARLY_BIRD", label: "Early bird" },
    { value: "NIGHT_OWL", label: "Night owl" },
    { value: "INTROVERT", label: "Introvert" },
    { value: "EXTROVERT", label: "Extrovert" },
    { value: "VEGETARIAN", label: "Vegetarian" },
    { value: "VEGAN", label: "Vegan" },
    { value: "NON_DRINKER", label: "Non-drinker" },
    { value: "COFFEE_LOVER", label: "Coffee lover" },
    { value: "TEA_LOVER", label: "Tea lover" },
    { value: "FITNESS_ENTHUSIAST", label: "Fitness enthusiast" },
    { value: "BOOKWORM", label: "Bookworm" },
    { value: "MINIMALIST", label: "Minimalist" },
  ],
  dating_intents: [
    { value: "SERIOUS_RELATIONSHIP", label: "Serious relationship" },
    { value: "DATING", label: "Dating" },
    { value: "CASUAL", label: "Casual" },
    { value: "FIGURING_IT_OUT", label: "Figuring it out" },
  ],
  dating_genders: ["WOMAN", "MAN", "NON_BINARY", "PREFER_NOT_TO_SAY"],
  dating_visibility: ["DATING_MEMBERS", "CONNECTIONS", "HIDDEN"],
  dating_interested_in: ["WOMEN", "MEN", "EVERYONE"],
  relationship_preferences: [
    { value: "MONOGAMY", label: "Monogamy" },
    { value: "OPEN_RELATIONSHIP", label: "Open relationship" },
    { value: "POLYAMORY", label: "Polyamory" },
    { value: "FRIENDSHIP_FIRST", label: "Friendship first" },
    { value: "TAKE_IT_SLOW", label: "Take it slow" },
  ],
  location_directory: [
    { country: "India", regions: [
      { region: "Maharashtra", cities: ["Mumbai", "Pune", "Nagpur", "Nashik"] },
      { region: "Karnataka", cities: ["Bengaluru", "Mysuru", "Mangaluru"] },
      { region: "Delhi", cities: ["New Delhi"] },
      { region: "Tamil Nadu", cities: ["Chennai", "Coimbatore", "Madurai"] },
      { region: "Telangana", cities: ["Hyderabad", "Warangal"] },
      { region: "Gujarat", cities: ["Ahmedabad", "Surat", "Vadodara"] },
      { region: "West Bengal", cities: ["Kolkata", "Siliguri"] },
      { region: "Rajasthan", cities: ["Jaipur", "Jodhpur", "Udaipur"] },
      { region: "Kerala", cities: ["Kochi", "Thiruvananthapuram", "Kozhikode"] },
    ]},
    { country: "United Arab Emirates", regions: [
      { region: "Dubai", cities: ["Dubai"] },
      { region: "Abu Dhabi", cities: ["Abu Dhabi", "Al Ain"] },
      { region: "Sharjah", cities: ["Sharjah"] },
    ]},
    { country: "United Kingdom", regions: [
      { region: "England", cities: ["London", "Manchester", "Birmingham", "Liverpool", "Leeds"] },
      { region: "Scotland", cities: ["Edinburgh", "Glasgow"] },
    ]},
    { country: "United States", regions: [
      { region: "California", cities: ["Los Angeles", "San Francisco", "San Diego"] },
      { region: "New York", cities: ["New York City", "Buffalo"] },
      { region: "Texas", cities: ["Austin", "Houston", "Dallas"] },
    ]},
    { country: "Singapore", regions: [{ region: "Singapore", cities: ["Singapore"] }] },
    { country: "Australia", regions: [
      { region: "New South Wales", cities: ["Sydney"] },
      { region: "Victoria", cities: ["Melbourne"] },
    ]},
    { country: "Canada", regions: [
      { region: "Ontario", cities: ["Toronto", "Ottawa"] },
      { region: "British Columbia", cities: ["Vancouver"] },
    ]},
  ],
  prompts: [
    { key: "perfect_weekend", prompt: "A perfect weekend looks like…" },
    { key: "ask_me_about", prompt: "Ask me about…" },
    { key: "two_truths", prompt: "Two truths and a lie…" },
    { key: "best_trip", prompt: "The best trip I've taken…" },
    { key: "green_flag", prompt: "My green flag is…" },
    { key: "guilty_pleasure", prompt: "My guilty pleasure is…" },
    { key: "superpower", prompt: "If I had a superpower…" },
    { key: "perfect_day", prompt: "My perfect day starts with…" },
  ],
  quick_questions: [
    { key: "coffee_or_chai", question: "Coffee or chai?", choices: ["Coffee", "Chai", "Neither"] },
    { key: "mountains_or_beach", question: "Mountains or beach?", choices: ["Mountains", "Beach", "Both"] },
    { key: "comfort_movie", question: "Your comfort movie?", choices: [] },
    { key: "dream_destination", question: "Your dream destination?", choices: [] },
    { key: "early_bird_night_owl", question: "Early bird or night owl?", choices: ["Early bird", "Night owl"] },
    { key: "cats_or_dogs", question: "Cats or dogs?", choices: ["Cats", "Dogs", "Both"] },
  ],
  limits: { interests: 25, prompts_min: 2, prompts_max: 5, prompt: 200, quick_answers: 6, quick_answer: 120 },
};

function emptyProfile(user) {
  return {
    alexander_id: user.alexander_id,
    avatar_url: null,
    headline: "",
    intro: "",
    birth_date: null,
    home_city: "",
    home_region: "",
    home_country: "",
    nationality: "",
    languages: [],
    looking_for: [],
    interests: [],
    travel_interests: [],
    want_to_visit: [],
    places_visited: [],
    places_lived: [],
    personality: "",
    lifestyle_tags: [],
    occupation: "",
    education: "",
    prompts: [],
    quick_answers: [],
    onboarding_status: "COMPLETED",
    completeness: {
      percent: 0,
      missing: [
        { key: "photo", label: "Add a photo", path: "/profile?section=photo" },
        { key: "about", label: "Write your intro", path: "/profile?section=about" },
        { key: "interests", label: "Pick your interests", path: "/profile?section=interests" },
        { key: "prompts", label: "Answer a prompt", path: "/profile?section=prompts" },
      ],
    },
  };
}

function emptyDatingProfile() {
  return {
    enabled: false,
    visibility: "DATING_MEMBERS",
    intent: "",
    gender: "",
    show_gender: false,
    interested_in: [],
    age_min: 18,
    age_max: 99,
    ideal_connection: "",
    relationship_preferences: [],
    activities: [],
    conversation_starters: [],
    boundaries: "",
    age_confirmed: false,
  };
}

function emptyObject(keys) {
  return Object.fromEntries(keys.map((k) => [k, []]));
}

// GET /api/discover — curated recommendation sections for the current mode.
app.get("/api/discover", requireUser, (req, res) => {
  res.json({
    sections: emptyObject(DISCOVER_SECTION_KEYS),
    total: 0,
    method: "rules-based",
    viewer_dating_enabled: false,
  });
});

// GET /api/discover/locations — country/region/city directory for filters.
app.get("/api/discover/locations", requireUser, (req, res) => {
  res.json({
    directory: PEOPLE_OPTIONS.location_directory,
    note: "Approximate, city-level only.",
    mine: { city: null },
  });
});

// GET /api/people/me — the authenticated user's profile.
app.get("/api/people/me", requireUser, (req, res) => {
  res.json(emptyProfile(req.user));
});

// GET /api/people/options — static catalog for pickers and filters.
app.get("/api/people/options", requireUser, (req, res) => {
  res.json(PEOPLE_OPTIONS);
});

// GET /api/dating/profile — the authenticated user's dating profile.
app.get("/api/dating/profile", requireUser, (req, res) => {
  res.json(emptyDatingProfile());
});

// GET /api/social/overview — badge counts for the app shell.
app.get("/api/social/overview", requireUser, (req, res) => {
  res.json({
    unread_notifications: 0,
    unread_messages: 0,
    pending_connection_requests: 0,
    counts: { followers: 0, following: 0, connections: 0 },
    feature_flags: {},
  });
});

// GET /api/experiences — browse sections and category groups.
app.get("/api/experiences", requireUser, (req, res) => {
  res.json({
    sections: emptyObject(EXPERIENCE_SECTION_KEYS),
    groups: EXPERIENCE_GROUPS,
    liked_groups: [],
  });
});

// GET /api/experiences/mine — the user's upcoming and past experiences.
app.get("/api/experiences/mine", requireUser, (req, res) => {
  res.json({ upcoming: [], past: [] });
});

// GET /api/experiences/invitations — pending experience invitations.
app.get("/api/experiences/invitations", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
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
