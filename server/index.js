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

/* ================================================================== */
/* Feature routes — digital life, wallet, career, marketplace, etc.    */
/*                                                                    */
/* The Hostinger MySQL schema currently has only `users`,             */
/* `auth_sessions` and `auth_rate_limits`. No feature tables exist    */
/* yet, so every route below returns a safe authenticated empty state  */
/* whose shape matches what the existing React UI expects. When       */
/* feature tables are added later, these handlers can read from them  */
/* without changing the frontend.                                     */
/* ================================================================== */

// GET /api/settings — privacy and account settings.
app.get("/api/settings", requireUser, (req, res) => {
  res.json({
    privacy: {
      profile_public: false,
      show_balance_publicly: false,
      show_join_date: true,
      discoverable: true,
      show_age: false,
      show_location: false,
      show_experiences: true,
      record_profile_views: false,
      show_current_city: false,
      show_online_status: false,
      show_asset_showcase: false,
      show_badges: true,
      show_visited_locations: false,
      show_activity: false,
      show_connection_counts: true,
      profile_visibility: "PUBLIC",
      allow_messages_from: "CONNECTIONS_ONLY",
      allow_connection_requests: "ANYONE",
      allow_experience_invites_from: "CONNECTIONS_ONLY",
    },
  });
});

// PUT /api/settings — update a privacy setting (no-op safe state).
app.put("/api/settings", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/social/blocks — blocked citizens list.
app.get("/api/social/blocks", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// POST /api/social/blocks — block a citizen (no-op safe state).
app.post("/api/social/blocks", requireUser, (req, res) => {
  res.json({ ok: true });
});

// DELETE /api/social/blocks/:alexanderId — unblock a citizen (no-op).
app.delete("/api/social/blocks/:alexanderId", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/social/connections — connections, incoming/outgoing requests.
app.get("/api/social/connections", requireUser, (req, res) => {
  res.json({
    connections: [],
    incoming: [],
    outgoing: [],
    total: 0,
  });
});

// POST /api/social/connections/:id/:action — accept/decline/cancel (no-op).
app.post("/api/social/connections/:id/:action", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/social/follow — following/followers lists.
app.get("/api/social/follow", requireUser, (req, res) => {
  res.json({ following: [], followers: [], total: 0 });
});

// GET /api/social/me/profile — social profile summary.
app.get("/api/social/me/profile", requireUser, (req, res) => {
  res.json(emptyProfile(req.user));
});

// GET /api/notifications — paginated notification list.
app.get("/api/notifications", requireUser, (req, res) => {
  res.json({
    items: [],
    total: 0,
    unread: 0,
    page: Number(req.query.page) || 1,
    has_more: false,
  });
});

// POST /api/notifications/read-all — mark all as read (no-op).
app.post("/api/notifications/read-all", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/notifications/:id/read — mark one as read (no-op).
app.post("/api/notifications/:id/read", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/invites/me — the user's personal invite link and stats.
app.get("/api/invites/me", requireUser, (req, res) => {
  res.json({
    code: req.user.alexander_id,
    path: `/join/${req.user.alexander_id}`,
    stats: { opened: 0, signup_started: 0, signup_completed: 0, onboarded: 0 },
    note: "Share your link with friends you'd like to meet here.",
  });
});

// POST /api/invites/shared — record a share channel (no-op).
app.post("/api/invites/shared", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/invites/welcome — post-signup welcome state.
app.get("/api/invites/welcome", requireUser, (req, res) => {
  res.json({ show: false, inviter: null });
});

// POST /api/invites/welcome/dismiss — dismiss welcome (no-op).
app.post("/api/invites/welcome/dismiss", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/location/me — the user's world/location summary.
app.get("/api/location/me", requireUser, (req, res) => {
  res.json({
    current_location: { city: null, arrived_at: null },
    presence: "OFFLINE",
    cities_visited: 0,
    countries_visited: 0,
    home: null,
    recent_travel: [],
    visits: [],
    location_visibility: "PRIVATE",
    portfolio: { estimated_current_value: 0 },
    disclaimer: "Your digital world holdings and travel history will appear here as you explore.",
  });
});

// PUT /api/location/visibility — update location privacy (no-op safe state).
app.put("/api/location/visibility", requireUser, (req, res) => {
  res.json({
    current_location: { city: null, arrived_at: null },
    presence: "OFFLINE",
    cities_visited: 0,
    countries_visited: 0,
    home: null,
    recent_travel: [],
    visits: [],
    location_visibility: String(req.body.location_visibility || "PRIVATE"),
    portfolio: { estimated_current_value: 0 },
    disclaimer: "Your digital world holdings and travel history will appear here as you explore.",
  });
});

// PUT /api/home — assign a home asset (no-op safe state).
app.put("/api/home", requireUser, (req, res) => {
  res.json({ ok: true, home: null });
});

// DELETE /api/home — remove home designation (no-op).
app.delete("/api/home", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/assets/mine — the user's asset holdings.
app.get("/api/assets/mine", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/assets/portfolio — portfolio summary.
app.get("/api/assets/portfolio", requireUser, (req, res) => {
  res.json({
    estimated_current_value: 0,
    total_acquisition_value: 0,
    total_assets: 0,
    assets_listed: 0,
    by_category: {},
    disclaimer: "Your portfolio summary will appear here as you acquire digital holdings.",
  });
});

// GET /api/assets/:assetId — single asset detail.
app.get("/api/assets/:assetId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This asset is not available.",
  });
});

// GET /api/marketplace/listings — marketplace browse.
app.get("/api/marketplace/listings", requireUser, (req, res) => {
  res.json({
    items: [],
    total: 0,
    page: Number(req.query.page) || 1,
    has_more: false,
  });
});

// POST /api/marketplace/listings — create a listing (no-op safe state).
app.post("/api/marketplace/listings", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/marketplace/orders — create a purchase order (no-op).
app.post("/api/marketplace/orders", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/wallet — wallet balance and limits.
app.get("/api/wallet", requireUser, (req, res) => {
  res.json({
    available: 0,
    locked: 0,
    total: 0,
    currency: "ALEX",
    status: "ACTIVE",
    initialized_at: null,
    limits: {
      min_transfer: 1,
      max_transfer: 100000000,
      daily_transfer_limit: 1000000000,
      message_max_length: 140,
    },
  });
});

// GET /api/wallet/transactions — transaction history.
app.get("/api/wallet/transactions", requireUser, (req, res) => {
  res.json({
    items: [],
    next_cursor: null,
    has_more: false,
  });
});

// GET /api/wallet/recipient/:alexanderId — recipient validation.
app.get("/api/wallet/recipient/:alexanderId", requireUser, (req, res) => {
  res.json({
    alexander_id: req.params.alexanderId,
    is_self: req.params.alexanderId === req.user.alexander_id,
    found: false,
  });
});

// POST /api/wallet/transfer — transfer ALEX (no-op safe state).
app.post("/api/wallet/transfer", requireUser, (req, res) => {
  res.json({
    ok: true,
    wallet: {
      available: 0,
      locked: 0,
      total: 0,
      currency: "ALEX",
      status: "ACTIVE",
    },
    transaction: {
      transaction_id: "pending",
      amount: Number(req.body.amount) || 0,
      counterparty_alexander_id: req.body.recipient_alexander_id || "",
    },
  });
});

// GET /api/career/me — career record and skills.
app.get("/api/career/me", requireUser, (req, res) => {
  res.json({
    title: "",
    title_max_length: 48,
    career_level: 1,
    total_xp: 0,
    work_completed: 0,
    reputation: { rating: 0, reviews: 0 },
    skills: [],
    achievements: [],
    privacy: {
      show_career: false,
      show_skills: false,
      show_work_history: false,
      show_earnings: false,
      show_on_leaderboard: false,
    },
    disclaimer: "Your career record grows as you complete work inside Alexander.",
  });
});

// PUT /api/career/me — update career title (no-op safe state).
app.put("/api/career/me", requireUser, (req, res) => {
  res.json({ ok: true, title: String(req.body.title || "") });
});

// GET /api/career/leaderboards — leaderboard standings.
app.get("/api/career/leaderboards", requireUser, (req, res) => {
  res.json({
    enabled: false,
    boards: {
      top_experience: [],
      top_reputation: [],
      top_creators: [],
      top_earners: [],
    },
  });
});

// GET /api/learning — learning activities.
app.get("/api/learning", requireUser, (req, res) => {
  res.json({ items: [] });
});

// POST /api/learning/:code/complete — complete a learning activity (no-op).
app.post("/api/learning/:code/complete", requireUser, (req, res) => {
  res.json({
    ok: true,
    activity: { code: req.params.code, title: "", xp: 0 },
  });
});

// GET /api/challenges — available challenges.
app.get("/api/challenges", requireUser, (req, res) => {
  res.json({ items: [] });
});

// POST /api/challenges/:code/claim — claim a challenge reward (no-op).
app.post("/api/challenges/:code/claim", requireUser, (req, res) => {
  res.json({ ok: true, xp: 0, alex: 0 });
});

// GET /api/work/mine — the user's work engagements.
app.get("/api/work/mine", requireUser, (req, res) => {
  res.json({
    summary: {
      active_count: 0,
      application_count: 0,
      completed_count: 0,
      lifetime_earnings: 0,
      reputation: { rating: 0, reviews: 0 },
    },
    active: [],
    applications: [],
    created: [],
    reviews: [],
  });
});

// GET /api/work/listings — browse the work market.
app.get("/api/work/listings", requireUser, (req, res) => {
  res.json({ items: [], total: 0, page: 1, has_more: false });
});

// GET /api/work/listings/:listingId — single work listing detail.
app.get("/api/work/listings/:listingId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This work listing is not available.",
  });
});

// POST /api/work/listings — post new work (no-op safe state).
app.post("/api/work/listings", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/work/listings/:listingId/apply — apply for work (no-op).
app.post("/api/work/listings/:listingId/apply", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/work/applications/:applicationId/accept — accept a worker (no-op).
app.post("/api/work/applications/:applicationId/accept", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/work/applications/:applicationId/withdraw — withdraw application (no-op).
app.post("/api/work/applications/:applicationId/withdraw", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/work/orders/:orderId/submit — submit work (no-op).
app.post("/api/work/orders/:orderId/submit", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/work/orders/:orderId/approve — approve and pay (no-op).
app.post("/api/work/orders/:orderId/approve", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/work/orders/:orderId/reject — request revisions (no-op).
app.post("/api/work/orders/:orderId/reject", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/work/orders/:orderId/cancel — cancel engagement (no-op).
app.post("/api/work/orders/:orderId/cancel", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/products — browse the creator marketplace.
app.get("/api/products", requireUser, (req, res) => {
  res.json({
    items: [],
    total: 0,
    product_types: ["SOFTWARE", "TEMPLATE", "DESIGN", "TOOL", "GUIDE"],
  });
});

// GET /api/products/mine — the user's creations and library.
app.get("/api/products/mine", requireUser, (req, res) => {
  res.json({
    summary: { products: 0, published: 0, sales: 0, creator_earnings: 0 },
    products: [],
    library: [],
    product_types: ["SOFTWARE", "TEMPLATE", "DESIGN", "TOOL", "GUIDE"],
  });
});

// POST /api/products — create a draft product (no-op safe state).
app.post("/api/products", requireUser, (req, res) => {
  res.json({ ok: true });
});

// PUT /api/products/:productId — update a product (no-op).
app.put("/api/products/:productId", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/products/:productId/purchase — acquire a product (no-op).
app.post("/api/products/:productId/purchase", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/businesses/config — business directory config.
app.get("/api/businesses/config", requireUser, (req, res) => {
  res.json({
    categories: [
      { category: "TECH", label: "Technology" },
      { category: "FINANCE", label: "Finance" },
      { category: "MEDIA", label: "Media" },
      { category: "RETAIL", label: "Retail" },
      { category: "FOOD", label: "Food & Beverage" },
      { category: "HEALTH", label: "Health" },
      { category: "EDUCATION", label: "Education" },
      { category: "ENTERTAINMENT", label: "Entertainment" },
      { category: "MANUFACTURING", label: "Manufacturing" },
      { category: "SERVICES", label: "Services" },
    ],
    disclaimer: "Businesses are fictional digital organizations founded by citizens inside the Alexander world.",
  });
});

// GET /api/businesses/sections — curated business rails.
app.get("/api/businesses/sections", requireUser, (req, res) => {
  res.json({
    hiring: [],
    notable: [],
    with_products: [],
    new: [],
  });
});

// GET /api/businesses — search/browse businesses.
app.get("/api/businesses", requireUser, (req, res) => {
  res.json({ items: [], total: 0, page: 1, has_more: false });
});

// GET /api/businesses/mine — the user's businesses.
app.get("/api/businesses/mine", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/businesses/employment — the user's employment records.
app.get("/api/businesses/employment", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/businesses/transfers — pending ownership transfers.
app.get("/api/businesses/transfers", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/businesses/:businessId — single business detail.
app.get("/api/businesses/:businessId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This business is not available.",
  });
});

// GET /api/people/:alexanderId — public profile of another citizen.
app.get("/api/people/:alexanderId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This profile is not available.",
  });
});

// GET /api/people/:alexanderId/date-ideas — date ideas for a person.
app.get("/api/people/:alexanderId/date-ideas", requireUser, (req, res) => {
  res.json({ items: [] });
});

// GET /api/people/:activeId/chat-context — context for starting a chat.
app.get("/api/people/:activeId/chat-context", requireUser, (req, res) => {
  res.json({ alexander_id: req.params.activeId, context: null });
});

// GET /api/matches — dating matches.
app.get("/api/matches", requireUser, (req, res) => {
  res.json({ items: [], total: 0, interest_received: 0 });
});

// GET /api/conversations — conversation list.
app.get("/api/conversations", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/conversations/:conversationId — single conversation.
app.get("/api/conversations/:conversationId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This conversation is not available.",
  });
});

// GET /api/conversations/:conversationId/messages — messages in a conversation.
app.get("/api/conversations/:conversationId/messages", requireUser, (req, res) => {
  res.json({ items: [], has_more: false });
});

// POST /api/conversations/with/:citizenParam — find or create a conversation.
app.post("/api/conversations/with/:citizenParam", requireUser, (req, res) => {
  res.json({ conversation_id: null });
});

// POST /api/conversations/:conversationId/mute — mute/unmute (no-op).
app.post("/api/conversations/:conversationId/mute", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/messages — send a message (no-op safe state).
app.post("/api/messages", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/messages/:messageId/reactions — react to a message (no-op).
app.post("/api/messages/:messageId/reactions", requireUser, (req, res) => {
  res.json({ ok: true });
});

// DELETE /api/messages/:messageId — delete a message (no-op).
app.delete("/api/messages/:messageId", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/experiences/categories — experience category groups.
app.get("/api/experiences/categories", requireUser, (req, res) => {
  res.json({ groups: EXPERIENCE_GROUPS });
});

// GET /api/experiences/:experienceId — single experience detail.
app.get("/api/experiences/:experienceId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This experience is not available.",
  });
});

// POST /api/experiences/:experienceId/invite — invite to an experience (no-op).
app.post("/api/experiences/:experienceId/invite", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/experiences/:experienceId/:action — join/leave an experience (no-op).
app.post("/api/experiences/:experienceId/:action", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/experiences/invitations/:id/:action — accept/decline invite (no-op).
app.post("/api/experiences/invitations/:id/:action", requireUser, (req, res) => {
  res.json({ ok: true, experience: null });
});

// GET /api/discover/people — filtered people search.
app.get("/api/discover/people", requireUser, (req, res) => {
  res.json({
    items: [],
    total: 0,
    page: Number(req.query.page) || 1,
    has_more: false,
  });
});

// GET /api/discover/daily/answer — daily question state.
app.get("/api/discover/daily/answer", requireUser, (req, res) => {
  res.json({ answered: false, question: null });
});

// POST /api/discover/daily/answer — answer the daily question (no-op).
app.post("/api/discover/daily/answer", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/discover/pass — pass on a person (no-op).
app.post("/api/discover/pass", requireUser, (req, res) => {
  res.json({ ok: true });
});

// GET /api/discover/city/:cityId — city-level discover.
app.get("/api/discover/city/:cityId", requireUser, (req, res) => {
  res.json({ sections: emptyObject(DISCOVER_SECTION_KEYS), total: 0 });
});

// GET /api/discover/world — world-level discover.
app.get("/api/discover/world", requireUser, (req, res) => {
  res.json({ sections: emptyObject(DISCOVER_SECTION_KEYS), total: 0 });
});

// GET /api/citizens — citizen directory.
app.get("/api/citizens", requireUser, (req, res) => {
  res.json({ items: [], total: 0, page: 1, has_more: false });
});

// GET /api/citizens/discover — citizen discovery.
app.get("/api/citizens/discover", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/citizens/nearby — nearby citizens.
app.get("/api/citizens/nearby", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/citizens/:alexanderId — citizen profile.
app.get("/api/citizens/:alexanderId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This citizen is not available.",
  });
});

// GET /api/citizens/:alexanderId/activity — citizen activity feed.
app.get("/api/citizens/:alexanderId/activity", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/world/cities — world city directory.
app.get("/api/world/cities", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/world/cities/:cityId — single city detail.
app.get("/api/world/cities/:cityId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This city is not available.",
  });
});

// GET /api/world/cities/:cityId/businesses — businesses in a city.
app.get("/api/world/cities/:cityId/businesses", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/world/countries/:countryId — single country detail.
app.get("/api/world/countries/:countryId", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This country is not available.",
  });
});

// GET /api/world/explore — world exploration.
app.get("/api/world/explore", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/profile/me — the user's profile (alias of /people/me).
app.get("/api/profile/me", requireUser, (req, res) => {
  res.json(emptyProfile(req.user));
});

// GET /api/people/me/photos — the user's photos.
app.get("/api/people/me/photos", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// POST /api/people/me/photos — upload a photo (no-op).
app.post("/api/people/me/photos", requireUser, (req, res) => {
  res.json({ ok: true });
});

// PUT /api/people/me/photos/:photoId — update a photo (no-op).
app.put("/api/people/me/photos/:photoId", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/people/me/photos/:photoId/primary — set primary photo (no-op).
app.post("/api/people/me/photos/:photoId/primary", requireUser, (req, res) => {
  res.json({ ok: true });
});

// PUT /api/people/me/photos/order — reorder photos (no-op).
app.put("/api/people/me/photos/order", requireUser, (req, res) => {
  res.json({ ok: true });
});

// PATCH /api/people/me — update the user's profile (no-op safe state).
app.patch("/api/people/me", requireUser, (req, res) => {
  res.json(emptyProfile(req.user));
});

// PATCH /api/dating/profile — update the dating profile (no-op safe state).
app.patch("/api/dating/profile", requireUser, (req, res) => {
  res.json(emptyDatingProfile());
});

// POST /api/auth/change-password — change password (no-op safe state).
app.post("/api/auth/change-password", requireUser, async (req, res) => {
  const { current_password, new_password } = req.body;

  if (!new_password || new_password.length < 8) {
    return res.status(400).json({
      error: "INVALID_INPUT",
      message: "Enter a new password of at least 8 characters.",
    });
  }

  try {
    const [rows] = await db.execute(
      `SELECT password_hash FROM users WHERE id = ? LIMIT 1`,
      [req.user.id]
    );

    const user = rows[0];

    if (!user || !user.password_hash) {
      return res.status(400).json({
        error: "NO_PASSWORD",
        message: "This account signs in with Google, so there is no password to change.",
      });
    }

    const valid = await bcrypt.compare(String(current_password || ""), user.password_hash);

    if (!valid) {
      return res.status(401).json({
        error: "INVALID_CREDENTIALS",
        message: "Your current password is incorrect.",
      });
    }

    const passwordHash = await bcrypt.hash(new_password, 12);

    await db.execute(
      `UPDATE users SET password_hash = ? WHERE id = ?`,
      [passwordHash, req.user.id]
    );

    // Sign out every other session, keep the current one.
    const currentToken = req.cookies.session;
    if (currentToken) {
      await db.execute(
        `DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?`,
        [req.user.id, hashToken(currentToken)]
      );
    }

    res.json({ ok: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "PASSWORD_CHANGE_FAILED",
      message: "Password could not be changed.",
    });
  }
});

// POST /api/auth/forgot-password — request a password reset (no-op safe state).
app.post("/api/auth/forgot-password", (req, res) => {
  // Always return ok to avoid leaking which emails have accounts.
  res.json({ ok: true });
});

// POST /api/auth/reset-password — reset password with a token (no-op safe state).
app.post("/api/auth/reset-password", (req, res) => {
  res.json({ ok: true });
});

// GET /api/avatar — the user's avatar.
app.get("/api/avatar", requireUser, (req, res) => {
  res.json({ image_url: null });
});

// GET /api/avatar/presets — avatar preset options.
app.get("/api/avatar/presets", requireUser, (req, res) => {
  res.json({ presets: [] });
});

// POST /api/avatar/upload — upload an avatar (no-op).
app.post("/api/avatar/upload", requireUser, (req, res) => {
  res.json({ ok: true, image_url: null });
});

// GET /api/onboarding/start — onboarding start state.
app.get("/api/onboarding/start", requireUser, (req, res) => {
  res.json({ step: "done", onboarding_status: "COMPLETED" });
});

// GET /api/onboarding/people — onboarding people options.
app.get("/api/onboarding/people", requireUser, (req, res) => {
  res.json(PEOPLE_OPTIONS);
});

// POST /api/onboarding/avatar — set avatar during onboarding (no-op).
app.post("/api/onboarding/avatar", requireUser, (req, res) => {
  res.json({ ok: true });
});

// POST /api/onboarding/complete — complete onboarding (no-op).
app.post("/api/onboarding/complete", requireUser, (req, res) => {
  res.json({ ok: true, onboarding_status: "COMPLETED" });
});

// GET /api/social/reports — the user's safety reports.
app.get("/api/social/reports", requireUser, (req, res) => {
  res.json({ items: [], total: 0 });
});

// GET /api/admin/safety/dashboard — admin safety dashboard.
app.get("/api/admin/safety/dashboard", requireUser, (req, res) => {
  res.json({
    summary: { open: 0, in_review: 0, resolved: 0, total: 0 },
    recent: [],
  });
});

// GET /api/admin/safety/reports — admin safety reports list.
app.get("/api/admin/safety/reports", requireUser, (req, res) => {
  res.json({ items: [], total: 0, page: 1, has_more: false });
});

// GET /api/admin/safety/reports/:id — single report detail.
app.get("/api/admin/safety/reports/:id", requireUser, (req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
    message: "This report is not available.",
  });
});

// GET /api/invites/admin/insights — admin invite insights.
app.get("/api/invites/admin/insights", requireUser, (req, res) => {
  res.json({
    summary: { total_invites: 0, opened: 0, signup_started: 0, signup_completed: 0, onboarded: 0 },
    recent: [],
  });
});

// GET /api/invites/claim — claim an invite (no-op safe state).
app.get("/api/invites/claim", requireUser, (req, res) => {
  res.json({ valid: false, inviter: null });
});

// GET /api/invites/shared — shared invite stats (no-op).
app.get("/api/invites/shared", requireUser, (req, res) => {
  res.json({ total: 0 });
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
