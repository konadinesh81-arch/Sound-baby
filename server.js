
require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { Client, GatewayIntentBits, Partials, ActivityType, ChannelType, PermissionsBitField } = require("discord.js");
const { joinVoiceChannel, createAudioPlayer, createAudioResource, AudioPlayerStatus, VoiceConnectionStatus, entersState, StreamType } = require("@discordjs/voice");

const app = express();
const PORT = Number(process.env.PORT || 9000);
const DATA = path.join(__dirname, "data");
const UPLOADS = path.join(__dirname, "uploads");

fs.mkdirSync(DATA, { recursive: true });
fs.mkdirSync(UPLOADS, { recursive: true });

if (!process.env.APP_SECRET || process.env.APP_SECRET.length < 32)
  throw new Error("APP_SECRET must be at least 32 characters.");

if (!/^[0-9a-fA-F]{64}$/.test(process.env.TOKEN_ENCRYPTION_KEY || ""))
  throw new Error("TOKEN_ENCRYPTION_KEY must be exactly 64 hex characters.");

if (!process.env.ADMIN_USER || !process.env.ADMIN_PASSWORD)
  throw new Error("Set ADMIN_USER and ADMIN_PASSWORD in .env.");

const KEY = Buffer.from(process.env.TOKEN_ENCRYPTION_KEY, "hex");
const botClients = new Map();
const voicePlayers = new Map();
const voiceConnections = new Map();
const DB_FILE = path.join(DATA, "hukum.json");

const FEATURES = [
  "botManager",
  "tokenManager",
  "serverManagement",
  "voiceControl",
  "musicPlayer",
  "audioUpload",
  "voiceFilters",
  "announcements",
  "repeatCount",
  "delaySettings"
];

let db = {
  accounts: [],
  bots: [],
  audioFiles: [],
  activeSessions: {},
  logs: []
};

if (fs.existsSync(DB_FILE)) {
  try {
    db = { ...db, ...JSON.parse(fs.readFileSync(DB_FILE, "utf8")) };
  } catch {
    throw new Error("Database file is invalid. Restore a backup before continuing.");
  }
}

function save() {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), { mode: 0o600 });
}

function id() {
  return crypto.randomUUID();
}

function encrypt(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, iv);
  const body = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final()
  ]);

  return [
    iv.toString("hex"),
    cipher.getAuthTag().toString("hex"),
    body.toString("hex")
  ].join(".");
}

function decrypt(value) {
  const [iv, tag, body] = value.split(".");
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    KEY,
    Buffer.from(iv, "hex")
  );

  decipher.setAuthTag(Buffer.from(tag, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(body, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function log(actor, action) {
  db.logs.unshift({
    id: id(),
    actor,
    action,
    at: new Date().toISOString()
  });

  db.logs = db.logs.slice(0, 300);
  save();
}

async function ensureAdmin() {
  if (!db.accounts.some(a => a.role === "admin")) {
    db.accounts.push({
      id: id(),
      username: process.env.ADMIN_USER,
      password: await bcrypt.hash(process.env.ADMIN_PASSWORD, 12),
      role: "admin",
      botLimit: 100,
      ownerId: null,
      disabled: false,
      permissions: [...FEATURES]
    });

    save();
  }
}

// Old accounts without permissions retain their previous access.
function accountPermissions(account) {
  if (account.role === "admin") return [...FEATURES];

  if (!Array.isArray(account.permissions)) {
    return [...FEATURES];
  }

  return [...new Set(
    account.permissions.filter(p => FEATURES.includes(p))
  )];
}

function publicAccount(account) {
  return {
    id: account.id,
    username: account.username,
    role: account.role,
    botLimit: account.botLimit,
    disabled: account.disabled,
    permissions: accountPermissions(account)
  };
}

function requireFeature(feature) {
  return (req, res, next) => {
    if (
      req.account.role === "admin" ||
      accountPermissions(req.account).includes(feature)
    ) {
      return next();
    }

    return res.status(403).json({
      error: `This account does not have the ${feature} permission.`
    });
  };
}

function requireAnyFeature(...features) {
  return (req, res, next) => {
    if (
      req.account.role === "admin" ||
      features.some(f => accountPermissions(req.account).includes(f))
    ) {
      return next();
    }

    return res.status(403).json({
      error: "This account does not have permission to access this feature."
    });
  };
}

function ownedBots(account) {
  if (account.role === "admin") return db.bots;
  return db.bots.filter(b => b.ownerId === account.id);
}

function auth(req, res, next) {
  const account = db.accounts.find(
    x => x.id === req.session.accountId
  );

  if (
    !account ||
    account.disabled ||
    db.activeSessions[account.id] !== req.sessionID
  ) {
    if (req.session.accountId) {
      req.session.destroy(() => {});
    }

    return res.status(401).json({
      error: "Please log in again."
    });
  }

  req.account = account;
  next();
}

function role(...roles) {
  return (req, res, next) =>
    roles.includes(req.account.role)
      ? next()
      : res.status(403).json({ error: "Permission denied." });
}

function accountBotCount(accountId) {
  return db.bots.filter(b => b.ownerId === accountId).length;
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));

app.use(session({
  name: process.env.SESSION_NAME || "hukum.sid",
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: DATA
  }),
  secret: process.env.APP_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 12 * 60 * 60 * 1000
  }
}));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: true,
  legacyHeaders: false
}));

app.use(express.static(path.join(__dirname, "public")));

const upload = multer({
  dest: UPLOADS,
  limits: { fileSize: 20 * 1024 * 1024 },
  fileFilter: (req, file, cb) =>
    cb(null, /^audio\/(mpeg|wav|ogg|mp4|x-wav)/.test(file.mimetype))
});

// LOGIN
app.post("/api/login",
  rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 }),
  async (req, res) => {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    const account = db.accounts.find(
      x => x.username.toLowerCase() === username.toLowerCase()
    );

    if (
      !account ||
      account.disabled ||
      !(await bcrypt.compare(password, account.password))
    ) {
      return res.status(401).json({
        error: "Invalid username or password."
      });
    }

    if (db.activeSessions[account.id]) {
      return res.status(409).json({
        error: "This account is already logged in on another session. Ask an administrator to revoke the old session if it is yours."
      });
    }

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({
          error: "Could not create session."
        });
      }

      req.session.accountId = account.id;
      db.activeSessions[account.id] = req.sessionID;
      save();

      log(account.username, "Logged in");

      res.json({
        account: publicAccount(account)
      });
    });
  }
);

// LOGOUT
app.post("/api/logout", auth, (req, res) => {
  const account = req.account;

  delete db.activeSessions[account.id];
  save();
  log(account.username, "Logged out");

  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/me", auth, (req, res) => {
  res.json({ account: publicAccount(req.account) });
});

// CREATE ACCOUNT WITH PERMISSIONS
app.post(
  "/api/accounts",
  auth,
  role("admin", "reseller"),
  async (req, res) => {
    try {
      const username = String(req.body.username || "").trim();
      const password = String(req.body.password || "");
      const roleName = String(req.body.role || "user");
      const limit = Number(req.body.botLimit);

      const allowedRoles = req.account.role === "admin"
        ? ["admin", "reseller", "user"]
        : ["user"];

      if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(username)) {
        return res.status(400).json({
          error: "Username must be 3–24 characters."
        });
      }

      if (password.length < 12 || password.length > 128) {
        return res.status(400).json({
          error: "Password must be 12–128 characters."
        });
      }

      if (!allowedRoles.includes(roleName)) {
        return res.status(403).json({
          error: "You cannot create this account role."
        });
      }

      if (!Number.isInteger(limit) || limit < 0 || limit > 100) {
        return res.status(400).json({
          error: "Bot limit must be between 0 and 100."
        });
      }

      if (db.accounts.some(
        a => a.username.toLowerCase() === username.toLowerCase()
      )) {
        return res.status(409).json({
          error: "Username already exists."
        });
      }

      if (
        req.account.role === "reseller" &&
        accountBotCount(req.account.id) + limit > req.account.botLimit
      ) {
        return res.status(400).json({
          error: "This exceeds your assigned capacity."
        });
      }

      const requested = Array.isArray(req.body.permissions)
        ? req.body.permissions
        : [];

      const valid = [...new Set(
        requested.filter(p => FEATURES.includes(p))
      )];

      const creatorPermissions = accountPermissions(req.account);

      const permissions = roleName === "admin"
        ? [...FEATURES]
        : valid.filter(p =>
            req.account.role === "admin" ||
            creatorPermissions.includes(p)
          );

      const account = {
        id: id(),
        username,
        password: await bcrypt.hash(password, 12),
        role: roleName,
        botLimit: limit,
        ownerId: req.account.role === "reseller"
          ? req.account.id
          : null,
        disabled: false,
        permissions
      };

      db.accounts.push(account);
      save();

      log(
        req.account.username,
        `Created ${roleName} account ${username} (limit ${limit}; permissions ${permissions.join(",")})`
      );

      res.status(201).json({
        ok: true,
        account: publicAccount(account)
      });

    } catch (error) {
      console.error("Account creation error:", error);

      res.status(500).json({
        error: "Account creation failed."
      });
    }
  }
);

// ACCOUNT LIST
app.get("/api/accounts", auth, role("admin", "reseller"), (req, res) => {
  const list = db.accounts
    .filter(a =>
      req.account.role === "admin" ||
      a.ownerId === req.account.id
    )
    .map(publicAccount);

  res.json({ accounts: list });
});

// REVOKE ACCOUNT SESSION
app.post("/api/accounts/:id/revoke", auth, role("admin"), (req, res) => {
  const account = db.accounts.find(x => x.id === req.params.id);

  if (!account) {
    return res.status(404).json({ error: "Account not found." });
  }

  delete db.activeSessions[account.id];
  save();

  log(req.account.username, `Revoked session for ${account.username}`);

  res.json({ ok: true });
});

// ENABLE / DISABLE ACCOUNT
app.post("/api/accounts/:id/toggle", auth, role("admin"), (req, res) => {
  const account = db.accounts.find(x => x.id === req.params.id);

  if (!account) {
    return res.status(404).json({ error: "Account not found." });
  }

  account.disabled = !account.disabled;
  delete db.activeSessions[account.id];
  save();

  res.json({ ok: true });
});

// ADD BOT
app.post("/api/bots", auth, requireFeature("tokenManager"), async (req, res) => {
  const token = String(req.body.token || "").trim();

  if (!token) {
    return res.status(400).json({ error: "Bot token required." });
  }

  const current = ownedBots(req.account)
    .filter(b => b.ownerId === req.account.id).length;

  if (current >= req.account.botLimit) {
    return res.status(403).json({
      error: "Your account bot limit has been reached."
    });
  }

  if (db.bots.length >= 100) {
    return res.status(403).json({
      error: "System capacity of 100 registered bots reached."
    });
  }

  try {
    const client = new Client({
      intents: [GatewayIntentBits.Guilds],
      partials: [Partials.Channel]
    });

    await client.login(token);

    const bot = {
      id: id(),
      ownerId: req.account.id,
      token: encrypt(token),
      username: client.user.username,
      discordId: client.user.id,
      addedAt: new Date().toISOString()
    };

    db.bots.push(bot);
    save();

    log(req.account.username, `Added bot ${bot.username}`);

    await client.destroy();

    res.json({
      ok: true,
      bot: {
        id: bot.id,
        username: bot.username
      }
    });

  } catch (e) {
    res.status(400).json({
      error: "Discord rejected this bot token. Check it and try again."
    });
  }
});

// BOT LIST
app.get(
  "/api/bots",
  auth,
  requireAnyFeature(
    "botManager", "tokenManager", "serverManagement",
    "voiceControl", "musicPlayer", "announcements"
  ),
  (req, res) => {
    const list = ownedBots(req.account).map(b => ({
      id: b.id,
      username: b.username,
      discordId: b.discordId,
      addedAt: b.addedAt
    }));

    res.json({
      bots: list,
      systemCapacity: 100,
      registered: db.bots.length,
      accountLimit: req.account.botLimit
    });
  }
);

async function getPersistentBot(botRecord) {
  let client = botClients.get(botRecord.id);

  if (client && client.isReady()) return client;

  client = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildVoiceStates
    ],
    partials: [Partials.Channel]
  });

  await client.login(decrypt(botRecord.token));
  botClients.set(botRecord.id, client);

  return client;
}

function getOwnedBot(req) {
  return ownedBots(req.account).find(x => x.id === req.params.id);
}

async function withBot(req, res, fn) {
  const bot = ownedBots(req.account).find(
    x => x.id === req.params.id
  );

  if (!bot) {
    return res.status(404).json({ error: "Bot not found." });
  }

  const client = new Client({
    intents: [GatewayIntentBits.Guilds],
    partials: [Partials.Channel]
  });

  try {
    await client.login(decrypt(bot.token));
    await fn(client, bot);
  } catch (e) {
    if (!res.headersSent) {
      res.status(400).json({
        error: "Discord action failed. Check permissions and bot status."
      });
    }
  } finally {
    if (client.isReady()) client.destroy();
  }
}

// SERVER LIST
app.get(
  "/api/bots/:id/guilds",
  auth,
  requireFeature("serverManagement"),
  (req, res) => withBot(req, res, async client => {
    const guilds = client.guilds.cache.map(g => ({
      id: g.id,
      name: g.name
    }));

    res.json({ guilds });
  })
);

// CHANNEL LIST
app.get(
  "/api/bots/:id/guilds/:guildId/channels",
  auth,
  requireFeature("serverManagement"),
  (req, res) => withBot(req, res, async client => {
    const guild = await client.guilds.fetch(req.params.guildId);
    const channels = await guild.channels.fetch();

    res.json({
      channels: [...channels.values()]
        .filter(c =>
          c && [
            ChannelType.GuildVoice,
            ChannelType.GuildStageVoice,
            ChannelType.GuildText,
            ChannelType.GuildAnnouncement
          ].includes(c.type)
        )
        .map(c => ({
          id: c.id,
          name: c.name,
          type: c.type
        }))
    });
  })
);

// SINGLE BOT STATUS
app.post(
  "/api/bots/:id/status",
  auth,
  requireFeature("botManager"),
  async (req, res) => {
    const bot = getOwnedBot(req);

    if (!bot) {
      return res.status(404).json({ error: "Bot not found." });
    }

    const text = String(req.body.text || "").trim().slice(0, 128);

    if (!text) {
      return res.status(400).json({ error: "Status text required." });
    }

    try {
      const client = await getPersistentBot(bot);

      await client.user.setPresence({
        activities: [{
          name: text,
          type: ActivityType.Custom
        }],
        status: "online"
      });

      res.json({ ok: true });

    } catch (e) {
      res.status(400).json({
        error: "Could not update presence. Check bot connection."
      });
    }
  }
);

// SELECTED BOT STATUS
app.post(
  "/api/bots/status/bulk",
  auth,
  requireFeature("botManager"),
  async (req, res) => {
    const text = String(req.body.text || "").trim().slice(0, 128);
    const ids = Array.isArray(req.body.botIds)
      ? [...new Set(req.body.botIds.map(String))]
      : [];

    if (!text) {
      return res.status(400).json({ error: "Status text required." });
    }

    if (!ids.length || ids.length > 100) {
      return res.status(400).json({
        error: "Select between 1 and 100 bots."
      });
    }

    const owned = ownedBots(req.account);
    const chosen = ids.map(id => owned.find(b => b.id === id));

    if (chosen.some(b => !b)) {
      return res.status(403).json({
        error: "Selection contains a bot you do not own."
      });
    }

    let updated = 0;

    for (const bot of chosen) {
      try {
        const client = await getPersistentBot(bot);

        await client.user.setPresence({
          activities: [{
            name: text,
            type: ActivityType.Custom
          }],
          status: "online"
        });

        updated++;
      } catch {}
    }

    log(req.account.username, `Updated status for ${updated} selected bot(s)`);

    res.json({
      ok: true,
      updated,
      requested: chosen.length
    });
  }
);

// ANNOUNCEMENT
app.post(
  "/api/bots/:id/announce",
  auth,
  requireFeature("announcements"),
  (req, res) => withBot(req, res, async client => {
    const channelId = String(req.body.channelId || "");
    const message = String(req.body.message || "").trim();

    if (!message || message.length > 1800) {
      return res.status(400).json({
        error: "Message must be 1–1800 characters."
      });
    }

    const channel = await client.channels.fetch(channelId);

    if (!channel || !channel.isTextBased() || !channel.guild) {
      return res.status(400).json({
        error: "Select a server text channel."
      });
    }

    const me = await channel.guild.members.fetchMe();

    if (!channel.permissionsFor(me).has(PermissionsBitField.Flags.SendMessages)) {
      return res.status(403).json({
        error: "Bot cannot send messages in this channel."
      });
    }

    await channel.send({
      content: message,
      allowedMentions: { parse: [] }
    });

    log(req.account.username, `Sent one announcement using ${client.user.username}`);

    res.json({ ok: true });
  })
);

// AUDIO UPLOAD
app.post(
  "/api/upload",
  auth,
  requireFeature("audioUpload"),
  upload.single("audio"),
  (req, res) => {
    if (!req.file) {
      return res.status(400).json({
        error: "Choose a supported audio file (max 20 MB)."
      });
    }

    const file = {
      id: id(),
      ownerId: req.account.id,
      name: path.basename(req.file.originalname).slice(0, 120),
      path: req.file.path,
      size: req.file.size,
      mime: req.file.mimetype,
      addedAt: new Date().toISOString()
    };

    db.audioFiles.push(file);
    save();

    res.json({
      ok: true,
      file: {
        id: file.id,
        name: file.name,
        size: file.size
      }
    });
  }
);

// AUDIO LIST
app.get(
  "/api/audio",
  auth,
  requireAnyFeature("audioUpload", "musicPlayer"),
  (req, res) => {
    const files = (db.audioFiles || [])
      .filter(f => f.ownerId === req.account.id)
      .map(f => ({
        id: f.id,
        name: f.name,
        size: f.size
      }));

    res.json({ files });
  }
);

// VOICE CONNECT
app.post(
  "/api/bots/:id/voice/connect",
  auth,
  requireFeature("voiceControl"),
  async (req, res) => {
    const bot = getOwnedBot(req);

    if (!bot) {
      return res.status(404).json({ error: "Bot not found." });
    }

    try {
      const client = await getPersistentBot(bot);
      const guild = await client.guilds.fetch(String(req.body.guildId || ""));
      const channel = await guild.channels.fetch(String(req.body.channelId || ""));

      if (!channel || ![
        ChannelType.GuildVoice,
        ChannelType.GuildStageVoice
      ].includes(channel.type)) {
        return res.status(400).json({
          error: "Choose a voice channel."
        });
      }

      const me = await guild.members.fetchMe();
      const perms = channel.permissionsFor(me);

      if (!perms || !perms.has([
        PermissionsBitField.Flags.Connect,
        PermissionsBitField.Flags.Speak
      ])) {
        return res.status(403).json({
          error: "Bot needs Connect and Speak permissions in that voice channel."
        });
      }

      const connection = joinVoiceChannel({
        channelId: channel.id,
        guildId: guild.id,
        adapterCreator: guild.voiceAdapterCreator,
        selfDeaf: true
      });

      await entersState(connection, VoiceConnectionStatus.Ready, 15000);

      voiceConnections.set(bot.id, connection);

      res.json({
        ok: true,
        channel: channel.name
      });

    } catch (e) {
      res.status(400).json({
        error: "Could not connect. Check bot permissions and voice-channel access."
      });
    }
  }
);

// PLAY AUDIO
app.post(
  "/api/bots/:id/voice/play",
  auth,
  requireFeature("musicPlayer"),
  async (req, res) => {
    const bot = getOwnedBot(req);

    if (!bot) {
      return res.status(404).json({ error: "Bot not found." });
    }

    const file = (db.audioFiles || []).find(
      x => x.id === req.body.fileId && x.ownerId === req.account.id
    );

    if (!file || !fs.existsSync(file.path)) {
      return res.status(404).json({
        error: "Uploaded audio file not found."
      });
    }

    const connection = voiceConnections.get(bot.id);

    if (!connection || connection.state.status !== VoiceConnectionStatus.Ready) {
      return res.status(409).json({
        error: "Connect this bot to a voice channel first."
      });
    }

    try {
      let player = voicePlayers.get(bot.id);

      if (!player) {
        player = createAudioPlayer();
        connection.subscribe(player);
        voicePlayers.set(bot.id, player);
      }

      const resource = createAudioResource(file.path, {
        inputType: StreamType.Arbitrary,
        inlineVolume: true
      });

      player.play(resource);

      res.json({
        ok: true,
        playing: file.name
      });

    } catch (e) {
      res.status(400).json({
        error: "Playback failed. Check that the uploaded audio format is supported."
      });
    }
  }
);

// AUDIO CONTROL
app.post(
  "/api/bots/:id/voice/control",
  auth,
  requireFeature("musicPlayer"),
  async (req, res) => {
    const bot = getOwnedBot(req);

    if (!bot) {
      return res.status(404).json({ error: "Bot not found." });
    }

    const player = voicePlayers.get(bot.id);
    const action = String(req.body.action || "");

    if (!player) {
      return res.status(409).json({ error: "Nothing is playing." });
    }

    if (action === "pause") player.pause();
    else if (action === "resume") player.unpause();
    else if (action === "stop") player.stop(true);
    else {
      return res.status(400).json({
        error: "Unknown playback action."
      });
    }

    res.json({ ok: true });
  }
);

// VOICE DISCONNECT
app.post(
  "/api/bots/:id/voice/disconnect",
  auth,
  requireFeature("voiceControl"),
  async (req, res) => {
    const bot = getOwnedBot(req);

    if (!bot) {
      return res.status(404).json({ error: "Bot not found." });
    }

    const player = voicePlayers.get(bot.id);

    if (player) player.stop(true);
    voicePlayers.delete(bot.id);

    const connection = voiceConnections.get(bot.id);

    if (connection) connection.destroy();
    voiceConnections.delete(bot.id);

    res.json({ ok: true });
  }
);

// ACTIVITY LOGS
app.get("/api/logs", auth, role("admin", "reseller"), (req, res) => {
  const logs = req.account.role === "admin"
    ? db.logs
    : db.logs.filter(l => l.actor === req.account.username);

  res.json({ logs: logs.slice(0, 100) });
});

// OVERVIEW
app.get("/api/overview", auth, (req, res) => {
  const bots = ownedBots(req.account);

  res.json({
    bots: bots.length,
    registered: db.bots.length,
    capacity: 100,
    accounts: req.account.role === "admin"
      ? db.accounts.length
      : db.accounts.filter(a => a.ownerId === req.account.id).length,
    role: req.account.role
  });
});

// FRONTEND
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

ensureAdmin().then(() => {
  app.listen(PORT, () => {
    console.log(`HUKUM Dashboard listening on ${PORT}`);
  });
});
