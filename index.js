require('dotenv').config();

const express = require('express');
const crypto = require('crypto');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs'); 
const jwt = require('jsonwebtoken');
const morgan = require('morgan');
const nodemailer = require('nodemailer'); // Imesogezwa juu

const app = express();

// --- 1. CONFIGURATION ---
const PORT = process.env.PORT || 10000; 
const rawMongoURI = process.env.MONGO_URI; 

// Security
const API_SECRET = process.env.API_SECRET_KEY || "Emily_Crypto_Secure_2026_KIU";
const JWT_SECRET = "Emily_Crypto_SaaS_Token_2026";

// Email Setup (same SMTP vars as the Python backend, with Gmail fallback)
const EMAIL_USER = process.env.EMAIL_USER || process.env.MAIL_USERNAME || "";
const EMAIL_PASS = process.env.EMAIL_PASS || process.env.MAIL_PASSWORD || "";
const EMAIL_SERVER = process.env.MAIL_SERVER || "smtp.gmail.com";
const EMAIL_PORT = parseInt(process.env.MAIL_PORT || "587", 10);
const EMAIL_FROM = process.env.MAIL_FROM || process.env.EMAIL_FROM || EMAIL_USER;

const transporter = nodemailer.createTransport({
    service: EMAIL_SERVER === "smtp.gmail.com" ? "gmail" : undefined,
    host: EMAIL_SERVER,
    port: EMAIL_PORT,
    secure: process.env.MAIL_SSL_TLS === "true" || EMAIL_PORT === 465,
    auth: { user: EMAIL_USER, pass: EMAIL_PASS },
    connectionTimeout: 15000,
    greetingTimeout: 15000,
    socketTimeout: 20000
});

// --- TOTP (RFC 6238) helpers for authenticator-app MFA ---
function base32Decode(input) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = 0, value = 0, output = Buffer.alloc(0);
    for (const ch of input.toUpperCase().replace(/=+$/, '')) {
        const idx = alphabet.indexOf(ch);
        if (idx === -1) continue;
        value = (value << 5) | idx;
        bits += 5;
        if (bits >= 8) {
            output = Buffer.concat([output, Buffer.from([(value >>> (bits - 8)) & 0xff])]);
            bits -= 8;
        }
    }
    return output;
}

function generateTotp(secret, timeStepSec = 30, digits = 6, counterOffset = 0) {
    const key = base32Decode(secret);
    const counter = Math.floor(Date.now() / 1000 / timeStepSec) + counterOffset;
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(counter), 0);
    const hmac = crypto.createHmac('sha1', key).update(buf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const bin = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16)
              | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
    return String(bin % Math.pow(10, digits)).padStart(digits, '0');
}

function verifyTotp(secret, code, window = 1) {
    if (!secret || !code) return false;
    for (let w = -window; w <= window; w++) {
        if (generateTotp(secret, 30, 6, w) === code) return true;
    }
    return false;
}

function randomBase32Secret(len = 32) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let secret = '';
    for (let i = 0; i < len; i++) secret += alphabet[Math.floor(Math.random() * alphabet.length)];
    return secret;
}

// Check Mongo
if (!rawMongoURI) {
    console.error("❌ MONGO_URI missing in environment variables!");
    process.exit(1);
}

// --- 2. MIDDLEWARES ---
app.use(helmet()); 
app.use(morgan('dev'));
app.use(express.json({ limit: '50mb' }));

app.use(cors({
    origin: "*", 
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type", "x-api-key", "Authorization"]
}));

// --- 3. DATABASE ---
mongoose.connect(rawMongoURI)
.then(() => {
    console.log("✅ MongoDB Connected");
})
.catch(err => {
    console.error("❌ MongoDB Error:", err.message);
    process.exit(1); 
});

// --- 4. SCHEMA ---
const CryptoSchema = new mongoose.Schema({
    userId: { type: String, required: true, index: true }, 
    service: { type: String, default: "General" },
    encryptedData: { type: String, required: true },
    type: { type: String, default: "Vault" }, 
    date: { type: Date, default: Date.now }
});

const Crypto = mongoose.model('Crypto', CryptoSchema);

// --- 5. SECURITY ---
app.use((req, res, next) => {
    // Tumeongeza njia za OTP hapa ili ziweze kufikika bila API Key
    const publicPaths = [
        '/api/auth/login', 
        '/api/auth/register', 
        '/api/auth/send-otp', 
        '/api/auth/verify-otp', 
        '/api/auth/setup-totp', 
        '/api/auth/reset-password',
        '/api/track/visit',
        '/status'
    ];
    
    // Public visit beacon + JWT-protected admin/user routes (checked below by route middleware)
    if (publicPaths.includes(req.path) ||
        req.path.startsWith('/api/admin/') ||
        req.path.startsWith('/api/user/')) {
        return next();
    }

    const key = req.header('x-api-key');
    if (!key || key !== API_SECRET) {
        console.warn(`🛑 Blocked request: ${req.path}`);
        return res.status(401).json({ message: "Invalid API Key" });
    }

    next();
});

// --- 6. ROUTES ---

// SEND OTP
app.post('/api/auth/send-otp', async (req, res) => {
    try {
        const { email } = req.body;
        if (!email) return res.status(400).json({ message: "Email required" });

        if (!EMAIL_USER || !EMAIL_PASS) {
            console.warn("SMTP credentials missing — cannot send email.");
            return res.status(500).json({ success: false, error: "SMTP credentials not configured on server" });
        }

        const otp = Math.floor(100000 + Math.random() * 900000).toString();
        const db = mongoose.connection.db;

        // Hifadhi OTP MongoDB (inaisha baada ya muda)
        await db.collection('otps').updateOne(
            { email }, 
            { $set: { otp, createdAt: new Date() } }, 
            { upsert: true }
        );

        const mailOptions = {
            from: `"UC-Suite Security" <${EMAIL_USER}>`,
            to: email,
            subject: '🔐 UC-Suite: Password Recovery Code',
            html: `
                <div style="font-family: 'Courier New', monospace; background-color: #050505; color: #39FF14; padding: 20px; border: 1px solid #39FF14;">
                    <h2>ULTIMATE CRYPTO SUITE - PASSWORD RECOVERY</h2>
                    <p style="color: #ffffff;">Your one-time security token is:</p>
                    <h1 style="letter-spacing: 5px; text-align: center; border: 1px dashed #39FF14; padding: 10px;">${otp}</h1>
                    <p style="font-size: 12px; color: #8b949e;">This code will expire in 5 minutes. If you did not request this, please secure your account.</p>
                </div>
            `
        };

        await transporter.sendMail(mailOptions);
        res.json({ success: true, message: "OTP sent to email" });

    } catch (err) {
        console.error("OTP Send Error:", err.message);
        res.status(500).json({ success: false, error: err.message });
    }
});

// VERIFY OTP (email OTP OR authenticator TOTP)
app.post('/api/auth/verify-otp', async (req, res) => {
    try {
        const { email, otp } = req.body;
        const db = mongoose.connection.db;

        // 1. Jaribu email OTP kwenye otps collection
        const record = await db.collection('otps').findOne({ email });
        if (record && record.otp === otp) {
            const age = Date.now() - new Date(record.createdAt).getTime();
            if (age > 5 * 60 * 1000) {
                await db.collection('otps').deleteOne({ email });
                return res.status(401).json({ success: false, message: "Security code expired. Request a new one." });
            }
            await db.collection('otps').deleteOne({ email });
            return res.json({ success: true, message: "OTP Verified", method: "email" });
        }

        // 2. Ikiwa si email OTP, jaribu authenticator TOTP (RFC 6238)
        if (email && otp) {
            const user = await db.collection('users').findOne({ email });
            if (user && user.totpSecret && verifyTotp(user.totpSecret, String(otp))) {
                return res.json({ success: true, message: "Authenticator Verified", method: "totp" });
            }
        }

        return res.status(401).json({ success: false, message: "Invalid Security Code" });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// SETUP AUTHENTICATOR (TOTP enrollment) — generates secret + otpauth URI for the user
app.post('/api/auth/setup-totp', async (req, res) => {
    try {
        const { email } = req.body;
        if (!email) return res.status(400).json({ message: "Email required" });

        const db = mongoose.connection.db;
        const user = await db.collection('users').findOne({ email });
        if (!user) return res.status(404).json({ success: false, message: "Account not found" });

        const secret = randomBase32Secret(32);
        const issuer = encodeURIComponent("UC-Suite PRO");
        const account = encodeURIComponent(email);
        const otpauth = `otpauth://totp/${issuer}:${account}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;

        await db.collection('users').updateOne(
            { email },
            { $set: { totpSecret: secret, totpEnrolledAt: new Date(), updatedAt: new Date() } }
        );

        res.json({ success: true, secret, otpauth, message: "Authenticator enrolled. Scan or enter the secret." });
    } catch (err) {
        console.error("Setup TOTP Error:", err.message);
        res.status(500).json({ success: false, error: err.message });
    }
});

// RESET PASSWORD (Forgot Password flow: email OTP + new password)
app.post('/api/auth/reset-password', async (req, res) => {
    try {
        const { email, otp, password } = req.body;
        if (!email || !otp || !password) {
            return res.status(400).json({ message: "Email, security code and new password are required" });
        }

        const db = mongoose.connection.db;

        // Thibitisha OTP iliyotumwa kwenye email (inatumia mfumo uliopo wa otps)
        const record = await db.collection('otps').findOne({ email });
        if (!record || record.otp !== otp) {
            return res.status(401).json({ success: false, message: "Invalid or expired security code" });
        }
        const otpAge = Date.now() - new Date(record.createdAt).getTime();
        if (otpAge > 5 * 60 * 1000) {
            await db.collection('otps').deleteOne({ email });
            return res.status(401).json({ success: false, message: "Security code expired. Request a new one." });
        }

        // Hakikisha account ipo kabla ya update
        const user = await db.collection('users').findOne({ email });
        if (!user) {
            return res.status(404).json({ success: false, message: "Account not found" });
        }

        const hash = await bcrypt.hash(password, 10);
        await db.collection('users').updateOne(
            { email },
            { $set: { password: hash, updatedAt: new Date() } }
        );

        // OTP inatumika mara moja tu (inakuwa batili baada ya kubadilisha password)
        await db.collection('otps').deleteOne({ email });

        res.json({ success: true, message: "Password updated successfully. You can now login." });
    } catch (err) {
        console.error("Reset Password Error:", err.message);
        res.status(500).json({ success: false, error: err.message });
    }
});

// REGISTER
app.post('/api/auth/register', async (req, res) => {
    try {
        const { email, password, username } = req.body;
        const db = mongoose.connection.db;

        const exists = await db.collection('users').findOne({ email });
        if (exists) return res.status(400).json({ message: "User exists" });

        const hash = await bcrypt.hash(password, 10);

        const now = new Date();
        const created = await db.collection('users').insertOne({
            username,
            email,
            password: hash,
            role: 'FREE',
            createdAt: now
        });

        void logAuthEvent('REGISTER', { _id: created.insertedId, username, email, role: 'FREE' }, req);

        const token = jwt.sign(
            { userId: created.insertedId, role: 'FREE' },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.status(201).json({
            message: "Registered successfully",
            token,
            user: {
                username,
                role: 'FREE',
                email
            }
        });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// LOGIN
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const db = mongoose.connection.db;

        const user = await db.collection('users').findOne({ email });
        if (!user) return res.status(404).json({ message: "User not found" });

        const match = await bcrypt.compare(password, user.password);
        if (!match) return res.status(401).json({ message: "Wrong password" });

        await db.collection('users').updateOne(
            { _id: user._id },
            { $set: { lastLoginAt: new Date() } }
        ).catch(() => {});

        void logAuthEvent('LOGIN', user, req);

        const token = jwt.sign(
            { userId: user._id, role: user.role },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({
            token,
            user: {
                username: user.username,
                role: user.role,
                email: user.email
            }
        });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// --- VISITOR TRACKING, PROFILES & ADMIN ANALYTICS (JWT-protected for private data) ---
const VISIT_RATE_WINDOW_MS = 5 * 60 * 1000;
const VISIT_RATE_MAX = 60;
const visitRateBuckets = new Map();
let analyticsIndexesReady = false;

function cleanText(value, maxLen) {
    return String(value == null ? '' : value)
        .replace(/[\u0000-\u001f\u007f]/g, ' ')
        .trim()
        .slice(0, maxLen || 200);
}

function escapeRegExp(str) {
    return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function getClientIp(req) {
    const fwd = req.headers['x-forwarded-for'];
    if (fwd) return String(fwd).split(',')[0].trim().slice(0, 64);
    return String(req.ip || (req.socket && req.socket.remoteAddress) || '').slice(0, 64);
}

function describeDevice(userAgent) {
    const ua = String(userAgent || '');
    let os = 'Unknown OS';
    if (/windows/i.test(ua)) os = 'Windows';
    else if (/android/i.test(ua)) os = 'Android';
    else if (/iphone|ipad|ipod/i.test(ua)) os = 'iOS';
    else if (/mac os x|macintosh/i.test(ua)) os = 'macOS';
    else if (/linux/i.test(ua)) os = 'Linux';

    let browser = 'Unknown Browser';
    if (/edg\//i.test(ua)) browser = 'Edge';
    else if (/opr\/|opera/i.test(ua)) browser = 'Opera';
    else if (/firefox\//i.test(ua)) browser = 'Firefox';
    else if (/chrome\/|chromium\//i.test(ua)) browser = 'Chrome';
    else if (/safari\//i.test(ua)) browser = 'Safari';

    let type = 'Desktop';
    if (/mobile|iphone|ipod|android.*mobile/i.test(ua)) type = 'Mobile';
    else if (/ipad|tablet|android/i.test(ua)) type = 'Tablet';
    return { os, browser, type, label: browser + ' · ' + os + (type !== 'Desktop' ? ' (' + type + ')' : '') };
}

function toUserObjectId(rawId) {
    try {
        const str = String(rawId || '');
        if (!/^[0-9a-fA-F]{24}$/.test(str)) return null;
        return new mongoose.Types.ObjectId(str);
    } catch (e) {
        return null;
    }
}

function getAuthTokenFromReq(req) {
    const header = String(req.headers.authorization || '');
    const m = header.match(/^Bearer\s+(.+)$/i);
    return m ? m[1].trim() : '';
}

async function resolveTokenUser(token) {
    if (!token) return null;
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const db = mongoose.connection.db;
        if (!db || !decoded || !decoded.userId) return null;
        const oid = toUserObjectId(decoded.userId);
        if (!oid) return null;
        const user = await db.collection('users').findOne({ _id: oid });
        return user || null;
    } catch (e) {
        return null;
    }
}

async function requireAuth(req, res, next) {
    const user = await resolveTokenUser(getAuthTokenFromReq(req));
    if (!user) return res.status(401).json({ error: 'Valid session token required.' });
    req.authUser = user;
    next();
}

async function requireAdmin(req, res, next) {
    const user = await resolveTokenUser(getAuthTokenFromReq(req));
    if (!user) return res.status(401).json({ error: 'Valid session token required.' });
    if (user.role !== 'ADMIN') return res.status(403).json({ error: 'Admin role required.' });
    req.authUser = user;
    next();
}

function checkVisitRateLimit(ip) {
    const now = Date.now();
    const list = (visitRateBuckets.get(ip) || []).filter(t => now - t < VISIT_RATE_WINDOW_MS);
    if (list.length >= VISIT_RATE_MAX) {
        visitRateBuckets.set(ip, list);
        return false;
    }
    list.push(now);
    visitRateBuckets.set(ip, list);
    if (visitRateBuckets.size > 20000) {
        for (const [key, val] of visitRateBuckets) {
            if (!val.length || now - val[val.length - 1] >= VISIT_RATE_WINDOW_MS) visitRateBuckets.delete(key);
        }
    }
    return true;
}

function ensureAnalyticsIndexes(db) {
    if (analyticsIndexesReady) return;
    analyticsIndexesReady = true;
    Promise.allSettled([
        db.collection('site_visits').createIndex({ createdAt: -1 }),
        db.collection('site_visits').createIndex({ kind: 1, createdAt: -1 }),
        db.collection('site_visits').createIndex({ createdAt: 1 }, { expireAfterSeconds: 90 * 24 * 60 * 60 }),
        db.collection('auth_events').createIndex({ createdAt: -1 }),
        db.collection('auth_events').createIndex({ createdAt: 1 }, { expireAfterSeconds: 180 * 24 * 60 * 60 })
    ]).catch(() => {});
}

async function logAuthEvent(type, user, req) {
    try {
        const db = mongoose.connection.db;
        if (!db) return;
        void ensureAnalyticsIndexes(db);
        const ua = req.headers['user-agent'];
        await db.collection('auth_events').insertOne({
            type: type,
            userId: String(user._id || user.insertedId || ''),
            username: cleanText(user.username, 60),
            email: cleanText(user.email, 120),
            role: cleanText(user.role || 'FREE', 20),
            ip: getClientIp(req),
            device: describeDevice(ua).label,
            createdAt: new Date()
        });
    } catch (e) {
        console.warn('Auth event log warning:', e.message);
    }
}

function serializeProfile(u) {
    const p = (u && u.profile) || {};
    return {
        username: u.username || '',
        email: u.email || '',
        role: u.role || 'FREE',
        displayName: cleanText(p.displayName || u.username || '', 60),
        bio: cleanText(p.bio || '', 280),
        avatarColor: /^#[0-9a-fA-F]{6}$/.test(p.avatarColor || '') ? p.avatarColor : '#10b981',
        createdAt: u.createdAt || null,
        lastLoginAt: u.lastLoginAt || null,
        updatedAt: p.updatedAt || u.updatedAt || null,
        totpEnabled: Boolean(u.totpSecret)
    };
}

// PUBLIC VISIT BEACON — anyone opening the site is logged; logged-in users get kind='auth'
app.post('/api/track/visit', async (req, res) => {
    try {
        const db = mongoose.connection.db;
        if (!db) return res.status(503).json({ error: 'Database not connected' });

        const ip = getClientIp(req);
        if (!checkVisitRateLimit(ip)) {
            return res.status(429).json({ error: 'Too many visit requests, please slow down.' });
        }

        void ensureAnalyticsIndexes(db);

        const body = req.body || {};
        let visitorId = cleanText(body.visitorId, 80);
        if (!/^[A-Za-z0-9_-]{8,80}$/.test(visitorId)) visitorId = crypto.randomUUID();
        const page = cleanText(body.page || '/', 180) || '/';
        const referrer = cleanText(body.referrer || '', 250);
        const ua = req.headers['user-agent'];
        const user = await resolveTokenUser(getAuthTokenFromReq(req));
        const now = new Date();

        const doc = {
            kind: user ? 'auth' : 'anon',
            visitorId: visitorId,
            userId: user ? String(user._id) : null,
            username: user ? cleanText(user.username, 60) : null,
            email: user ? cleanText(user.email, 120) : null,
            role: user ? cleanText(user.role || 'FREE', 20) : null,
            page: page,
            referrer: referrer,
            ip: ip,
            device: describeDevice(ua).label,
            userAgent: cleanText(ua, 250),
            createdAt: now
        };

        await db.collection('site_visits').insertOne(doc);
        return res.status(201).json({ ok: true, kind: doc.kind, recordedAt: now.toISOString() });
    } catch (err) {
        console.error('Track visit error:', err.message);
        return res.status(500).json({ error: 'Could not record visit' });
    }
});

// CURRENT USER PROFILE (USER OR ADMIN)
app.get('/api/user/profile', requireAuth, async (req, res) => {
    return res.json({ ok: true, profile: serializeProfile(req.authUser) });
});

app.post('/api/user/profile', requireAuth, async (req, res) => {
    try {
        const db = mongoose.connection.db;
        const body = req.body || {};
        const displayName = cleanText(body.displayName, 60);
        const bio = cleanText(body.bio, 280);
        const avatarColor = /^#[0-9a-fA-F]{6}$/.test(body.avatarColor || '') ? body.avatarColor : '#10b981';

        const profile = {
            displayName: displayName || cleanText(req.authUser.username || '', 60),
            bio: bio,
            avatarColor: avatarColor,
            updatedAt: new Date()
        };

        await db.collection('users').updateOne(
            { _id: req.authUser._id },
            { $set: { profile: profile, updatedAt: profile.updatedAt } }
        );

        return res.json({ ok: true, profile: serializeProfile(Object.assign({}, req.authUser, { profile })) });
    } catch (err) {
        console.error('Update profile error:', err.message);
        return res.status(500).json({ error: 'Could not update profile' });
    }
});

// ADMIN SUMMARY CARDS
app.get('/api/admin/summary', requireAdmin, async (req, res) => {
    try {
        const db = mongoose.connection.db;
        const now = Date.now();
        const since24h = new Date(now - 24 * 60 * 60 * 1000);
        const since7d = new Date(now - 7 * 24 * 60 * 60 * 1000);
        const since15m = new Date(now - 15 * 60 * 1000);
        const visitsCol = db.collection('site_visits');
        const usersCol = db.collection('users');

        const [totalUsers, newUsers24h, newUsers7d, anonVisits, authVisits, visits24h, anonIds, authIds, activeIds] = await Promise.all([
            usersCol.countDocuments({}),
            usersCol.countDocuments({ createdAt: { $gte: since24h } }),
            usersCol.countDocuments({ createdAt: { $gte: since7d } }),
            visitsCol.countDocuments({ kind: 'anon' }),
            visitsCol.countDocuments({ kind: 'auth' }),
            visitsCol.countDocuments({ createdAt: { $gte: since24h } }),
            visitsCol.distinct('visitorId', { kind: 'anon' }),
            visitsCol.distinct('userId', { kind: 'auth' }),
            visitsCol.distinct('visitorId', { createdAt: { $gte: since15m } })
        ]);

        return res.json({
            ok: true,
            summary: {
                totalUsers,
                newUsers24h,
                newUsers7d,
                anonVisits,
                uniqueAnonVisitors: anonIds.length,
                authVisits,
                uniqueAuthUsers: authIds.filter(Boolean).length,
                visits24h,
                activeVisitors15m: activeIds.length
            }
        });
    } catch (err) {
        console.error('Admin summary error:', err.message);
        return res.status(500).json({ error: 'Could not load summary' });
    }
});

// ADMIN REGISTERED USERS LIST (passwords and TOTP secrets NEVER returned)
app.get('/api/admin/users', requireAdmin, async (req, res) => {
    try {
        const db = mongoose.connection.db;
        const q = cleanText(req.query.q, 80);
        const role = cleanText(req.query.role, 20);
        const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 150, 1), 500);
        const skip = Math.max(parseInt(req.query.skip, 10) || 0, 0);

        const filter = {};
        if (q) {
            const rx = new RegExp(escapeRegExp(q), 'i');
            filter.$or = [{ username: rx }, { email: rx }];
        }
        if (role && role !== 'ALL') filter.role = role;

        const col = db.collection('users');
        const [total, docs] = await Promise.all([
            col.countDocuments(filter),
            col.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray()
        ]);

        const users = docs.map(u => ({
            id: String(u._id),
            username: u.username || '',
            email: u.email || '',
            role: u.role || 'FREE',
            createdAt: u.createdAt || null,
            lastLoginAt: u.lastLoginAt || null,
            totpEnabled: Boolean(u.totpSecret),
            displayName: (u.profile && u.profile.displayName) || '',
            bio: (u.profile && u.profile.bio) || '',
            avatarColor: (u.profile && u.profile.avatarColor) || '#10b981'
        }));

        return res.json({ ok: true, total, users });
    } catch (err) {
        console.error('Admin users error:', err.message);
        return res.status(500).json({ error: 'Could not load users' });
    }
});

// ADMIN VISIT LOGS — kind=anon (viewed only) vs kind=auth (logged in) are kept separate
app.get('/api/admin/visits', requireAdmin, async (req, res) => {
    try {
        const db = mongoose.connection.db;
        const kind = cleanText(req.query.kind, 10);
        const q = cleanText(req.query.q, 80);
        const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 150, 1), 500);
        const skip = Math.max(parseInt(req.query.skip, 10) || 0, 0);

        const filter = {};
        if (kind === 'anon' || kind === 'auth') filter.kind = kind;
        if (q) {
            const rx = new RegExp(escapeRegExp(q), 'i');
            filter.$or = [{ visitorId: rx }, { username: rx }, { email: rx }, { ip: rx }, { page: rx }];
        }

        const col = db.collection('site_visits');
        const [total, docs] = await Promise.all([
            col.countDocuments(filter),
            col.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray()
        ]);

        const visits = docs.map(d => ({
            id: String(d._id),
            kind: d.kind || 'anon',
            visitorId: d.visitorId || '',
            username: d.username || null,
            email: d.email || null,
            role: d.role || null,
            page: d.page || '/',
            referrer: d.referrer || '',
            ip: d.ip || '',
            device: d.device || '',
            createdAt: d.createdAt || null
        }));

        return res.json({ ok: true, total, visits });
    } catch (err) {
        console.error('Admin visits error:', err.message);
        return res.status(500).json({ error: 'Could not load visits' });
    }
});

// ADMIN REGISTRATION & LOGIN EVENT TIMELINE
app.get('/api/admin/auth-events', requireAdmin, async (req, res) => {
    try {
        const db = mongoose.connection.db;
        const type = cleanText(req.query.type, 20);
        const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 100, 1), 300);

        const filter = {};
        if (type === 'REGISTER' || type === 'LOGIN') filter.type = type;

        const docs = await db.collection('auth_events')
            .find(filter)
            .sort({ createdAt: -1 })
            .limit(limit)
            .toArray();

        const events = docs.map(e => ({
            id: String(e._id),
            type: e.type || '',
            username: e.username || '',
            email: e.email || '',
            role: e.role || '',
            ip: e.ip || '',
            device: e.device || '',
            createdAt: e.createdAt || null
        }));

        return res.json({ ok: true, total: events.length, events });
    } catch (err) {
        console.error('Admin auth events error:', err.message);
        return res.status(500).json({ error: 'Could not load auth events' });
    }
});

// SYNC DATA
app.post('/api/vault/sync', async (req, res) => {
    try {
        const { userId, service, encryptedData, type } = req.body;

        if (!userId || !encryptedData) {
            return res.status(400).json({ message: "Missing data" });
        }

        const entry = new Crypto({ userId, service, encryptedData, type });
        await entry.save();

        res.json({ message: "Saved successfully" });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// FETCH DATA
app.get('/api/vault/fetch/:userId', async (req, res) => {
    try {
        const data = await Crypto.find({ userId: req.params.userId })
            .sort({ date: -1 })
            .limit(100);

        res.json(data);

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// STATUS
app.get('/status', (req, res) => {
    res.json({
        status: "Online",
        db: mongoose.connection.readyState === 1,
        time: new Date().toISOString()
    });
});

// --- 7. START SERVER ---
app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 Server running on port ${PORT}`);
});