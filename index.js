require('dotenv').config();

const express = require('express');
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
        '/api/auth/reset-password',
        '/status'
    ];
    
    if (publicPaths.includes(req.path)) return next();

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

// VERIFY OTP
app.post('/api/auth/verify-otp', async (req, res) => {
    try {
        const { email, otp } = req.body;
        const db = mongoose.connection.db;

        const record = await db.collection('otps').findOne({ email });

        if (record && record.otp === otp) {
            const age = Date.now() - new Date(record.createdAt).getTime();
            if (age > 5 * 60 * 1000) {
                await db.collection('otps').deleteOne({ email });
                return res.status(401).json({ success: false, message: "Security code expired. Request a new one." });
            }
            await db.collection('otps').deleteOne({ email });
            res.json({ success: true, message: "OTP Verified" });
        } else {
            res.status(401).json({ success: false, message: "Invalid Security Code" });
        }
    } catch (err) {
        res.status(500).json({ error: err.message });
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

        const created = await db.collection('users').insertOne({
            username,
            email,
            password: hash,
            role: 'FREE',
            createdAt: new Date()
        });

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