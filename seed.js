require('dotenv').config();

const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

const MONGO_URI = process.env.MONGO_URI;
if (!MONGO_URI) {
  console.error('MONGO_URI missing. Set it in .env (see .env.example).');
  process.exit(1);
}

const email = process.env.SEED_EMAIL || 'demo@emilyedward.me';
const username = process.env.SEED_USERNAME || 'demo';
const password = process.env.SEED_PASSWORD || 'DemoPass123!';
const role = process.env.SEED_ROLE || 'FREE';

(async () => {
  await mongoose.connect(MONGO_URI);
  const db = mongoose.connection.db;
  const exists = await db.collection('users').findOne({ email });
  if (exists) {
    console.log(`User already exists: ${email} (no changes)`);
  } else {
    const hash = await bcrypt.hash(password, 10);
    await db.collection('users').insertOne({
      username,
      email,
      password: hash,
      role,
      createdAt: new Date(),
      seeded: true
    });
    console.log(`Seeded user: ${email} / ${username} (${role})`);
  }
  await mongoose.disconnect();
})().catch((err) => {
  console.error('Seed failed:', err.message);
  process.exit(1);
});
