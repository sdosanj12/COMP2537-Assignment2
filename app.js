require('dotenv').config();
const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const { MongoClient } = require('mongodb');
const bcrypt = require('bcrypt');
const Joi = require('joi');

const app = express();
const PORT = process.env.PORT || 3000;
const SALT_ROUNDS = 12;

// Build the URI from the separate .env parts
const mongoURI = `mongodb+srv://${process.env.MONGODB_USER}:${process.env.MONGODB_PASSWORD}@${process.env.MONGODB_HOST}/`;

let db;
async function connectDB() {
  const client = new MongoClient(mongoURI);
  await client.connect();
  db = client.db(process.env.MONGODB_USER_DATABASE);
  console.log('Connected to MongoDB');
}
connectDB().catch(console.error);

app.set('view engine', 'ejs');
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

app.use(session({
  secret: process.env.NODE_SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({
    mongoUrl: mongoURI,
    dbName: process.env.MONGODB_SESSION_DATABASE,
    collectionName: 'sessions',
    ttl: 60 * 60,
  }),
  cookie: { maxAge: 1000 * 60 * 60 },
}));

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  if (req.session.user.user_type !== 'admin') {
    return res.status(403).render('403');
  }
  next();
}

app.get('/', (req, res) => {
  res.render('index', { user: req.session.user || null });
});

app.get('/signup', (req, res) => {
  res.render('signup', { error: null });
});

app.post('/signupSubmit', async (req, res) => {
  const schema = Joi.object({
    name:     Joi.string().max(50).required(),
    email:    Joi.string().email().required(),
    password: Joi.string().min(6).max(100).required(),
  });

  const { error, value } = schema.validate(req.body, { abortEarly: true });
  if (error) {
    return res.render('signup', { error: error.details[0].message });
  }

  const { name, email, password } = value;
  const existing = await db.collection('users').findOne({ email });
  if (existing) {
    return res.render('signup', { error: 'An account with that email already exists.' });
  }

  const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);
  await db.collection('users').insertOne({ name, email, password: hashedPassword, user_type: 'user' });

  req.session.user = { name, email, user_type: 'user' };
  res.redirect('/members');
});

app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

app.post('/loginSubmit', async (req, res) => {
  const schema = Joi.object({
    email:    Joi.string().email().required(),
    password: Joi.string().max(100).required(),
  });

  const { error, value } = schema.validate(req.body, { abortEarly: true });
  if (error) {
    return res.render('login', { error: 'Invalid email or password.' });
  }

  const { email, password } = value;
  const user = await db.collection('users').findOne({ email });

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.render('login', { error: 'Invalid email/password combination.' });
  }

  req.session.user = { name: user.name, email: user.email, user_type: user.user_type };
  res.redirect('/members');
});

app.get('/members', requireLogin, (req, res) => {
  const images = ['fluffy.gif', 'Postman.png', 'socks.gif'];
  res.render('members', { user: req.session.user, images });
});

app.get('/admin', requireAdmin, async (req, res) => {
  const users = await db.collection('users').find({}).toArray();
  res.render('admin', { user: req.session.user, users });
});

app.get('/admin/promote/:email', requireAdmin, async (req, res) => {
  const schema = Joi.object({ email: Joi.string().email().required() });
  const { error, value } = schema.validate({ email: req.params.email });
  if (error) return res.redirect('/admin');

  await db.collection('users').updateOne({ email: value.email }, { $set: { user_type: 'admin' } });
  if (req.session.user.email === value.email) req.session.user.user_type = 'admin';
  res.redirect('/admin');
});

app.get('/admin/demote/:email', requireAdmin, async (req, res) => {
  const schema = Joi.object({ email: Joi.string().email().required() });
  const { error, value } = schema.validate({ email: req.params.email });
  if (error) return res.redirect('/admin');

  await db.collection('users').updateOne({ email: value.email }, { $set: { user_type: 'user' } });
  if (req.session.user.email === value.email) req.session.user.user_type = 'user';
  res.redirect('/admin');
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

app.use((req, res) => {
  res.status(404).render('404');
});

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));