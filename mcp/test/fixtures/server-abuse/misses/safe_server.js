// The safe shape of every Node rule of server-abuse: nothing fires.
const crypto = require('crypto');
const path = require('path');
const multer = require('multer');
const bcrypt = require('bcrypt');
const { User, Order, Product, Account, Event } = require('./models');

const disk = multer.diskStorage({
  filename: (req, file, cb) => {
    cb(null, crypto.randomUUID() + path.extname(file.originalname));
  },
});

async function seed() {
  await User.create({ username: 'admin', password: process.env.ADMIN_PASSWORD });
}

// A form's initial state and a translation are not accounts.
const labels = { name: t('name'), password: 'password' };

app.post('/login', async (req, res) => {
  const user = await User.findOne({ username: req.body.username });
  res.json({ ok: await bcrypt.compare(req.body.password, user.password) });
});

app.post('/legacy', async (req, res) => {
  const digest = sha256(req.body.password);
  res.json(await User.findOne({ name: req.body.name, password: digest }));
});

app.post('/register', async (req, res) => {
  res.json(await User.create({ name: req.body.name, email: req.body.email }));
});

app.post('/events', async (req, res) => {
  res.json(await Event.create(req.body));
});

app.get('/orders/:id', async (req, res) => {
  const order = await Order.findById(req.params.id);
  if (order.customer !== req.user.id) return res.sendStatus(404);
  res.json(order);
});

app.get('/products/:id', async (req, res) => {
  res.json(await Product.findById(req.params.id));
});

app.get('/prefs', (req, res) => {
  res.json({ theme: req.cookies.theme, user: req.signedCookies.userId });
});

// The name shown to the person who sent the file, not where it is kept.
function describe(req, file, cb) {
  cb(null, file.originalname);
}

// Not a route: a job that warms a cache.
cache.wrap('/orders/:id', async (req, res) => {
  res.json(await Order.findById(req.params.id));
});

module.exports = { disk, seed, labels, describe, Account };
