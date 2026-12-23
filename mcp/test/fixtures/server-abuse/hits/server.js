// server-abuse in an Express app -- every `// BUG` line fires that rule exactly once.
const express = require('express');
const multer = require('multer');
const { User, Order, Account, Invoice, Ticket, prisma } = require('./models');

const app = express();

const disk = multer.diskStorage({
  destination: '/srv/uploads',
  filename: (req, file, cb) => {
    cb(null, Date.now() + '-' + file.originalname); // BUG: server-upload-client-name-js -- multer
  },
});

async function seed() {
  await User.create({ username: 'admin', password: 'admin' }); // BUG: server-seeded-weak-password-js -- create
}

app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = await User.findOne({ username, password: password }); // BUG: server-plaintext-login-lookup-js -- mongoose
  res.json({ id: user.id });
});

app.post('/login-sql', async (req, res) => {
  const user = await User.findOne({ where: { email: req.body.email, password: req.body.password } }); // BUG: server-plaintext-login-lookup-js -- sequelize
  res.json({ id: user.id });
});

app.post('/register', async (req, res) => {
  res.json(await User.create(req.body)); // BUG: server-mass-assignment-js -- create
});

app.put('/account', async (req, res) => {
  const account = await Account.findById(req.session.accountId);
  Object.assign(account, req.body); // BUG: server-mass-assignment-js -- Object.assign
  await account.save();
  res.sendStatus(204);
});

app.get('/orders/:id', async (req, res) => {
  // TODO: compare the owner
  res.json(await Order.findById(req.params.id)); // BUG: server-record-by-request-id-js -- mongoose
});

app.get('/orders-sql/:id', async (req, res) => {
  res.json(await Order.findByPk(req.params.id)); // BUG: server-record-by-request-id-js -- sequelize
});

app.get('/me', (req, res) => {
  res.json({ admin: req.cookies.isAdmin === 'true' }); // BUG: server-identity-from-cookie-js -- property
});

app.post('/photo', (req, res) => {
  const photo = req.files.photo;
  photo.mv('/srv/photos/' + photo.name, () => res.sendStatus(204)); // BUG: server-upload-client-name-js -- express-fileupload
});


const rows = [
  { email: 'ops@example.org', password: 'letmein' }, // BUG: server-seeded-weak-password-js -- email
  { login: 'ops', password: 'welcome1' }, // BUG: server-seeded-weak-password-js -- login
  { name: 'Ops', password: 'qwerty' }, // BUG: server-seeded-weak-password-js -- name
];

app.post('/login-prisma', async (req, res) => {
  const user = await prisma.user.findFirst({ where: { password: req.body.password } }); // BUG: server-plaintext-login-lookup-js -- prisma
  res.json({ id: user.id });
});

app.get('/role', (req, res) => {
  res.json({ role: req.cookies['role'] }); // BUG: server-identity-from-cookie-js -- subscript
});

app.post('/users', async (req, res) => {
  const user = new User(req.body); // BUG: server-mass-assignment-js -- constructor
  await User.update(req.body, { where: { id: req.session.id } }); // BUG: server-mass-assignment-js -- sequelize update
  await User.findByIdAndUpdate(req.session.id, req.body); // BUG: server-mass-assignment-js -- findByIdAndUpdate
  await User.findOneAndUpdate({ _id: req.session.id }, req.body); // BUG: server-mass-assignment-js -- findOneAndUpdate
  await prisma.user.create({ data: req.body }); // BUG: server-mass-assignment-js -- prisma create
  await prisma.user.update({ where: { id: 1 }, data: req.body }); // BUG: server-mass-assignment-js -- prisma update
  await User.create({ active: true, ...req.body }); // BUG: server-mass-assignment-js -- spread
  res.json(user);
});

app.put('/tickets/:id', async (req, res) => {
  res.json(await Ticket.findByIdAndUpdate(req.params.id, { text: req.body.text })); // BUG: server-record-by-request-id-js -- update
});

app.delete('/tickets/:id', async (req, res) => {
  res.json(await Ticket.findByIdAndDelete(req.params.id)); // BUG: server-record-by-request-id-js -- delete
});

app.get('/invoices/:id', async (req, res) => {
  res.json(await Invoice.findOne({ _id: req.params.id })); // BUG: server-record-by-request-id-js -- findOne
});

app.get('/receipts/:id', async (req, res) => {
  res.json(await prisma.receipt.findUnique({ where: { id: req.params.id } })); // BUG: server-record-by-request-id-js -- prisma
});

module.exports = { app, disk, seed, rows };
