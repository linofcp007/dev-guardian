// Correct code an independent review of the pack found accused; nothing fires.
const { z } = require('zod');
const { Account, Order, Profile, User } = require('./models');

const Strict = z.object({ name: z.string() }).strict();

app.post('/users', (req, res) => {
  req.body = Strict.parse(req.body);
  return User.create(req.body).then((user) => res.json(user));
});

app.post('/users-async', async (req, res) => {
  req.body = await Strict.parseAsync(req.body);
  res.json(await User.create(req.body));
});

app.post('/users-checked', validate(Strict), async (req, res) => {
  res.json(await User.create(req.body));
});

app.post('/profile', requireAuth, async (req, res) => {
  await Profile.update(req.body, { where: { userId: req.user.id }, fields: ['name', 'bio'] });
  res.end();
});

app.post('/members', async (req, res) => {
  res.json(await User.create({ ...req.body, role: 'member' }));
});

app.post('/customers', async (req, res) => {
  res.json(await Account.create({ ...req.body, isAdmin: false }));
});

app.put('/a/:id', requireAdmin, async (req, res) => { await User.findByIdAndUpdate(req.params.id, req.body); res.end(); });
app.put('/b/:id', isAdmin, (req, res) => { User.update(req.body); res.end(); });
app.put('/c/:id', ensureAdmin, (req, res) => { User.update(req.body); res.end(); });
app.put('/d/:id', checkAdmin, (req, res) => { User.update(req.body); res.end(); });
app.put('/e/:id', verifyAdmin, (req, res) => { User.update(req.body); res.end(); });
app.put('/f/:id', adminOnly, (req, res) => { User.update(req.body); res.end(); });
app.put('/g/:id', adminAuth, (req, res) => { User.update(req.body); res.end(); });

app.get('/orders/:id', requireLogin, orderOwner, async (req, res) => {
  res.json(await Order.findById(req.params.id));
});

app.get('/signin', (req, res) => res.render('signin', { username: req.cookies.username }));

// The label, the type and the placeholder of a field are not an account.
const names = { name: 'Name', email: 'E-mail', password: 'Password' };
const types = { username: 'text', password: 'password' };
const es = { email: 'Correo', password: 'default' };
const complaints = { email: 'Required', password: 'Password!' };
const autocomplete = { login: 'username', password: 'password' };
const icons = { name: 'person', password: 'secret' };
