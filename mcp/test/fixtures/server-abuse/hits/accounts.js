// An account with a password from the top of every list, in each spelling.
const seeds = [
  { username: 'ana', password: 'password123' }, // BUG: server-seeded-weak-password-js
  { email: 'ana@example.com', password: 'changeme' }, // BUG: server-seeded-weak-password-js
  { login: 'ana', password: 'admin' }, // BUG: server-seeded-weak-password-js
  { name: 'ana', password: '123456' }, // BUG: server-seeded-weak-password-js
  // A word that is also a label counts beside the name of an account, or an e-mail.
  { username: 'admin', password: 'password' }, // BUG: server-seeded-weak-password-js
  { email: 'ana@example.com', password: 'secret' }, // BUG: server-seeded-weak-password-js
  { login: 'root', password: 'default' }, // BUG: server-seeded-weak-password-js
  { name: 'demo', password: 'pass' }, // BUG: server-seeded-weak-password-js
];

const member = (email) => ({ email, name: email, password: 'changeme' }); // BUG: server-seeded-weak-password-js -- whoever it is for

app.get('/orders/:id', requireLogin, async (req, res) => {
  res.json(await Order.findById(req.params.id)); // BUG: server-record-by-request-id-js -- signed in, and anyone's order
});

app.put('/account', requireAuth, async (req, res) => {
  res.json(await Account.update(req.body)); // BUG: server-mass-assignment-js -- signed in, and still every field
});
