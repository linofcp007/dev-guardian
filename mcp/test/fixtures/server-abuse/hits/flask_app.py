"""server-abuse in a Flask app -- every `# BUG` line fires that rule exactly once."""

from flask import Flask, redirect, render_template_string, request, session
from jinja2 import Environment, Template

from .models import Invoice, Note, Order, Ticket, User, accounts, db

app = Flask(__name__)
PAGE_HTML = '<html><body class="{0}">{1}</body></html>'


def seed():
    db.session.add(User(username='demo', password='demo'))  # BUG: server-seeded-weak-password-py -- keyword arguments
    rows = [{'username': 'ops', 'password': 'changeme'}]  # BUG: server-seeded-weak-password-py -- a dict
    return rows


def seed_django(User):
    User.objects.create_superuser('root', 'root@example.org', 'admin123')  # BUG: server-seeded-weak-password-py -- superuser
    User.objects.create_user('ana', 'ana@example.org', 'Passw0rd!')  # BUG: server-seeded-weak-password-py -- create_user


@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    user = User.query.filter_by(username=username, password=password).first()  # BUG: server-plaintext-login-lookup-py -- form
    if user is None:
        return redirect('/login')
    session['user_id'] = request.form['user_id']  # BUG: server-session-identity-from-request -- the id of the form
    return redirect('/')


@app.route('/switch')
def switch():
    session['role'] = request.args.get('role')  # BUG: server-session-identity-from-request -- the role of the URL
    return redirect('/')


@app.route('/orders/<int:order_id>')
def order(order_id):
    # There is no owner check here (a comment naming one does not count).
    if not session.get('user_id'):
        return redirect('/login')
    found = Order.query.get(order_id)  # BUG: server-record-by-request-id-py -- signed in is not the owner
    return {'total': found.total}


@app.route('/me')
def me():
    uid = request.cookies.get('user_id')  # BUG: server-identity-from-cookie-py -- get
    role = request.cookies['role']  # BUG: server-identity-from-cookie-py -- subscript
    return {'uid': uid, 'role': role}


@app.route('/profile', methods=['POST'])
def profile():
    user = User.query.get(session['user_id'])
    user.is_admin = request.form.get('is_admin')  # BUG: server-client-set-privilege -- form field
    db.session.commit()
    return redirect('/me')


@app.route('/hello')
def hello():
    name = request.args.get('name', '')
    name = name.replace('<script>', '')
    return PAGE_HTML.format('card', name)  # BUG: server-xss-format-py -- a blocklist is no escape


@app.route('/card')
def card():
    text = 'Hi ' + request.args['name']
    return render_template_string('<p>' + text + '</p>')  # BUG: server-ssti-built-template-py -- concatenation


@app.route('/mail')
def mail():
    who = request.args['who']
    return Environment().from_string(f'Dear {who}').render()  # BUG: server-ssti-built-template-py -- f-string


@app.route('/letter')
def letter():
    base = open('letter.html').read()
    return Environment().from_string(base.replace('NAME', session['name'])).render()  # BUG: server-ssti-built-template-py -- replace


@app.route('/upload', methods=['POST'])
def upload():
    sent = request.files['file']
    sent.save('/srv/uploads/' + sent.filename)  # BUG: server-upload-client-name-py -- save
    return 'ok'


def seed_rows():
    return [
        {'email': 'ops@example.org', 'password': 'letmein'},  # BUG: server-seeded-weak-password-py -- email
        {'login': 'ops', 'password': 'welcome1'},  # BUG: server-seeded-weak-password-py -- login
        {'name': 'Ops', 'password': 'qwerty'},  # BUG: server-seeded-weak-password-py -- name
    ]


@app.route('/login-mongo', methods=['POST'])
def login_mongo():
    found = accounts.find_one({'name': request.form['name'], 'password': request.form['password']})  # BUG: server-plaintext-login-lookup-py -- find_one
    return {'ok': found is not None}


@app.route('/invoices/<int:invoice_id>')
def invoice(invoice_id: int):
    return {'total': Invoice.query.get_or_404(invoice_id).total}  # BUG: server-record-by-request-id-py -- a typed parameter, get_or_404


@app.route('/tickets/<int:ticket_id>')
def ticket(ticket_id):
    return {'text': db.session.get(Ticket, ticket_id).text}  # BUG: server-record-by-request-id-py -- session.get


@app.route('/notes/<int:note_id>')
def note(note_id):
    return {'text': Note.query.filter_by(id=note_id).first().text}  # BUG: server-record-by-request-id-py -- filter_by


@app.route('/sign')
def sign():
    first = Template('Hi ' + request.args['name']).render()  # BUG: server-ssti-built-template-py -- jinja2.Template
    return first + Environment().from_string('Hi {}'.format(request.args['name'])).render()  # BUG: server-ssti-built-template-py -- format


@app.route('/tags')
def tags():
    if request.method == 'POST':
        return PAGE_HTML.format('a', request.form['tag'])  # BUG: server-xss-format-py -- form
    if 'tag' in request.values:
        return PAGE_HTML.format('b', request.values['tag'])  # BUG: server-xss-format-py -- values
    return '<b>{}</b>'.format(request.cookies['tag'])  # BUG: server-xss-format-py -- cookie, a literal tag
