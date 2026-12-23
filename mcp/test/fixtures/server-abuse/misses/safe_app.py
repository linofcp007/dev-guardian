"""The safe shape of every Python rule of server-abuse: nothing fires."""

import html
import os
import urllib.parse
import uuid

import bleach
import markupsafe
from flask import Flask, abort, redirect, render_template, render_template_string, request, session
from flask_login import current_user, login_required
from jinja2 import Environment
from lxml import etree
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from .guards import admin_required
from .models import Order, Product, User, db

app = Flask(__name__)
PAGE_HTML = '<html><body>{0}</body></html>'


def seed():
    # The password comes from outside, or is generated; a hash is no password.
    db.session.add(User(username='admin', password=os.environ['ADMIN_PASSWORD']))
    db.session.add(User(username='ana', password=generate_password_hash(os.urandom(16).hex())))
    # A weak word that is not a password of an account.
    connect(host='db', password='x7#kQ9!mZpL2')
    Field(label='password', password='password')


@app.route('/login', methods=['POST'])
def login():
    user = User.query.filter_by(username=request.form['username']).first()
    if user is None or not check_password_hash(user.password, request.form['password']):
        return redirect('/login')
    session['user_id'] = user.id
    session['username'] = request.form['username']
    session['lang'] = request.form['lang']
    return redirect('/')


@app.route('/login-hash', methods=['POST'])
def login_hash():
    digest = hash_password(request.form['password'])
    return str(User.query.filter_by(username='ana', password=digest).first())


@app.route('/orders/<int:order_id>')
@login_required
def order(order_id):
    found = Order.query.get(order_id)
    if found.user_id != current_user.id:
        abort(404)
    return render_template('order.html', order=found)


@app.route('/orders2/<int:order_id>')
def order_in_query(order_id):
    owned = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    return render_template('order.html', order=owned)


@app.route('/products/<int:product_id>')
def product(product_id):
    # Public by design: a catalogue has no owner.
    return render_template('product.html', product=Product.query.get(product_id))


@app.route('/profile', methods=['POST'])
def profile():
    user = User.query.get(session['user_id'])
    user.name = request.form['name']
    user.is_admin = False
    return redirect('/me')


@app.route('/users/<int:user_id>/role', methods=['POST'])
@admin_required
def set_role(user_id):
    user = load(user_id)
    user.role = request.form['role']
    return redirect('/users')


@app.route('/prefs')
def prefs():
    return {'theme': request.cookies.get('theme'), 'session': request.cookies.get('session')}


@app.route('/hello')
def hello():
    name = escape(request.args.get('name', ''))
    return PAGE_HTML.format(name)


@app.route('/count')
def count():
    return PAGE_HTML.format(int(request.args['n']))


@app.route('/card')
def card():
    return render_template_string('<p>{{ name }}</p>', name=request.args['name'])


@app.route('/upload', methods=['POST'])
def upload():
    sent = request.files['file']
    sent.save(os.path.join('/srv/uploads', secure_filename(sent.filename)))
    sent.save('/srv/uploads/' + uuid.uuid4().hex)
    return sent.filename


def parse(body):
    return etree.fromstring(body, etree.XMLParser(resolve_entities=False, no_network=True))


def parse_dtd(body):
    return etree.fromstring(body, etree.XMLParser(load_dtd=True, resolve_entities=False))


@app.route('/escaped')
def escaped():
    if request.args['kind'] == 'a':
        return PAGE_HTML.format(markupsafe.escape(request.args['name']))
    if request.args['kind'] == 'b':
        return PAGE_HTML.format(html.escape(request.args['name']))
    if request.args['kind'] == 'c':
        return PAGE_HTML.format(bleach.clean(request.args['name']))
    if request.args['kind'] == 'd':
        return PAGE_HTML.format(urllib.parse.quote(request.args['name']))
    return PAGE_HTML.format(float(request.args['price']))


@app.route('/ref')
def ref():
    # Not a page, and a page that this route does not return.
    save(PAGE_HTML.format(request.args['name']))
    return 'REF-{}'.format(request.args['n'])


def mail_body():
    # Not a route: the text of a mail, escaped where it is sent.
    return PAGE_HTML.format(request.args['name'])


def constant_template():
    return Environment().from_string('<p>{{ name }}' + '</p>').render(name='x')


def login_form():
    # The names of the fields, not an account.
    return {'name': _('Name'), 'password': 'password'}


@app.route('/read')
def read():
    sent = request.files['file']
    with open('/srv/reference/' + sent.filename, 'r') as known:
        return known.read()


@app.get('/preview')
def preview(role):
    # A page that shows how a role looks: nothing is changed by a GET.
    card = Card()
    card.role = role
    return card.html()
