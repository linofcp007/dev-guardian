"""Correct code an independent review of the pack found accused; nothing fires."""

import os
import uuid

from django.contrib.auth.decorators import permission_required, user_passes_test
from django.shortcuts import get_object_or_404, render
from fastapi import Depends, FastAPI, Form
from flask import Flask, abort, render_template, request, session
from flask_login import current_user

from .guards import require_admin, requires_role
from .models import Order, User, Wallet, charge, find_user, sign_in

app = Flask(__name__)
api = FastAPI()

# The label, the type and the placeholder of a field are not an account.
LABELS = {'name': 'Name', 'email': 'E-mail', 'password': 'Password'}
TYPES = {'username': 'text', 'password': 'password'}
SCHEMA = {'email': 'string', 'password': 'secret'}
AUTOCOMPLETE = {'login': 'username', 'password': 'password'}


# The password of the first account comes from who installs it.
FIRST = {'username': 'admin', 'password': os.environ['ADMIN_PASSWORD']}


def forms():
    return [UserForm(password='password'), AdminInput(password='secret'), AccountSchema(password='user')]


@app.post('/login')
def login():
    user = find_user(request.form['email'])
    if user is None:
        abort(401)
    session['user_id'] = user.id
    return 'ok'


@app.post('/login-service')
def login_service():
    session['user_id'] = sign_in(request.form['email'], request.form['password'])
    return 'ok'


@app.post('/users/<int:user_id>/role')
@requires_role('admin')
def set_role(user_id):
    user = User.query.get_or_404(user_id)
    user.role = request.form['role']
    return 'ok'


@app.post('/users/<int:user_id>/admin')
def set_admin(user_id):
    if not current_user.is_admin:
        abort(403)
    user = load(user_id)
    user.is_admin = request.form.get('is_admin')
    return 'ok'


@app.post('/users/<int:user_id>/staff')
def set_staff(user_id):
    if not current_user.has_role('admin'):
        return redirect('/')
    user = load(user_id)
    user.is_staff = request.form.get('is_staff')
    return 'ok'


@api.put('/users/{user_id}/role')
def api_role(user_id, role=Form(...), admin=Depends(require_admin), db=Depends(get_db)):
    user = db.get(user_id)
    user.role = role
    db.commit()


@api.post('/wallet')
def top_up(token=Form(...), db=Depends(get_db)):
    wallet = db.mine(Wallet)
    wallet.balance = charge(token)
    db.commit()


@permission_required('accounts.change_user')
def grant(request, pk):
    user = get_object_or_404(User, pk=pk)
    user.is_staff = request.POST.get('is_staff')
    user.save()


@user_passes_test(lambda u: u.level > 8)
def promote(request, pk):
    user = get_object_or_404(User, pk=pk)
    user.is_superuser = request.POST.get('is_superuser')
    user.save()


@staff_only
def make_staff(request, pk):
    user = get_object_or_404(User, pk=pk)
    user.is_staff = request.POST.get('is_staff')
    user.save()


@permission_required('shop.view_order')
def order_page(request, pk):
    return render(request, 'order.html', {'order': get_object_or_404(Order, pk=pk)})


@user_passes_test(lambda u: u.level > 8)
def invoice_page(request, pk):
    return render(request, 'order.html', {'order': get_object_or_404(Order, pk=pk)})


@app.get('/orders/<int:order_id>')
@requires_role('support')
def read_order(order_id):
    return Order.query.get_or_404(order_id).to_dict()


@app.post('/upload')
def upload():
    sent = request.files['file']
    parts = sent.filename.rsplit('.', 1)
    if parts[-1] not in ALLOWED:
        abort(400)
    sent.save(os.path.join('/data', f'{uuid.uuid4()}.{parts[-1]}'))
    ending = sent.filename.rpartition('.')[2]
    sent.save(os.path.join('/data', f'{uuid.uuid4()}.{ending}'))
    return 'ok'


@app.get('/signin')
def signin():
    return render_template('signin.html', username=request.cookies.get('username', ''))


def django_signin(request):
    return render(request, 'signin.html', {'username': request.COOKIES.get('username', '')})


# The check is in the body: the owner compared, or a refusal.
@app.get('/invoices/<int:invoice_id>')
def read_invoice(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)
    if invoice.owner_id != current_user.id:
        abort(404)
    return invoice.to_dict()


def booking_page(request, pk):
    booking = get_object_or_404(Booking, pk=pk)
    if not request.user.has_perm('shop.view_booking', booking):
        raise PermissionDenied
    return render(request, 'booking.html', {'booking': booking})
