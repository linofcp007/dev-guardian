"""server-abuse in Django views -- every `# BUG` line fires that rule exactly once."""

from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.template import Template, engines

from .models import Account, Document, Message, Ticket


def greet(request):
    template = engines['django'].from_string('<h1>' + request.GET.get('name') + '</h1>')  # BUG: server-ssti-built-template-py -- django engine
    return HttpResponse(template.render({}, request))


def note(request):
    return HttpResponse(Template('Hi %s' % request.GET['n']).render(None))  # BUG: server-ssti-built-template-py -- percent


def document(request, doc_id):
    found = get_object_or_404(Document, pk=doc_id)  # BUG: server-record-by-request-id-py -- get_object_or_404
    return HttpResponse(found.body)


def message(request, message_id):
    found = Message.objects.get(id=message_id)  # BUG: server-record-by-request-id-py -- objects.get
    return HttpResponse(found.text)


def whoami(request):
    return HttpResponse(request.COOKIES.get('username'))  # BUG: server-identity-from-cookie-py -- django cookie


def by_slug(request, account_id):
    return HttpResponse(get_object_or_404(Account, id=account_id).name)  # BUG: server-record-by-request-id-py -- get_object_or_404, id


def by_pk(request, ticket_id):
    return HttpResponse(Ticket.objects.get(pk=ticket_id).text)  # BUG: server-record-by-request-id-py -- objects.get, pk


def role(request):
    return HttpResponse(request.COOKIES['role'])  # BUG: server-identity-from-cookie-py -- django cookie, subscript


def sign_in(request):
    found = Account.objects.filter(name=request.POST['name'], password=request.POST['password'])  # BUG: server-plaintext-login-lookup-py -- filter
    request.session['user_id'] = request.POST['user_id']  # BUG: server-session-identity-from-request -- django session
    return HttpResponse(found.count())


def sign_in_one(request):
    return HttpResponse(Account.objects.get(password=request.POST['password']).name)  # BUG: server-plaintext-login-lookup-py -- get
