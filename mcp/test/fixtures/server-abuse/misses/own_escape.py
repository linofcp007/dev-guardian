"""A project's own `escape` is trusted by its name: nothing fires."""

from flask import Flask, request

from .text import escape

app = Flask(__name__)


@app.route('/hello')
def hello():
    return '<p>{}</p>'.format(escape(request.args['name']))
