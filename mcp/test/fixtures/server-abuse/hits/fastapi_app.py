"""server-abuse in a FastAPI app -- every `# BUG` line fires that rule exactly once."""

from fastapi import Depends, FastAPI, Form, UploadFile
from lxml import etree

from .db import get_db
from .models import Invoice

app = FastAPI()


@app.post('/profile/{profile_id}')
async def update(profile_id: int, name: str = Form(...), role: str = Form('user'), db=Depends(get_db)):
    profile = db.load(profile_id)
    profile.name = name
    profile.role = role  # BUG: server-client-set-privilege -- a handler parameter
    return {'ok': True}


@app.get('/invoices/{invoice_id}')
def invoice(invoice_id: int, db=Depends(get_db)):
    return db.query(Invoice).filter(Invoice.id == invoice_id).first()  # BUG: server-record-by-request-id-py -- SQLAlchemy filter


@app.post('/avatar')
async def avatar(file: UploadFile):
    path = f'/srv/avatars/{file.filename}'
    with open(path, 'wb') as out:  # BUG: server-upload-client-name-py -- open for writing
        out.write(await file.read())
    return {'ok': True}


def parse(body):
    parser = etree.XMLParser(resolve_entities=True)  # BUG: server-xxe-py -- resolve_entities
    return etree.fromstring(body, parser)


def parse_dtd(body):
    parser = etree.XMLParser(load_dtd=True)  # BUG: server-xxe-py -- load_dtd alone
    return etree.fromstring(body, parser)
