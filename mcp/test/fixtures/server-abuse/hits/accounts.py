"""An account with a password from the top of every list, in each spelling."""

from fastapi import Depends, Form

SEEDS = [
    {'username': 'ana', 'password': 'password123'},  # BUG: server-seeded-weak-password-py
    {'email': 'ana@example.com', 'password': 'changeme'},  # BUG: server-seeded-weak-password-py
    {'login': 'ana', 'password': 'admin'},  # BUG: server-seeded-weak-password-py
    {'name': 'ana', 'password': '123456'},  # BUG: server-seeded-weak-password-py
    # A word that is also a label counts beside the name of an account, or an e-mail.
    {'username': 'admin', 'password': 'password'},  # BUG: server-seeded-weak-password-py
    {'email': 'ana@example.com', 'password': 'secret'},  # BUG: server-seeded-weak-password-py
    {'login': 'root', 'password': 'default'},  # BUG: server-seeded-weak-password-py
    {'name': 'demo', 'password': 'pass'},  # BUG: server-seeded-weak-password-py
]


def member(email):
    return {'email': email, 'password': 'changeme'}  # BUG: server-seeded-weak-password-py -- whoever it is for


@app.post('/profile/{user_id}')
async def update_profile(request, user_id, is_admin=Form(0), db=Depends(get_db)):
    if user_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    user = db.get(user_id)
    user.is_admin = is_admin  # BUG: server-client-set-privilege -- a parameter named admin guards nothing
    db.commit()


@app.post('/session')
def start():
    session['user_id'] = int(request.form['user_id'])  # BUG: server-session-identity-from-request -- a number is still the client's
    return 'ok'
