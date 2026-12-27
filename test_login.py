import sys
sys.path.insert(0, '.')
from fastapi.security import OAuth2PasswordRequestForm
from fastapi import Request

# Simulate what happens during login
form_data = OAuth2PasswordRequestForm(username='admin', password='honeytrap-admin')
print('form_data.username:', form_data.username)
print('form_data.password:', form_data.password)
print('form_data.password type:', type(form_data.password))

from backend.config import DEMO_USERS
demo_user = DEMO_USERS.get(form_data.username)
print('demo_user:', demo_user)

if demo_user and form_data.password == demo_user["password"]:
    print('DEMO USER LOGIN SUCCESS')
else:
    print('DEMO USER LOGIN FAILED')