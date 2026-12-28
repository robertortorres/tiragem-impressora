"""Login page: redirects, return path, expired forms."""
import os
import re
import tempfile
import unittest
from pathlib import Path

_dir = tempfile.TemporaryDirectory()
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + str(Path(_dir.name) / 'app.db'))
os.environ.setdefault('SESSION_SECRET', 'integration-test-secret')
os.environ.setdefault('ADMIN_PASSWORD', 'admin-password-for-tests')
os.environ.setdefault('VIEWER_PASSWORD', 'viewer-password-for-tests')
from fastapi.testclient import TestClient
from app.main import app, safe_next

HTML = {'accept': 'text/html,application/xhtml+xml,*/*;q=0.8'}


class LoginPage(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app, headers=HTML, follow_redirects=False)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def enter(self, url='/login', password='admin-password-for-tests', token=None):
        html = self.client.get(url).text
        field = lambda name: re.search(rf'name="{name}" value="([^"]*)', html).group(1).replace('&amp;', '&')
        return self.client.post('/login', data={'username': 'admin', 'password': password, 'next': field('next'),
                                                'token': token or field('token')})

    def test_browser_without_session_goes_to_login(self):
        r = self.client.get('/')
        self.assertEqual((r.status_code, r.headers['location']), (303, '/login'))
        self.assertIn('type="password"', self.client.get('/login').text)

    def test_returns_to_requested_page(self):
        url = '/?start=2026-09-01&end=2026-09-30'
        r = self.enter(self.client.get(url).headers['location'])
        self.assertEqual((r.status_code, r.headers['location']), (303, url))
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_script_still_gets_401(self):
        self.assertEqual(self.client.get('/', headers={'accept': 'application/json'}).status_code, 401)

    def test_post_without_session_goes_to_login(self):
        r = self.client.post('/collect', data={'token': 'x'})
        self.assertEqual((r.status_code, r.headers['location']), (303, '/login'))

    def test_errors_stay_on_login_page(self):
        for kwargs, message in (({'password': 'errada'}, 'Usuário ou senha incorretos'), ({'token': 'velho'}, 'A página expirou')):
            r = self.enter(**kwargs)
            self.assertIn(message, r.text)
            self.assertIn('value="admin"', r.text)
            self.assertEqual(self.client.get('/').status_code, 303)

    def test_logout(self):
        self.enter()
        token = re.search(r'name="token" value="([^"]+)', self.client.get('/').text).group(1)
        self.assertEqual(self.client.post('/logout', data={'token': 'errado'}).status_code, 403)
        for _ in range(2):  # the second click happens with no session
            self.assertEqual(self.client.post('/logout', data={'token': token}).headers['location'], '/login')
        self.assertEqual(self.client.get('/').headers['location'], '/login')

    def test_next_never_leaves_the_app(self):
        for bad in ('https://evil.test', '//evil.test', '/\\evil.test', '/\t/evil.test', '', '/login?next=/', '/logout'):
            self.assertEqual(safe_next(bad), '/', bad)
        self.assertEqual(safe_next('/printers'), '/printers')
