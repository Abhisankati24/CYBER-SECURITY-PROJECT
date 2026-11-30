import os
import sys
import time
import tempfile
import unittest

# Ensure parent project directory is importable
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import pyotp
from app import create_app
from database import get_db_connection
from security_utils import verify_totp_with_replay_protection

class TwoFactorSecurityTestSuite(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.app = create_app({
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "DATABASE_PATH": self.db_path,
            "RATELIMIT_ENABLED": False
        })
        self.client = self.app.test_client()

    def tearDown(self):
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def _register_default_user(self):
        return self.client.post("/register", data={
            "full_name": "Aarav Sharma",
            "email": "aarav@cyberguard.edu",
            "password": "StrongPassword@2026",
            "confirm_password": "StrongPassword@2026"
        }, follow_redirects=True)

    def test_01_user_registration_and_bcrypt_hash(self):
        res = self._register_default_user()
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Registration successful", res.data)

        conn = get_db_connection(self.db_path)
        user = conn.execute("SELECT * FROM users WHERE email = ?", ("aarav@cyberguard.edu",)).fetchone()
        conn.close()
        self.assertIsNotNone(user)
        self.assertNotEqual(user["password_hash"], "StrongPassword@2026")
        self.assertTrue(user["password_hash"].startswith("$2b$"))

    def test_02_successful_login_without_2fa(self):
        self._register_default_user()
        res = self.client.post("/login", data={
            "email": "aarav@cyberguard.edu",
            "password": "StrongPassword@2026"
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Security Control Dashboard", res.data)
        self.assertIn(b"2FA Protection: DISABLED", res.data)

    def test_03_incorrect_password_rejected(self):
        self._register_default_user()
        res = self.client.post("/login", data={
            "email": "aarav@cyberguard.edu",
            "password": "WrongPassword@999"
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 401)
        self.assertIn(b"Invalid email or password", res.data)

    def test_04_enable_2fa_and_qr_generation(self):
        self._register_default_user()
        self.client.post("/login", data={
            "email": "aarav@cyberguard.edu",
            "password": "StrongPassword@2026"
        }, follow_redirects=True)

        setup_page = self.client.get("/setup-2fa")
        self.assertEqual(setup_page.status_code, 200)
        self.assertIn(b"data:image/png;base64,", setup_page.data)

        with self.client.session_transaction() as sess:
            secret = sess.get("setup_totp_secret")
        self.assertIsNotNone(secret)

        valid_otp = pyotp.TOTP(secret).now()
        activate_res = self.client.post("/setup-2fa", data={"otp_code": valid_otp}, follow_redirects=True)
        self.assertEqual(activate_res.status_code, 200)
        self.assertIn(b"2FA Protection: ACTIVE", activate_res.data)

    def test_05_login_with_2fa_and_correct_otp(self):
        self._register_default_user()
        self.client.post("/login", data={"email": "aarav@cyberguard.edu", "password": "StrongPassword@2026"})
        self.client.get("/setup-2fa")
        with self.client.session_transaction() as sess:
            secret = sess["setup_totp_secret"]
        # Activate using a simulated earlier timestamp so current timestamp is fresh
        past_time = time.time() - 60
        past_otp = pyotp.TOTP(secret).at(past_time)
        conn = get_db_connection(self.db_path)
        conn.execute(
            "UPDATE users SET totp_secret = ?, is_2fa_enabled = 1, last_used_totp_step = ? WHERE email = ?",
            (secret, int(past_time // 30), "aarav@cyberguard.edu")
        )
        conn.commit()
        conn.close()
        self.client.post("/logout")

        # Now login with password -> redirected to /verify-2fa
        login_res = self.client.post("/login", data={
            "email": "aarav@cyberguard.edu",
            "password": "StrongPassword@2026"
        }, follow_redirects=True)
        self.assertIn(b"2FA Security Check", login_res.data)

        current_otp = pyotp.TOTP(secret).now()
        otp_res = self.client.post("/verify-2fa", data={"otp_code": current_otp}, follow_redirects=True)
        self.assertEqual(otp_res.status_code, 200)
        self.assertIn(b"Password + TOTP 2FA", otp_res.data)

    def test_06_incorrect_otp_rejected(self):
        self._register_default_user()
        secret = pyotp.random_base32()
        conn = get_db_connection(self.db_path)
        conn.execute(
            "UPDATE users SET totp_secret = ?, is_2fa_enabled = 1 WHERE email = ?",
            (secret, "aarav@cyberguard.edu")
        )
        conn.commit()
        conn.close()

        self.client.post("/login", data={"email": "aarav@cyberguard.edu", "password": "StrongPassword@2026"})
        res = self.client.post("/verify-2fa", data={"otp_code": "000000"}, follow_redirects=True)
        self.assertEqual(res.status_code, 401)
        self.assertIn(b"Invalid or expired 6-digit authentication code", res.data)

    def test_07_expired_otp_rejected(self):
        secret = pyotp.random_base32()
        now = time.time()
        expired_otp = pyotp.TOTP(secret).at(now - 60)  # 60 seconds old (2 windows ago)
        is_valid, _, reason = verify_totp_with_replay_protection(secret, expired_otp, None, current_timestamp=now)
        self.assertFalse(is_valid)
        self.assertIn("Invalid or expired", reason)

    def test_08_replayed_otp_rejected(self):
        secret = pyotp.random_base32()
        now = time.time()
        otp = pyotp.TOTP(secret).at(now)
        ok1, step1, _ = verify_totp_with_replay_protection(secret, otp, None, current_timestamp=now)
        self.assertTrue(ok1)
        # Replay exact same OTP within the same 30-second step
        ok2, _, reason2 = verify_totp_with_replay_protection(secret, otp, step1, current_timestamp=now)
        self.assertFalse(ok2)
        self.assertIn("Replay detected", reason2)

    def test_09_disable_2fa_requires_password(self):
        self._register_default_user()
        secret = pyotp.random_base32()
        conn = get_db_connection(self.db_path)
        conn.execute("UPDATE users SET totp_secret = ?, is_2fa_enabled = 1 WHERE email = ?", (secret, "aarav@cyberguard.edu"))
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["user_id"] = 1
            sess["authenticated"] = True

        # Wrong password fails
        bad_res = self.client.post("/disable-2fa", data={"confirm_password": "WrongPassword!"}, follow_redirects=True)
        self.assertIn(b"Incorrect password. 2FA remains enabled", bad_res.data)

        # Correct password succeeds
        good_res = self.client.post("/disable-2fa", data={"confirm_password": "StrongPassword@2026"}, follow_redirects=True)
        self.assertIn(b"2FA Protection: DISABLED", good_res.data)

    def test_10_logout_destroys_session(self):
        self._register_default_user()
        self.client.post("/login", data={"email": "aarav@cyberguard.edu", "password": "StrongPassword@2026"})
        logout_res = self.client.post("/logout", follow_redirects=True)
        self.assertIn(b"securely logged out", logout_res.data)
        dash_res = self.client.get("/dashboard", follow_redirects=True)
        self.assertIn(b"Unauthorized access blocked", dash_res.data)

    def test_11_unauthorized_dashboard_access_blocked(self):
        res = self.client.get("/dashboard", follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Unauthorized access blocked", res.data)

    def test_12_repeated_failed_login_account_lockout(self):
        self._register_default_user()
        for _ in range(4):
            r = self.client.post("/login", data={"email": "aarav@cyberguard.edu", "password": "BadPassword@1"})
            self.assertEqual(r.status_code, 401)
        # 5th failed attempt triggers lockout (HTTP 423)
        r5 = self.client.post("/login", data={"email": "aarav@cyberguard.edu", "password": "BadPassword@1"})
        self.assertEqual(r5.status_code, 423)
        self.assertIn(b"locked for 5 minutes", r5.data)

if __name__ == "__main__":
    unittest.main(verbosity=2)
