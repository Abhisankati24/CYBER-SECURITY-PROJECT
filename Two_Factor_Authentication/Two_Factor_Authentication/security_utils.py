import re
import io
import time
import base64
from datetime import datetime, timezone, timedelta
import bcrypt
import pyotp
import qrcode
from config import Config

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 5

def validate_registration_input(full_name, email, password, confirm_password):
    errors = []
    if not full_name or len(full_name.strip()) < 2 or len(full_name.strip()) > 80:
        errors.append("Full name must be between 2 and 80 characters.")
    if not email or not EMAIL_REGEX.match(email.strip()):
        errors.append("Please enter a valid email address.")
    if not password or len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    else:
        if not re.search(r"[A-Z]", password):
            errors.append("Password must include at least one uppercase letter.")
        if not re.search(r"[a-z]", password):
            errors.append("Password must include at least one lowercase letter.")
        if not re.search(r"[0-9]", password):
            errors.append("Password must include at least one number.")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=]", password):
            errors.append("Password must include at least one special character.")
    if password != confirm_password:
        errors.append("Password and Confirm Password do not match.")
    return errors

def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")

def verify_password(plain_password: str, password_hash: str) -> bool:
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False

def generate_totp_secret() -> str:
    return pyotp.random_base32()

def generate_totp_uri(secret: str, email: str) -> str:
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=email, issuer_name=Config.APP_ISSUER_NAME)

def generate_qr_base64(provisioning_uri: str) -> str:
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode("utf-8")
    return f"data:image/png;base64,{encoded}"

def verify_totp_with_replay_protection(secret: str, otp_code: str, last_used_step: int | None, current_timestamp: float | None = None):
    if not secret or not otp_code:
        return False, 0, "Missing secret or OTP code."
    cleaned = otp_code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False, 0, "OTP must be a valid 6-digit numeric code."

    now = current_timestamp if current_timestamp is not None else time.time()
    current_step = int(now // 30)

    if last_used_step is not None and current_step <= last_used_step:
        return False, current_step, "Replay detected: This OTP code has already been used. Wait for the next 30-second code."

    totp = pyotp.TOTP(secret)
    is_valid = totp.verify(cleaned, for_time=now, valid_window=0)
    if not is_valid:
        return False, current_step, "Invalid or expired 6-digit authentication code."

    return True, current_step, "OTP verified successfully."

def is_account_locked(locked_until_str: str | None):
    if not locked_until_str:
        return False, 0
    try:
        locked_until = datetime.strptime(locked_until_str, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if now < locked_until:
            remaining = int((locked_until - now).total_seconds())
            return True, max(remaining, 1)
    except Exception:
        return False, 0
    return False, 0

def calculate_lockout_timestamp():
    unlock_time = datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_MINUTES)
    return unlock_time.strftime("%Y-%m-%d %H:%M:%S UTC")
