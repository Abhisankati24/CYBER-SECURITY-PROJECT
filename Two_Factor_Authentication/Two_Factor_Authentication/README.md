# CyberGuard 2FA — Two-Factor Authentication System

A complete, industry-style web application implementing **RFC 6238 Time-Based One-Time Password (TOTP)** Two-Factor Authentication with **Python, Flask, SQLite, HTML5, CSS3, and JavaScript**.

## Folder Structure
```text
Two_Factor_Authentication/
├── app.py                   # Main Flask backend server & security routes
├── config.py                # Application & session hardening configuration
├── database.py              # SQLite database schema & audit logging
├── security_utils.py        # bcrypt hashing, TOTP/QR generation, replay & lockout logic
├── requirements.txt         # Python dependencies
├── README.md                # Setup, execution & demonstration guide
├── templates/               # Jinja2 HTML5 templates
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── verify_2fa.html
│   ├── setup_2fa.html
│   └── dashboard.html
├── static/
│   ├── css/style.css        # Responsive dark-mode cybersecurity stylesheet
│   ├── js/main.js           # Password strength meter & 30s TOTP countdown timer
│   └── images/shield.svg    # Vector brand icon
├── tests/
│   └── test_security.py     # 12-case automated functional & security test suite
└── docs/
    └── DEMONSTRATION_GUIDE.md
```

## Windows 10/11 Setup & Execution (VS Code)
1. Open the `Two_Factor_Authentication` folder in **Visual Studio Code**.
2. Open the integrated terminal (`Ctrl + ~`) and create a virtual environment:
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
4. Initialize the SQLite database:
   ```powershell
   python database.py
   ```
5. Run the automated 12-case security test suite:
   ```powershell
   python tests\test_security.py
   ```
6. Start the web application:
   ```powershell
   python app.py
   ```
7. Open **`http://127.0.0.1:5000`** in your browser.
