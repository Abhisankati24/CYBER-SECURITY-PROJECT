# Faculty Evaluation & Live Demonstration Script

1. **System Launch:** Run `python app.py` in VS Code terminal and open `http://127.0.0.1:5000`.
2. **Registration & Password Policy:** Click *Get Started*, show the live password strength meter, and register an account. Point out that passwords are salted and hashed using `bcrypt` (12 rounds).
3. **Single-Factor Login:** Log in with the newly created account. Show the Security Control Dashboard displaying `2FA Protection: DISABLED` and the real-time Security Audit Logs table.
4. **QR Code Enrollment:** Click *Enable Two-Factor Authentication*. Scan the generated QR code using Google Authenticator or Microsoft Authenticator on a smartphone, enter the live 6-digit code, and activate 2FA.
5. **Two-Factor Login & Replay Defense:** Log out, then log in again with email and password. Show the Factor 2 verification screen with its 30-second countdown timer. Demonstrate that entering a valid 6-digit OTP grants access, while reusing the same OTP immediately is blocked as a replay attack.
6. **Brute-Force Lockout & Unauthorized Access Defense:** Log out and attempt to open `/dashboard` directly to show unauthorized access blocking, or enter 5 incorrect passwords to demonstrate automatic account lockout.
