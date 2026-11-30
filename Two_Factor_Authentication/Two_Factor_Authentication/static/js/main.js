document.addEventListener("DOMContentLoaded", () => {
    // 1. Live Password Strength Indicator on Registration Page
    const passwordInput = document.getElementById("password");
    const strengthFill = document.getElementById("strength-fill");
    const strengthText = document.getElementById("strength-text");

    if (passwordInput && strengthFill && strengthText) {
        passwordInput.addEventListener("input", () => {
            const val = passwordInput.value;
            let score = 0;
            if (val.length >= 8) score++;
            if (/[A-Z]/.test(val)) score++;
            if (/[a-z]/.test(val)) score++;
            if (/[0-9]/.test(val)) score++;
            if (/[!@#$%^&*(),.?":{}|<>_\-+=]/.test(val)) score++;

            const widths = ["0%", "20%", "40%", "65%", "85%", "100%"];
            const colors = ["#ef4444", "#ef4444", "#f59e0b", "#eab308", "#3b82f6", "#10b981"];
            const labels = ["Empty", "Very Weak", "Weak", "Moderate", "Strong", "Cryptographically Strong"];

            strengthFill.style.width = widths[score];
            strengthFill.style.backgroundColor = colors[score];
            strengthText.textContent = val.length ? `Strength: ${labels[score]}` : "Min 8 chars, uppercase, lowercase, number & symbol";
        });
    }

    // 2. Enforce numeric-only input on 6-digit OTP fields
    const otpInputs = document.querySelectorAll(".otp-input");
    otpInputs.forEach((input) => {
        input.addEventListener("input", () => {
            input.value = input.value.replace(/[^0-9]/g, "").slice(0, 6);
        });
    });

    // 3. Real-time 30-second TOTP Epoch Countdown Indicator
    const countdownBar = document.getElementById("totp-countdown-bar");
    const countdownSeconds = document.getElementById("totp-seconds-left");

    if (countdownBar && countdownSeconds) {
        const updateTimer = () => {
            const epochSeconds = Math.floor(Date.now() / 1000);
            const remaining = 30 - (epochSeconds % 30);
            const pct = (remaining / 30) * 100;
            countdownSeconds.textContent = `${remaining}s`;
            countdownBar.style.width = `${pct}%`;
            countdownBar.style.backgroundColor = remaining <= 6 ? "#ef4444" : "#06b6d4";
        };
        updateTimer();
        setInterval(updateTimer, 500);
    }
});
