(() => {
    const form = document.getElementById('loginForm');
    const error = document.getElementById('loginError');
    const button = form.querySelector('button');
    const otpSetup = document.getElementById('otpSetup');
    const otpSetupKey = document.getElementById('otpSetupKey');
    const otpQrCode = document.getElementById('otpQrCode');
    const openOtpApp = document.getElementById('openOtpApp');
    document.getElementById('copyOtpKey').addEventListener('click', async () => {
        await navigator.clipboard.writeText(otpSetupKey.textContent);
        document.getElementById('copyOtpKey').textContent = '복사됨';
    });
    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        error.textContent = '';
        button.disabled = true;
        try {
            const response = await fetch('/api/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(Object.fromEntries(new FormData(form)))
            });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) throw new Error(body.detail || body.message || '로그인에 실패했습니다.');
            if (body.otpSetupRequired) {
                otpSetupKey.textContent = body.otpSetupKey;
                otpQrCode.src = body.otpQrCode;
                openOtpApp.href = body.otpSetupUri;
                otpSetup.classList.remove('hidden');
                form.elements.otp.required = true;
                form.elements.otp.placeholder = '앱에 표시된 6자리 번호';
                form.elements.otp.focus();
                button.disabled = false;
                return;
            }
            window.location.href = body.redirect || '/dashboard';
        } catch (loginError) {
            error.textContent = loginError.message;
            button.disabled = false;
        }
    });
})();
