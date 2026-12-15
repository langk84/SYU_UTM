(() => {
    const menu = document.getElementById('sideMenu');
    const overlay = document.getElementById('overlay');
    const menuButton = document.getElementById('menuButton');
    let remainingSeconds = 600;
    let toastTimer;

    function setMenu(open) {
        menu.classList.toggle('open', open);
        overlay.classList.toggle('visible', open);
        document.body.classList.toggle('menu-open', open);
        menu.setAttribute('aria-hidden', String(!open));
        menuButton.setAttribute('aria-expanded', String(open));
    }

    function showToast(message, type = 'success') {
        const toast = document.getElementById('toast');
        toast.textContent = message;
        toast.className = `toast show ${type}`;
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toast.className = 'toast', 2500);
    }

    function paginationRange(page, totalPages) {
        if (totalPages <= 10) return Array.from({ length: totalPages }, (_, index) => index + 1);
        if (page <= 5) return Array.from({ length: 10 }, (_, index) => index + 1);
        if (page >= totalPages - 4) {
            return Array.from({ length: 10 }, (_, index) => totalPages - 9 + index);
        }
        return Array.from({ length: 11 }, (_, index) => page - 5 + index);
    }

    function renderPagination(container, page, totalPages, onPage) {
        container.replaceChildren();
        if (totalPages <= 1) return;

        function addButton(label, targetPage, disabled) {
            const button = document.createElement('button');
            button.type = 'button';
            button.textContent = label;
            button.disabled = disabled;
            button.addEventListener('click', () => onPage(targetPage));
            container.append(button);
        }

        addButton('이전', page - 1, page === 1);
        paginationRange(page, totalPages).forEach((number) => {
            addButton(String(number), number, number === page);
        });
        addButton('다음', page + 1, page === totalPages);
    }

    function renderTimer() {
        const timer = document.getElementById('sessionTimer');
        const label = document.getElementById('sessionTimerLabel');
        const extendButton = document.getElementById('extendSession');
        if (!timer) return;
        if (remainingSeconds < 0) {
            timer.textContent = '무제한';
            timer.classList.remove('timer-warning');
            if (label) label.textContent = '접속 시간';
            if (extendButton) extendButton.classList.add('hidden');
            return;
        }
        const minutes = Math.floor(remainingSeconds / 60);
        const seconds = remainingSeconds % 60;
        timer.textContent = `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
        timer.classList.toggle('timer-warning', remainingSeconds <= 60);
        if (label) label.textContent = '남은 시간';
        if (extendButton) extendButton.classList.remove('hidden');
    }

    window.utmUi = { showToast, paginationRange, renderPagination, escapeHtml };
    window.utmApi = { request };

    menuButton?.addEventListener('click', () => setMenu(true));
    document.getElementById('closeButton')?.addEventListener('click', () => setMenu(false));
    overlay?.addEventListener('click', () => setMenu(false));
    document.addEventListener('keydown', (event) => { if (event.key === 'Escape') setMenu(false); });
    document.querySelectorAll('.submenu-trigger').forEach((trigger) => trigger.addEventListener('click', () => trigger.closest('.has-submenu').classList.toggle('expanded')));
    document.getElementById('extendSession')?.addEventListener('click', async () => {
        try {
            const result = await request('/api/auth/extend', { method: 'POST' });
            remainingSeconds = result.expiresInSeconds;
            renderTimer();
            showToast('세션이 10분 연장되었습니다.');
        } catch (error) { showToast(error.message, 'error'); }
    });
    document.getElementById('logoutButton')?.addEventListener('click', async () => {
        try { await request('/api/auth/logout', { method: 'POST' }); } finally { window.location.href = '/login'; }
    });
    document.querySelectorAll('.print-button').forEach((button) => button.addEventListener('click', async () => {
        try {
            const printLog = await request('/api/print-logs', {
                method: 'POST',
                body: JSON.stringify({ pagePath: window.location.pathname })
            });
            let metadata = document.getElementById('printMetadata');
            if (!metadata) {
                metadata = document.createElement('div');
                metadata.id = 'printMetadata';
                document.body.appendChild(metadata);
            }
            metadata.innerHTML = `<strong>아이디: ${escapeHtml(printLog.username)}</strong><span>IP: ${escapeHtml(printLog.ip)}</span><span>출력 시간: ${escapeHtml(new Date(printLog.printedAt).toLocaleString('ko-KR'))}</span>`;
            window.print();
        } catch (error) {
            showToast(error.message, 'error');
        }
    }));
    setInterval(() => {
        if (remainingSeconds < 0) return;
        remainingSeconds = Math.max(0, remainingSeconds - 1);
        renderTimer();
        if (remainingSeconds === 0) window.location.href = '/login';
    }, 1000);

    async function request(url, options = {}) {
        const response = await fetch(url, {
            ...options,
            headers: { 'Content-Type': 'application/json', ...(options.headers || {}) }
        });
        if (!response.ok) {
            const rawBody = await response.text();
            let body = {};
            try { body = rawBody ? JSON.parse(rawBody) : {}; } catch (_) { /* non-JSON error response */ }
            if (response.status === 401) window.location.href = '/login';
            const error = new Error(body.detail || body.message || '요청을 처리하지 못했습니다.');
            error.status = response.status;
            throw error;
        }
        if (response.status === 204) return null;
        const rawBody = await response.text();
        return rawBody.trim() ? JSON.parse(rawBody) : null;
    }

    request('/api/auth/me').then((me) => {
        const accountName = document.getElementById('currentAccountName');
        if (accountName) accountName.textContent = me.username;
        remainingSeconds = me.expiresInSeconds;
        renderTimer();
    }).catch(() => {});

    function escapeHtml(value) {
        return String(value).replace(/[&<>'"]/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[character]);
    }
})();
