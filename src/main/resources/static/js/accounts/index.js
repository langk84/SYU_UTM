(async () => {
    const form = document.getElementById('accountForm');
    const modal = document.getElementById('accountModal');
    const accountRows = document.getElementById('accountRows');
    const usernameInput = form.elements.username;
    const passwordInput = form.elements.password;
    let accounts = [];
    let accessLogs = [];
    let accessPage = 1;
    let accessTotal = 0;
    let editingUsername = null;
    let currentUsername = null;

    const { escapeHtml } = utmUi;
    const pending = (selector, enabled) => document.querySelectorAll(selector).forEach(e => {e.disabled=!enabled;if(!enabled)e.title='연동 예정';});
    pending('[name="sessionLimit"]',utmFeatures.sessionLimit);
    pending('[name="passwordDays"]',utmFeatures.passwordExpiry);
    pending('[name="permissions"], #selectAllPermissions',utmFeatures.permissions);
    pending('[name="unlimitedSession"]',utmFeatures.sessions);
    function render() {
        document.getElementById('accountCount').textContent = `총 ${accounts.length}개`;
        accountRows.innerHTML = accounts.map((account) => {
            const permissions = utmFeatures.permissions ? escapeHtml(account.permissions.join(', ')) : '연동 예정';
            const ips = !utmFeatures.sessions ? '-' : account.activeSessionIps.length ? account.activeSessionIps.join(', ') : '접속 없음';
            return `<tr><td><button class="account-id-button" data-username="${escapeHtml(account.username)}">${escapeHtml(account.username)}</button></td><td><div class="session-usage"><b>${utmFeatures.sessions ? account.activeSessionCount + (utmFeatures.sessionLimit ? ' / ' + account.sessionLimit : '') + '개' : '연동 예정'}</b><small title="${escapeHtml(ips)}">${escapeHtml(ips)}</small></div></td><td>${utmFeatures.sessions ? (account.unlimitedSession ? '무제한' : '10분 제한') : '연동 예정'}</td><td>${utmFeatures.passwordExpiry ? new Date(account.passwordExpiresAt).toLocaleDateString('ko-KR') : '연동 예정'}</td><td class="${account.remainingDays <= 10 ? 'expiry-warning' : ''}">${utmFeatures.passwordExpiry ? account.remainingDays + '일' : '-'}</td><td><div class="permission-summary" title="${permissions}">${permissions}</div></td><td><span class="status-badge ${account.active ? 'active' : 'inactive'}">${account.active ? '사용 중' : '중지'}</span></td></tr>`;
        }).join('');
        document.querySelectorAll('.account-id-button').forEach((button) => button.addEventListener('click', () => openEdit(button.dataset.username)));
        document.getElementById('accessCount').textContent = `총 ${accessTotal}건`;
        document.getElementById('accessRows').innerHTML = accessLogs.map((log) => `<tr><td>${new Date(log.accessedAt).toLocaleString('ko-KR')}</td><td>${escapeHtml(log.username)}</td><td>${escapeHtml(log.ip)}</td><td class="${log.success ? 'result-success' : 'result-failure'}">${log.success ? '성공' : '실패'}</td></tr>`).join('');
        if (!utmFeatures.accessHistory) document.getElementById('accessRows').innerHTML='<tr><td colspan=4 class=empty-row>접속 내역 연동 예정</td></tr>';
        utmUi.renderPagination(document.getElementById('accessPagination'),
            accessPage, Math.ceil(accessTotal / 50), loadAccessHistory);
    }
    async function loadAccessHistory(page = accessPage) {
        const result = {items:[],page:1,total:0};
        accessLogs = result.items; accessPage = result.page; accessTotal = result.total; render();
    }
    async function load() {
        const result = await Promise.all([utmApi.request('/api/accounts'), Promise.resolve({items:[],page:1,total:0}), utmApi.request('/api/auth/me')]);
        [accounts, { items: accessLogs, page: accessPage, total: accessTotal }, { username: currentUsername }] = result;
        render();
    }
    function showModal() {
        modal.classList.remove('hidden');
        document.body.classList.add('modal-open');
    }
    function openCreate() {
        editingUsername = null;
        form.reset();
        usernameInput.disabled = false;
        passwordInput.required = true;
        passwordInput.placeholder = '8자 이상 입력';
        form.elements.sessionLimit.value = 1;
        form.elements.unlimitedSession.checked = false;
        form.elements.passwordDays.value = 90;
        document.getElementById('accountModalEyebrow').textContent = 'NEW ACCOUNT';
        document.getElementById('accountModalTitle').textContent = '관리자 계정 등록';
        document.getElementById('accountModalDescription').textContent = '기본 정보와 접근 가능한 페이지를 지정합니다.';
        document.getElementById('accountManagementActions').classList.add('hidden');
        document.getElementById('saveAccount').textContent = '계정 등록';
        showModal();
        usernameInput.focus();
    }
    function openEdit(username) {
        const account = accounts.find((item) => item.username === username);
        if (!account) return;
        editingUsername = username;
        form.reset();
        usernameInput.value = account.username;
        usernameInput.disabled = true;
        passwordInput.required = false;
        passwordInput.placeholder = '변경할 때만 입력';
        form.elements.sessionLimit.value = account.sessionLimit;
        form.elements.unlimitedSession.checked = account.unlimitedSession;
        form.elements.passwordDays.value = Math.max(1, account.remainingDays);
        document.querySelectorAll('input[name="permissions"]').forEach((box) => { box.checked = account.permissions.includes(box.value); });
        document.getElementById('selectAllPermissions').checked = account.permissions.length === document.querySelectorAll('input[name="permissions"]').length;
        document.getElementById('accountModalEyebrow').textContent = 'EDIT ACCOUNT';
        document.getElementById('accountModalTitle').textContent = '관리자 계정 수정';
        document.getElementById('accountModalDescription').textContent = `현재 활성 세션 ${account.activeSessionCount}개 · 접속 IP ${account.activeSessionIps.join(', ') || '없음'}`;
        document.getElementById('accountManagementActions').classList.remove('hidden');
        document.getElementById('toggleAccountState').textContent = account.active ? '계정 비활성화' : '계정 활성화';
        const deleteButton = document.getElementById('deleteAccount');
        deleteButton.disabled = account.username === currentUsername;
        deleteButton.title = deleteButton.disabled ? '현재 로그인한 계정은 삭제할 수 없습니다.' : '';
        document.getElementById('saveAccount').textContent = '관리자 계정 수정';
        showModal();
    }
    function closeModal() {
        modal.classList.add('hidden');
        document.body.classList.remove('modal-open');
        editingUsername = null;
        form.reset();
        usernameInput.disabled = false;
        passwordInput.required = true;
    }
    document.getElementById('openAccountModal').addEventListener('click', openCreate);
    document.getElementById('closeAccountModal').addEventListener('click', closeModal);
    document.getElementById('cancelAccountModal').addEventListener('click', closeModal);
    modal.addEventListener('click', (event) => { if (event.target === modal) closeModal(); });
    document.getElementById('selectAllPermissions').addEventListener('change', (event) => document.querySelectorAll('input[name="permissions"]').forEach((box) => { box.checked = event.target.checked; }));
    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        const data = new FormData(form);
        const permissions = data.getAll('permissions');
        try {
            if (editingUsername) {
                const account = accounts.find((item) => item.username === editingUsername);
                await utmApi.request(`/api/accounts/${encodeURIComponent(editingUsername)}`, { method: 'PUT', body: JSON.stringify({ password: data.get('password'), sessionLimit: Number(data.get('sessionLimit')), unlimitedSession: data.get('unlimitedSession') === 'on', passwordDays: Number(data.get('passwordDays')), permissions, version: account.version }) });
                closeModal(); await load(); utmUi.showToast('관리자 계정 정보를 수정했습니다.');
            } else {
                const request = { username: data.get('username'), password: data.get('password'), sessionLimit: Number(data.get('sessionLimit')), unlimitedSession: data.get('unlimitedSession') === 'on', passwordDays: Number(data.get('passwordDays')), permissions };
                const created = await utmApi.request('/api/accounts', { method: 'POST', body: JSON.stringify(request) });
                closeModal(); await load();
                window.alert(`${request.username} 계정이 등록되었습니다.\nOTP 앱에 다음 키를 등록하세요.\n\n${created.otpSetupKey}\n\n이 키는 다시 표시되지 않습니다.`);
            }
        } catch (error) { utmUi.showToast(error.message, 'error'); }
    });
    document.getElementById('deleteAccount').addEventListener('click', async () => {
        if (!editingUsername || !window.confirm(`${editingUsername} 계정을 삭제할까요?`)) return;
        try {
            await utmApi.request(`/api/accounts/${encodeURIComponent(editingUsername)}`, { method: 'DELETE' });
            closeModal(); await load();
        } catch (error) { utmUi.showToast(error.message, 'error'); }
    });
    document.getElementById('toggleAccountState').addEventListener('click', async () => {
        const account = accounts.find((item) => item.username === editingUsername);
        if (!account) return;
        const nextActive = !account.active;
        if (!window.confirm(`${account.username} 계정을 ${nextActive ? '활성화' : '비활성화'}할까요?`)) return;
        try {
            await utmApi.request(`/api/accounts/${encodeURIComponent(account.username)}/state`, { method: 'PATCH', body: JSON.stringify({ active: nextActive, version: account.version }) });
            closeModal(); await load(); utmUi.showToast(`계정을 ${nextActive ? '활성화' : '비활성화'}했습니다.`);
        } catch (error) { utmUi.showToast(error.message, 'error'); }
    });
    try { await load(); } catch (error) { utmUi.showToast(error.message, 'error'); }
})();
