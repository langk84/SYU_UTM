(() => {
    const list = document.getElementById('requestList');
    const { escapeHtml } = utmUi;
    async function load() {
        try {
            const requests = await window.utmApi.request('/api/edr/enrollment-requests');
            document.getElementById('requestCount').textContent = `총 ${requests.length}건`;
            list.innerHTML = requests.length ? requests.map(item => `
                <tr>
                    <td><strong class="device-name">${escapeHtml(item.agentName)}</strong></td>
                    <td>${escapeHtml(new Date(item.createdAt).toLocaleString('ko-KR'))}</td>
                    <td>${escapeHtml(new Date(item.expiresAt).toLocaleString('ko-KR'))}</td>
                    <td><div class="request-actions"><button class="approve-button" data-id="${escapeHtml(item.requestId)}">승인</button><button class="reject-button" data-id="${escapeHtml(item.requestId)}">거부</button></div></td>
                </tr>`).join('') : '<tr><td class="empty-row" colspan="4">대기 중인 등록 요청이 없습니다.</td></tr>';
            list.querySelectorAll('.approve-button').forEach(button => button.addEventListener('click', () => decide(button.dataset.id, 'approve')));
            list.querySelectorAll('.reject-button').forEach(button => button.addEventListener('click', () => decide(button.dataset.id, 'reject')));
            loadCredentials();
        } catch (error) {
            document.getElementById('requestCount').textContent = '조회 실패';
            list.innerHTML = `<tr><td class="empty-row" colspan="4">${escapeHtml(error.message)}</td></tr>`;
        }
    }
    async function loadCredentials() {
        const target = document.getElementById('credentialList');
        try {
            const credentials = await window.utmApi.request('/api/edr/credentials');
            document.getElementById('credentialCount').textContent = `총 ${credentials.length}건`;
            target.innerHTML = credentials.length ? credentials.map(item => `
                <tr><td><strong class="device-name">${escapeHtml(item.agentName)}</strong></td>
                <td>${item.lastSeenAt ? escapeHtml(new Date(item.lastSeenAt).toLocaleString('ko-KR')) : '없음'}</td>
                <td>${escapeHtml(new Date(item.createdAt).toLocaleString('ko-KR'))}</td>
                <td><span class="status-badge ${item.revoked ? 'inactive' : 'active'}">${item.revoked ? '폐기됨' : '활성'}</span></td>
                <td><div class="request-actions">${item.revoked ? '' : `<button class="reject-button revoke-button" data-name="${escapeHtml(item.agentName)}">폐기</button>`}</div></td></tr>`).join('') : '<tr><td class="empty-row" colspan="5">발급된 credential이 없습니다.</td></tr>';
            target.querySelectorAll('.revoke-button').forEach(button => button.addEventListener('click', () => revoke(button.dataset.name)));
        } catch (error) {
            document.getElementById('credentialCount').textContent = '조회 실패';
            target.innerHTML = `<tr><td class="empty-row" colspan="5">${escapeHtml(error.message)}</td></tr>`;
        }
    }
    async function revoke(name) {
        try { await window.utmApi.request(`/api/edr/credentials/${encodeURIComponent(name)}`, { method: 'DELETE' }); window.utmUi.showToast('credential을 폐기했습니다.'); loadCredentials(); }
        catch (error) { window.utmUi.showToast(error.message, 'error'); }
    }
    async function decide(id, action) {
        try {
            await window.utmApi.request(`/api/edr/enrollment-requests/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
            window.utmUi.showToast(action === 'approve' ? '장비 등록을 승인했습니다.' : '등록 요청을 거부했습니다.');
            load();
        } catch (error) { window.utmUi.showToast(error.message, 'error'); }
    }
    document.getElementById('refreshRequests').addEventListener('click', load);
    load();
})();
