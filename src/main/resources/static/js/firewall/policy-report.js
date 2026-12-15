(() => {
    const rows = document.getElementById('reportRows');
    const updatedAt = document.getElementById('reportUpdatedAt');
    const refreshButton = document.getElementById('refreshReport');
    const { escapeHtml } = utmUi;
    let loading = false;
    let loaded = false;

    async function load() {
        if (loading) return;
        loading = true;
        refreshButton.disabled = true;
        updatedAt.textContent = '조회 중…';
        try {
            const policies = await utmApi.request('/api/firewall/policies/report');
            rows.innerHTML = policies.map((policy) => {
                const type = policy.type === 'blacklist' ? 'blacklist' : 'whitelist';
                const matched = policy.matchedPacketCount > 0;
                const applied = policy.appliedPacketCount ?? 0;
                // Matching packets the rule never handled were taken by an earlier rule.
                const shadowed = matched && applied === 0;
                const status = !policy.active ? '비활성화된 정책입니다.'
                    : !matched ? '정책에 해당하는 패킷이 없습니다.'
                    : shadowed ? '정책 조건에 일치하는 패킷이 있으나 우선순위가 높은 다른 정책이 먼저 처리했습니다.'
                    : '정책 조건에 일치하는 패킷이 있습니다.';
                return `<tr><td><b>${escapeHtml(policy.id)}</b></td><td>${escapeHtml(policy.priority)}</td><td>${escapeHtml(policy.name)}</td><td><span class="type-badge ${type}">${type === 'blacklist' ? '블랙리스트' : '화이트리스트'}</span></td><td>${escapeHtml(policy.matchedPacketCount)}건</td><td>${escapeHtml(applied)}건</td><td><span class="report-status ${policy.active && matched && !shadowed ? 'working' : 'no-data'}"><i></i>${status}</span></td></tr>`;
            }).join('') || '<tr><td colspan="7">등록된 정책이 없습니다.</td></tr>';
            loaded = true;
            updatedAt.textContent = `최근 갱신 ${new Date().toLocaleTimeString('ko-KR')} · 1분마다 자동 갱신`;
        } catch (error) {
            updatedAt.textContent = loaded ? '갱신 실패 · 이전 조회 결과입니다.' : '조회 실패';
            if (!loaded) rows.innerHTML = '<tr><td colspan="7">보고서를 조회하지 못했습니다. 새로고침해 주세요.</td></tr>';
            utmUi.showToast(error.message, 'error');
        } finally {
            loading = false;
            refreshButton.disabled = false;
        }
    }

    refreshButton.addEventListener('click', load);
    setInterval(() => { if (!document.hidden) load(); }, 60000);
    load();
})();
