(async () => {
    let policies = [];
    const selected = new Set();
    const rows = document.getElementById('policyRows');
    const typeLabels = { registry: '레지스트리', file: '파일', process: '프로세스', startup: '부팅 항목', firewall: '방화벽 활성화', share: '공유 폴더', clipboard: '클립보드 금지' };
    const badge = (value) => `<span class="type-badge ${value}">${typeLabels[value] || value}</span>`;
    function render() {
        document.getElementById('policyCount').textContent = `총 ${policies.length}개`;
        document.getElementById('selectionText').textContent = selected.size ? `${selected.size}개 정책이 선택되었습니다.` : '상태를 변경할 정책을 선택하세요.';
        document.getElementById('activatePolicies').disabled = !selected.size;
        document.getElementById('deactivatePolicies').disabled = !selected.size;
        rows.innerHTML = policies.map((policy) => `<tr><td><input class="policy-check" type="checkbox" value="${utmUi.escapeHtml(policy.id)}" ${selected.has(policy.id) ? 'checked' : ''}></td><td><b>${utmUi.escapeHtml(policy.name)}</b></td><td>${badge(policy.type)}</td><td><span class="status-badge ${policy.active ? 'active' : 'inactive'}">${policy.active ? '활성화' : '비활성화'}</span></td></tr>`).join('');
        document.querySelectorAll('.policy-check').forEach((box) => box.addEventListener('change', () => { box.checked ? selected.add(box.value) : selected.delete(box.value); render(); }));
    }
    async function load() { policies = await utmApi.request('/api/edr/policies'); render(); }
    async function changeState(active) {
        try {
            for (const policy of policies.filter((item) => selected.has(item.id))) {
                const saved = await utmApi.request(
                    `/api/edr/policies/${encodeURIComponent(policy.id)}/state`,
                    { method: 'PATCH', body: JSON.stringify({ active }) });
                const index = policies.findIndex((item) => item.id === saved.id);
                if (index >= 0) policies[index] = saved;
            }
            selected.clear(); await load(); utmUi.showToast(`\uC120\uD0DD\uD55C EDR \uC815\uCC45\uC774 ${active ? '\uD65C\uC131\uD654' : '\uBE44\uD65C\uC131\uD654'}\uB418\uC5C8\uC2B5\uB2C8\uB2E4.`);
        } catch (error) { await load(); utmUi.showToast(error.message, 'error'); }
    }
    document.getElementById('activatePolicies').addEventListener('click', () => changeState(true));
    document.getElementById('deactivatePolicies').addEventListener('click', () => changeState(false));
    try { await load(); } catch (error) { utmUi.showToast(error.message, 'error'); }
})();
