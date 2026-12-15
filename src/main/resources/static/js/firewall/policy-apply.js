(async () => {
    let policies = [];
    const selected = new Set();
    let draggedId;
    const rows = document.getElementById('policyRows');
    const badge = (type) => `<span class="type-badge ${type}">${type === 'blacklist' ? '블랙리스트' : '화이트리스트'}</span>`;

    function render() {
        document.getElementById('policyCount').textContent = `총 ${policies.length}개`;
        document.getElementById('selectionText').textContent = selected.size ? `${selected.size}개 정책이 선택되었습니다.` : '상태를 변경할 정책을 선택하세요.';
        document.getElementById('activatePolicies').disabled = !selected.size;
        document.getElementById('deactivatePolicies').disabled = !selected.size;
        rows.innerHTML = policies.map((policy) => `<tr draggable="true" data-id="${utmUi.escapeHtml(policy.id)}" class="draggable-row"><td><input class="policy-check" type="checkbox" value="${utmUi.escapeHtml(policy.id)}" ${selected.has(policy.id) ? 'checked' : ''}></td><td><span class="drag-handle">⠿</span></td><td><b>${utmUi.escapeHtml(policy.priority)}</b></td><td>${utmUi.escapeHtml(policy.name)}</td><td>${badge(policy.type)}</td><td><span class="status-badge ${policy.active ? 'active' : 'inactive'}">${policy.active ? '활성화' : '비활성화'}</span></td><td>${utmUi.escapeHtml(policy.sourceIp)}</td><td>${utmUi.escapeHtml(policy.sourcePort)}</td><td>${utmUi.escapeHtml(policy.destinationIp)}</td><td>${utmUi.escapeHtml(policy.destinationPort)}</td></tr>`).join('');
        document.querySelectorAll('.policy-check').forEach((box) => box.addEventListener('change', () => { box.checked ? selected.add(box.value) : selected.delete(box.value); render(); }));
        bindDrag();
    }

    async function load() { policies = await utmApi.request('/api/firewall/policies'); policies.sort((a, b) => a.priority - b.priority); render(); }
    function bindDrag() {
        document.querySelectorAll('.draggable-row').forEach((row) => {
            row.addEventListener('dragstart', () => { draggedId = row.dataset.id; row.classList.add('dragging'); });
            row.addEventListener('dragend', () => row.classList.remove('dragging'));
            row.addEventListener('dragover', (event) => event.preventDefault());
            row.addEventListener('drop', async (event) => {
                event.preventDefault();
                if (draggedId === row.dataset.id) return;
                const from = policies.findIndex((policy) => policy.id === draggedId);
                const to = policies.findIndex((policy) => policy.id === row.dataset.id);
                const [moved] = policies.splice(from, 1);
                policies.splice(to, 0, moved);
                const request = policies.map((policy, index) => ({ id: policy.id, priority: index + 1 }));
                try {
                    policies = await utmApi.request('/api/firewall/policies/order', { method: 'PUT', body: JSON.stringify(request) });
                    render(); utmUi.showToast('차단 순위가 DB에 저장되었습니다.');
                } catch (error) { await load(); utmUi.showToast(error.message, 'error'); }
            });
        });
    }
    async function changeState(active) {
        try {
            for (const policy of policies.filter((item) => selected.has(item.id))) {
                const saved = await utmApi.request(
                    `/api/firewall/policies/${encodeURIComponent(policy.id)}/state`,
                    { method: 'PATCH', body: JSON.stringify({ active }) });
                const index = policies.findIndex((item) => item.id === saved.id);
                if (index >= 0) policies[index] = saved;
            }
            selected.clear(); await load(); utmUi.showToast(`\uC120\uD0DD\uD55C \uC815\uCC45\uC774 ${active ? '\uD65C\uC131\uD654' : '\uBE44\uD65C\uC131\uD654'}\uB418\uC5C8\uC2B5\uB2C8\uB2E4.`);
        } catch (error) { await load(); utmUi.showToast(error.message, 'error'); }
    }
    document.getElementById('activatePolicies').addEventListener('click', () => changeState(true));
    document.getElementById('deactivatePolicies').addEventListener('click', () => changeState(false));
    try { await load(); } catch (error) { utmUi.showToast(error.message, 'error'); }
})();
