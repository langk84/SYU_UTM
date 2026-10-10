(async () => {
    let policies = [];
    let revision = 0;
    let dirty = false;
    let draftSequence = 1;
    let editingId = null;
    const selected = new Set();
    const rows = document.getElementById('policyRows');
    const modal = document.getElementById('policyModal');
    const form = document.getElementById('policyForm');
    const selectAll = document.getElementById('selectAll');
    const commitButton = document.getElementById('commitPolicies');

    const { escapeHtml } = utmUi;
    const badge = (type) => `<span class="type-badge ${type}">${type === 'blacklist' ? '블랙리스트' : '화이트리스트'}</span>`;
    const editableFields = ['name', 'type', 'priority', 'sourceIp', 'sourcePort', 'destinationIp', 'destinationPort'];

    function addEndpoint(listId, direction, ip = '', port = '') {
        const list = document.getElementById(listId);
        const row = document.createElement('div');
        const label = direction === 'source' ? '출발지' : '목적지';
        row.innerHTML = `<input name="${direction}Ip" placeholder="${label} IP 또는 CIDR"><input name="${direction}Port" type="number" min="1" max="65535" placeholder="${label} PORT">`;
        row.querySelector(`[name="${direction}Ip"]`).value = ip;
        row.querySelector(`[name="${direction}Port"]`).value = port;
        list.append(row);
    }

    function removeLastEndpoint(listId) {
        const list = document.getElementById(listId);
        if (list.children.length === 1) list.querySelectorAll('input').forEach((input) => input.value = '');
        else list.lastElementChild.remove();
    }

    function setEndpoints(listId, direction, ips, ports) {
        const list = document.getElementById(listId);
        list.innerHTML = '';
        const ipValues = ips && ips !== '*' ? String(ips).split(',').map((ip) => ip.trim()) : [];
        const portValues = ports && ports !== '*' ? String(ports).split(',').map((port) => port.trim()) : [];
        const count = Math.max(ipValues.length, portValues.length, 1);
        for (let index = 0; index < count; index += 1) addEndpoint(listId, direction, ipValues[index] || '', portValues[index] || '');
    }

    function endpointValues(direction) {
        const ips = [...form.querySelectorAll(`input[name="${direction}Ip"]`)].map((input) => input.value.trim());
        const ports = [...form.querySelectorAll(`input[name="${direction}Port"]`)].map((input) => input.value.trim());
        return { ip: ips.map((ip) => ip || '*').join(','), port: ports.map((port) => port || '*').join(',') };
    }

    function render() {
        document.getElementById('policyCount').textContent = `화면 정책 ${policies.length}개`;
        const deleteButton = document.getElementById('deletePolicy');
        deleteButton.disabled = !selected.size;
        deleteButton.textContent = `정책 삭제 (${selected.size})`;
        commitButton.disabled = !dirty;
        selectAll.checked = policies.length > 0 && selected.size === policies.length;
        rows.innerHTML = policies.map((policy) => `<tr class="editable-policy-row" data-policy-id="${escapeHtml(policy.id)}"><td><input class="policy-check" type="checkbox" value="${escapeHtml(policy.id)}" ${selected.has(policy.id) ? 'checked' : ''}></td><td><b>${policy.draft ? '<span class="draft-id">적용 시 생성</span>' : escapeHtml(policy.id)}</b></td><td>${escapeHtml(policy.name)}</td><td>${badge(policy.type)}</td><td>${policy.priority}</td><td>${escapeHtml(policy.sourceIp)}</td><td>${escapeHtml(policy.sourcePort)}</td><td>${escapeHtml(policy.destinationIp)}</td><td>${escapeHtml(policy.destinationPort)}</td></tr>`).join('');
        document.querySelectorAll('.policy-check').forEach((box) => box.addEventListener('change', () => {
            box.checked ? selected.add(box.value) : selected.delete(box.value);
            render();
        }));
        document.querySelectorAll('.editable-policy-row').forEach((row) => row.addEventListener('click', (event) => {
            if (event.target.classList.contains('policy-check')) return;
            openModal(policies.find(({ id }) => id === row.dataset.policyId));
        }));
    }

    async function load() {
        const [savedPolicies, savedRevision] = await Promise.all([
            utmApi.request('/api/firewall/policies'),
            utmApi.request('/api/firewall/policies/revision')
        ]);
        policies = savedPolicies.map((policy) => ({ ...policy, draft: false }));
        revision = savedRevision.revision;
        selected.clear();
        dirty = false;
        render();
    }

    function closeModal() {
        modal.classList.add('hidden');
        document.body.classList.remove('modal-open');
        form.reset();
        setEndpoints('sourceEndpointList', 'source');
        setEndpoints('destinationEndpointList', 'destination');
        editingId = null;
    }

    function openModal(policy = null) {
        editingId = policy ? policy.id : null;
        form.reset();
        setEndpoints('sourceEndpointList', 'source');
        setEndpoints('destinationEndpointList', 'destination');
        document.getElementById('policyModalEyebrow').textContent = policy ? 'EDIT FIREWALL POLICY' : 'NEW FIREWALL POLICY';
        document.getElementById('policyModalTitle').textContent = policy ? '차단 정책 수정' : '차단 정책 추가';
        document.getElementById('savePolicy').textContent = policy ? '정책 수정' : '정책 추가';
        if (policy) {
            for (const field of editableFields.filter((field) => !['sourceIp', 'sourcePort', 'destinationIp', 'destinationPort'].includes(field))) {
                const input = form.elements.namedItem(field);
                if (input) input.value = policy[field] === '*' ? '' : policy[field];
            }
            setEndpoints('sourceEndpointList', 'source', policy.sourceIp, policy.sourcePort);
            setEndpoints('destinationEndpointList', 'destination', policy.destinationIp, policy.destinationPort);
        }
        modal.classList.remove('hidden');
        document.body.classList.add('modal-open');
    }

    document.getElementById('addPolicy').addEventListener('click', () => openModal());
    document.querySelectorAll('.add-endpoint').forEach((button) => button.addEventListener('click', () =>
        addEndpoint(button.dataset.list, button.dataset.direction)));
    document.getElementById('removeSourceEndpoint').addEventListener('click', () => removeLastEndpoint('sourceEndpointList'));
    document.getElementById('removeDestinationEndpoint').addEventListener('click', () => removeLastEndpoint('destinationEndpointList'));
    document.getElementById('closeModal').addEventListener('click', closeModal);
    document.getElementById('cancelModal').addEventListener('click', closeModal);
    selectAll.addEventListener('change', (event) => {
        selected.clear();
        if (event.target.checked) policies.forEach((policy) => selected.add(policy.id));
        render();
    });
    document.getElementById('deletePolicy').addEventListener('click', () => {
        policies = policies.filter((policy) => !selected.has(policy.id));
        dirty = true;
        selected.clear();
        render();
        utmUi.showToast('선택한 정책을 적용 대기 목록에서 삭제했습니다.');
    });
    form.addEventListener('submit', (event) => {
        event.preventDefault();
        const wasEditing = Boolean(editingId);
        const data = Object.fromEntries(new FormData(form));
        const source = endpointValues('source');
        const destination = endpointValues('destination');
        const values = {
            name: data.name,
            type: data.type,
            priority: Number(data.priority),
            sourceIp: source.ip,
            sourcePort: source.port,
            destinationIp: destination.ip,
            destinationPort: destination.port
        };
        if (editingId) {
            const index = policies.findIndex(({ id }) => id === editingId);
            policies[index] = { ...policies[index], ...values };
        } else {
            policies.push({ id: `DRAFT-${draftSequence++}`, ...values, draft: true });
        }
        dirty = true;
        closeModal();
        render();
        utmUi.showToast(wasEditing ? '정책 수정을 적용 대기 목록에 반영했습니다.' : '정책을 적용 대기 목록에 추가했습니다.');
    });
    commitButton.addEventListener('click', async () => {
        commitButton.disabled = true;
        try {
            const saved = await utmApi.request('/api/firewall/policies/commit', {
                method: 'POST',
                body: JSON.stringify({
                    revision,
                    policies: policies.map(({ draft, active, updatedAt, protocol, ...policy }) => policy)
                })
            });
            policies = saved.map((policy) => ({ ...policy, draft: false }));
            revision += 1;
            dirty = false;
            selected.clear();
            render();
            utmUi.showToast('정책이 적용되었습니다.');
        } catch (error) {
            if (error.status === 409) {
                await load();
                utmUi.showToast('정책 적용이 거부되었습니다. 다른 사용자가 정책을 변경했습니다.', 'error');
            } else {
                commitButton.disabled = false;
                utmUi.showToast(error.message, 'error');
            }
        }
    });

    try { await load(); } catch (error) { utmUi.showToast(error.message, 'error'); }
})();
