(async () => {
    let policies = [];
    let revision = 0;
    let dirty = false;
    let draftSequence = 1;
    const selected = new Set();
    const form = document.getElementById('edrPolicyForm');
    const type = document.getElementById('policyType');
    const rows = document.getElementById('policyRows');
    const modal = document.getElementById('policyModal');
    const selectAll = document.getElementById('selectAllPolicies');
    const commitButton = document.getElementById('commitPolicies');
    const { escapeHtml } = utmUi;
    const typeLabels = { registry: '레지스트리', file: '파일', process: '프로세스', startup: '부팅 항목', firewall: '방화벽 활성화', share: '공유 폴더', clipboard: '클립보드 금지' };
    const badge = (value) => `<span class="type-badge ${value}">${typeLabels[value] || value}</span>`;

    function updateFields() {
        const registry = type.value === 'registry';
        const file = type.value === 'file';
        const process = type.value === 'process';
        const startup = type.value === 'startup';
        const endpointCheck = ['startup', 'firewall', 'share', 'clipboard'].includes(type.value);
        const name = form.elements.name;
        document.getElementById('registryFields').classList.toggle('hidden', !registry);
        document.getElementById('fileFields').classList.toggle('hidden', !file);
        document.getElementById('processFields').classList.toggle('hidden', !process);
        document.getElementById('startupFields').classList.toggle('hidden', !startup);
        form.elements.startupInspectionValue.required = startup;
        document.getElementById('comparisonField').classList.toggle('hidden', process || (endpointCheck && !startup));
        document.getElementById('existenceCheck').classList.toggle('hidden', !file);
        name.readOnly = endpointCheck && !startup;
        if (endpointCheck && !startup) name.value = typeLabels[type.value];
        else if (name.readOnly) name.value = '';
    }

    function render() {
        document.getElementById('policyCount').textContent = `화면 정책 ${policies.length}개`;
        const deleteButton = document.getElementById('deletePolicy');
        deleteButton.disabled = !selected.size;
        deleteButton.textContent = `정책 삭제 (${selected.size})`;
        commitButton.disabled = !utmFeatures.edrRegister || !dirty;
        selectAll.checked = policies.length > 0 && selected.size === policies.length;
        rows.innerHTML = policies.map((policy) => {
            const target = policy.type === 'registry' ? `${policy.regPath} / ${policy.valueName}`
                : policy.type === 'process' ? policy.processName : policy.type === 'file' ? policy.filePath : typeLabels[policy.type];
            const mode = policy.comparisonMode === 'contains' ? '포함' : '일치';
            const inspection = policy.type === 'process'
                ? `${policy.responseAction === 'terminate' ? '탐지 후 종료' : '탐지만'}${policy.processPath ? ` · ${policy.processPath}` : ''}`
                : policy.type === 'startup' ? `${policy.inspectionValue || '-'} (${mode})`
                : ['firewall', 'share', 'clipboard'].includes(policy.type) ? '입력값 없음 · 단말 상태 검사'
                : policy.existsOnly ? '파일 존재 여부' : `${policy.inspectionValue || '-'} (${mode})`;
            return `<tr><td><input class="policy-check" type="checkbox" value="${escapeHtml(policy.id)}" ${selected.has(policy.id) ? 'checked' : ''}></td><td><b>${policy.draft ? '<span class="draft-id">적용 시 생성</span>' : escapeHtml(policy.id)}</b></td><td>${escapeHtml(policy.name)}</td><td>${badge(policy.type)}</td><td>${escapeHtml(target)}</td><td>${escapeHtml(inspection)}</td><td><span class="status-badge ${policy.active ? 'active' : 'inactive'}">${policy.active ? '활성화' : '비활성화'}</span></td></tr>`;
        }).join('');
        document.querySelectorAll('.policy-check').forEach((box) => box.addEventListener('change', () => {
            box.checked ? selected.add(box.value) : selected.delete(box.value);
            render();
        }));
    }

    async function load() {
        if (!utmFeatures.edrRegister) { render(); return; }
        const [savedPolicies, savedRevision] = await Promise.all([
            utmApi.request('/api/edr/policies'),
            utmApi.request('/api/edr/policies/revision')
        ]);
        policies = savedPolicies.map((policy) => ({ ...policy, draft: false }));
        revision = savedRevision.revision;
        selected.clear();
        dirty = false;
        render();
    }

    function openModal() {
        modal.classList.remove('hidden');
        document.body.classList.add('modal-open');
        form.elements.name.focus();
    }

    function closeModal() {
        modal.classList.add('hidden');
        document.body.classList.remove('modal-open');
        form.reset();
        type.value = 'registry';
        updateFields();
    }

    document.getElementById('openPolicyModal').addEventListener('click', openModal);
    document.getElementById('closeModal').addEventListener('click', closeModal);
    document.getElementById('cancelModal').addEventListener('click', closeModal);
    modal.addEventListener('click', (event) => { if (event.target === modal) closeModal(); });
    type.addEventListener('change', updateFields);
    form.addEventListener('submit', (event) => {
        event.preventDefault();
        const value = Object.fromEntries(new FormData(form));
        const registry = value.type === 'registry';
        const file = value.type === 'file';
        const process = value.type === 'process';
        const startup = value.type === 'startup';
        const endpointCheck = ['startup', 'firewall', 'share', 'clipboard'].includes(value.type);
        policies.push({
            id: `DRAFT-${draftSequence++}`,
            name: endpointCheck && !startup ? typeLabels[value.type] : value.name,
            type: value.type,
            regPath: registry ? value.regPath : '',
            valueName: registry ? value.valueName : '',
            filePath: file ? value.filePath : '',
            inspectionValue: registry ? value.registryInspectionValue : file ? value.fileInspectionValue : startup ? value.startupInspectionValue : '',
            comparisonMode: value.comparisonMode || 'exact',
            existsOnly: file && value.existsOnly === 'on',
            processName: process ? value.processName : '',
            processPath: process ? value.processPath : '',
            processSha256: process ? value.processSha256 : '',
            responseAction: process ? value.responseAction : 'report',
            active: false,
            draft: true
        });
        dirty = true;
        closeModal();
        render();
        utmUi.showToast('EDR 정책을 적용 대기 목록에 추가했습니다.');
    });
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
        utmUi.showToast('선택한 EDR 정책을 적용 대기 목록에서 삭제했습니다.');
    });
    commitButton.addEventListener('click', async () => {
        if (!utmFeatures.edrRegister) return;
        commitButton.disabled = true;
        try {
            const saved = await utmApi.request('/api/edr/policies/commit', {
                method: 'POST',
                body: JSON.stringify({
                    revision,
                    policies: policies.map(({ draft, active, updatedAt, ...policy }) => policy)
                })
            });
            policies = saved.map((policy) => ({ ...policy, draft: false }));
            revision += 1;
            dirty = false;
            selected.clear();
            render();
            utmUi.showToast('EDR 정책이 적용되었습니다.');
        } catch (error) {
            if (error.status === 409 && !error.message.includes('차단 세션')) {
                await load();
                utmUi.showToast('EDR 정책 적용이 거부되었습니다. 다른 사용자가 정책을 변경했습니다.', 'error');
            } else {
                commitButton.disabled = false;
                utmUi.showToast(error.message, 'error');
            }
        }
    });

    updateFields();
    try { await load(); } catch (error) { utmUi.showToast(error.message, 'error'); }
})();
