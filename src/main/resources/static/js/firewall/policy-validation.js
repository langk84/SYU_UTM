(async () => {
    try {
        const policies = await utmApi.request('/api/firewall/policies');
        const conflicts = [];
        policies.forEach((first, index) => policies.slice(index + 1).forEach((second) => {
            const field = ['sourceIp', 'sourcePort', 'destinationIp', 'destinationPort'].find((key) => first[key] !== '*' && first[key] === second[key]);
            if (field && first.type !== second.type) conflicts.push({ first, second, field });
        }));
        const badge = (type) => `<span class="type-badge ${type}">${type === 'blacklist' ? '블랙리스트' : '화이트리스트'}</span>`;
        document.getElementById('validationResult').innerHTML = conflicts.length ? `<section class="notice"><b>${conflicts.length}건의 정책 충돌이 발견되었습니다.</b><span>우선순위와 정책 구분을 확인하세요.</span></section><section class="panel"><div class="table-scroll"><table><thead><tr><th>충돌 항목</th><th>상위 정책</th><th>순위/구분</th><th>하위 정책</th><th>순위/구분</th><th>설명</th></tr></thead><tbody>${conflicts.map(({ first, second, field }) => `<tr><td><b>${utmUi.escapeHtml(first[field])}</b></td><td>${utmUi.escapeHtml(first.name)}</td><td>${utmUi.escapeHtml(first.priority)}순위 · ${badge(first.type)}</td><td>${utmUi.escapeHtml(second.name)}</td><td>${utmUi.escapeHtml(second.priority)}순위 · ${badge(second.type)}</td><td class="conflict-text">동일 대상에 상반된 정책이 존재합니다.</td></tr>`).join('')}</tbody></table></div></section>` : '<section class="empty-success"><span>✓</span><h2>모든 차단 정책이 유효합니다.</h2><p>블랙리스트와 화이트리스트 간 충돌이 발견되지 않았습니다.</p></section>';
    } catch (error) { utmUi.showToast(error.message, 'error'); }
})();
