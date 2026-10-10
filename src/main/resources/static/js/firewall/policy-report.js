(async () => {
    try {
        const policies = await utmApi.request('/api/firewall/policies/report');
        const badge = (type) => `<span class="type-badge ${type}">${type === 'blacklist' ? '블랙리스트' : '화이트리스트'}</span>`;
        document.getElementById('reportRows').innerHTML = policies.map((policy) => `<tr><td><b>${policy.id}</b></td><td>${policy.priority}</td><td>${policy.name}</td><td>${badge(policy.type)}</td><td>${policy.matchedPacketCount}건</td><td><span class="report-status ${policy.matchedPacketCount ? 'working' : 'no-data'}"><i></i>${policy.matchedPacketCount ? '정책이 정상 구동중입니다.' : '정책에 해당하는 패킷이 없습니다.'}</span></td></tr>`).join('');
    } catch (error) { utmUi.showToast(error.message, 'error'); }
})();
