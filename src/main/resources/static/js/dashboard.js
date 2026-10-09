(() => {
    const canvas = document.getElementById('packetChart');
    const context = canvas.getContext('2d');
    let values = Array(10).fill(0);

    function draw() {
        const scale = window.devicePixelRatio || 1;
        const box = canvas.getBoundingClientRect();
        canvas.width = box.width * scale;
        canvas.height = box.height * scale;
        context.setTransform(scale, 0, 0, scale, 0, 0);
        const min = 0;
        const max = Math.max(1, ...values);
        const points = values.map((value, index) => ({ x: 8 + index / Math.max(1, values.length - 1) * (box.width - 16), y: 8 + (1 - (value - min) / (max - min)) * (box.height - 16) }));
        context.clearRect(0, 0, box.width, box.height);
        context.beginPath();
        points.forEach((point, index) => index ? context.lineTo(point.x, point.y) : context.moveTo(point.x, point.y));
        context.strokeStyle = '#3974ff'; context.lineWidth = 2; context.stroke();
    }

    window.addEventListener('resize', draw);
    draw();

    function renderLive(data) {
        data.packetSeries = data.packetSeries || [];
        const series = Array.isArray(data.packetSeries) ? data.packetSeries : [];
        values = series.length ? series.map((point) => Number(point.pps || 0)) : Array(10).fill(0);
        const current = values.length ? values[values.length - 1] : 0;
        const total = values.reduce((sum, value) => sum + value, 0);
        document.getElementById('packetValue').textContent = current.toLocaleString('ko-KR');
        document.getElementById('packetTotal').textContent = `${total.toLocaleString('ko-KR')} packets`;
        draw();
        if(!utmFeatures.packetSeries){document.getElementById('packetValue').textContent='—';document.getElementById('packetTotal').textContent='연동 예정';}

        document.getElementById('deviceTotal').textContent = data.deviceSummary?.total || 0;
        document.getElementById('deviceWarning').textContent = data.deviceSummary?.warning || 0;
        [['cpu', 'cpu'], ['memory', 'memory'], ['disk', 'disk']].forEach(([key, id]) => {
            const value = Math.max(0, Math.min(100, Number(data.resource?.[key] || 0)));
            document.getElementById(`${id}Value`).textContent = `${value.toFixed(1)}%`;
            document.getElementById(`${id}Bar`).style.width = `${value}%`;
        });
        document.getElementById('resourceTime').textContent = data.resource?.collectedAt
            ? new Date(data.resource.collectedAt).toLocaleTimeString('ko-KR')
            : '수집 대기';
    }

    function setPolicy(prefix, policy) {
        document.getElementById(`latest${prefix}Name`).textContent = policy.name || '-';
        document.getElementById(`latest${prefix}Id`).textContent = policy.id || '-';
        document.getElementById(`latest${prefix}Time`).textContent = policy.updatedAt ? new Date(policy.updatedAt).toLocaleString('ko-KR') : '-';
        document.getElementById(`latest${prefix}Status`).textContent = policy.active ? '● 활성화' : '● 비활성화';
    }

    utmApi.request('/api/dashboard').then((data) => {
        data = {accounts:[],latestFirewallPolicy:{},latestEdrPolicy:{},blockedSessions:[],loginHistory:[],validSessionCount:0,...data};
        document.getElementById('adminCount').textContent = data.accounts.length;
        document.getElementById('adminList').innerHTML = data.accounts.map((account) => `<p><b>${account.username}</b><em class="${account.active ? 'online' : ''}">${account.active ? '사용 중' : '중지'}</em></p>`).join('');
        setPolicy('Firewall', data.latestFirewallPolicy);
        setPolicy('Edr', data.latestEdrPolicy);
        document.getElementById('blockedSessionList').innerHTML = data.blockedSessions.map((item) => `<p><b>${item.label}</b><span>${item.source} · ${new Date(item.time).toLocaleTimeString('ko-KR')}</span></p>`).join('');
        document.getElementById('loginHistoryList').innerHTML = data.loginHistory.map((item) => `<p><b>${item.username}</b><span>로그인 ${item.success ? '성공' : '실패'} · ${new Date(item.time).toLocaleTimeString('ko-KR')}</span></p>`).join('');
        renderLive(data);
        document.getElementById('validSessionCount').textContent = utmFeatures.validSessionCount ? data.validSessionCount : '—';
        const pending = {latestFirewallPolicy:'latestFirewallName',latestEdrPolicy:'latestEdrName',accounts:'adminList',loginHistory:'loginHistoryList',blockedSessions:'blockedSessionList',validSessionCount:'validSessionCount',packetSeries:'packetValue'};
        for (const [key,id] of Object.entries(pending)) if(!utmFeatures[key]) {
            const card=document.getElementById(id).closest('article');
            const note=document.createElement('p');note.className='feature-note';note.textContent='데이터 연동 예정';card.append(note);
            if(key==='latestFirewallPolicy')document.getElementById('latestFirewallStatus').textContent='—';
            if(key==='latestEdrPolicy')document.getElementById('latestEdrStatus').textContent='—';
            if(key==='accounts')document.getElementById('adminCount').textContent='—';
            if(key==='validSessionCount')card.querySelector('p.ok').textContent='';
        }
    }).catch((error) => utmUi.showToast(error.message, 'error'));

    setInterval(() => {
        utmApi.request('/api/dashboard/live').then(renderLive).catch(() => {});
    }, 1000);
})();
