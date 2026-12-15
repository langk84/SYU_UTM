// SIEM 통합 로그 화면
(async () => {
    // 화면 요소
    const form = document.getElementById('siemFilterForm');
    const rows = document.getElementById('siemRows');
    const count = document.getElementById('logCount');
    const countdown = document.getElementById('refreshCountdown');
    const lastUpdated = document.getElementById('lastUpdated');
    const timeButtons = [...document.querySelectorAll('.time-filter button')];
    let selectedHours = 1;        // 조회 기간(시간)
    let currentPage = 1;          // 현재 페이지
    let secondsUntilRefresh = 10; // 자동 갱신까지 남은 초
    // 탐지 코드 → 한글 라벨
    function detectionLabel(type) {
        return { LAND: 'Land 공격', PORT_SCAN: '포트 스캔 의심', SYN_FLOOD: 'SYN Flood 의심', XMAS_SCAN: 'Xmas 스캔', NULL_SCAN: 'NULL 스캔', SMURF: 'Smurf 공격 의심', DNS_AMPLIFICATION: 'DNS 증폭 의심', MARTIAN: '비정상 출발지 IP', DROP: '차단 패킷', NORMAL: '일반 패킷', EDR: 'EDR 탐지' }[type] || type;
    }

    // 표·건수·페이지 출력
    function render(data) {
        const logs = data.items;
        currentPage = data.page;
        count.textContent = `총 ${data.total}건`;
        lastUpdated.textContent = `마지막 갱신 ${new Date().toLocaleTimeString('ko-KR')}`;
        rows.innerHTML = logs.length ? logs.map((log) => `<tr>
            <td>${new Date(log.collectedAt).toLocaleString('ko-KR')}</td>
            <td><span class="ip-value">${utmUi.escapeHtml(log.ip)}</span></td>
            <td><span class="source-badge ${log.source.toLowerCase()}">${utmUi.escapeHtml(log.source)}</span></td>
            <td><span class="detection-badge ${log.detection.toLowerCase()}">${detectionLabel(log.detection)}</span></td>
            <td>${utmUi.escapeHtml(log.from)}</td><td>${utmUi.escapeHtml(log.to)}</td>
            <td><span class="action-badge ${log.action === 'ACCEPT' ? 'accept' : 'drop'}">${utmUi.escapeHtml(log.action)}</span></td>
            <td>${utmUi.escapeHtml(log.relatedPolicy)}</td>
        </tr>`).join('') : '<tr><td colspan="8" class="empty-row">조건에 맞는 통합 로그가 없습니다.</td></tr>';
        utmUi.renderPagination(document.getElementById('siemPagination'),
            data.page, Math.ceil(data.total / data.size), refreshData);
    }


    // 카운트다운 초기화
    function resetCountdown() {
        secondsUntilRefresh = 10;
        countdown.textContent = '10초';
    }

    // 필터로 API 조회 후 출력
    async function refreshData(page = currentPage) {
        const filters = Object.fromEntries(new FormData(form));
        const query = new URLSearchParams({ page, size: 50, hours: selectedHours, ...filters });
        const data = await utmApi.request(`/api/siem/logs?${query}`);
        render(data);
    }

    // 검색 / 초기화 / 기간 버튼
    form.addEventListener('submit', (event) => { event.preventDefault(); refreshData(1); resetCountdown(); });
    document.getElementById('clearFilter').addEventListener('click', () => { form.reset(); refreshData(1); resetCountdown(); });
    timeButtons.forEach((button) => button.addEventListener('click', () => {
        selectedHours = Number(button.dataset.hours);
        timeButtons.forEach((item) => item.classList.toggle('active', item === button));
        refreshData(1);
    }));
    // 1초마다 카운트, 0초면 자동 갱신
    setInterval(async () => {
        secondsUntilRefresh -= 1;
        if (secondsUntilRefresh <= 0) {
            try { await refreshData(); } catch (error) { utmUi.showToast(error.message, 'error'); }
            secondsUntilRefresh = 10;
        }
        countdown.textContent = `${secondsUntilRefresh}초`;
    }, 1000);

    // 첫 조회
    try { await refreshData(); } catch (error) { utmUi.showToast(error.message, 'error'); }
})();
