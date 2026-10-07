(async () => {
    const count = document.getElementById('sessionCount');
    const rows = document.getElementById('sessionRows');
    const pagination = document.getElementById('sessionPagination');
    const timeButtons = [...document.querySelectorAll('.time-filter button')];
    let selectedHours = 1;
    let currentPage = 1;
    let total = 0;

    function render(data) {
        total = data.total;
        count.textContent = `총 ${total}건`;
        rows.replaceChildren();
        if (!data.items.length) {
            const row = document.createElement('tr');
            const cell = document.createElement('td');
            cell.colSpan = 3;
            cell.className = 'empty-row';
            cell.textContent = '선택한 기간에 차단 세션이 없습니다.';
            row.append(cell);
            rows.append(row);
        } else {
            data.items.forEach((session) => {
                const row = document.createElement('tr');
                const date = document.createElement('td');
                date.textContent = new Date(session.collectedAt).toLocaleString('ko-KR');
                const ip = document.createElement('td');
                const ipLabel = document.createElement('span');
                ipLabel.className = 'session-ip';
                ipLabel.textContent = session.ip;
                ip.append(ipLabel);
                const policy = document.createElement('td');
                const policyLabel = document.createElement('span');
                policyLabel.className = 'policy-name';
                policyLabel.textContent = session.relatedPolicy;
                policy.append(policyLabel);
                row.append(date, ip, policy);
                rows.append(row);
            });
        }
        utmUi.renderPagination(pagination, data.page, Math.ceil(total / data.size),
            (page) => load(false, page));
    }


    async function load(showError = false, page = currentPage) {
        try {
            const data = await utmApi.request(`/api/edr/sessions?page=${page}&size=50&hours=${selectedHours}`);
            currentPage = data.page;
            render(data);
        } catch (error) {
            if (showError) utmUi.showToast(error.message, 'error');
        }
    }

    timeButtons.forEach((button) => button.addEventListener('click', () => {
        selectedHours = Number(button.dataset.hours);
        currentPage = 1;
        timeButtons.forEach((item) => item.classList.toggle('active', item === button));
        load(true, currentPage);
    }));
    await load(true);
    setInterval(() => load(false), 10000);
})();
