(async () => {
    const form = document.getElementById('packetSearchForm');
    const rows = document.getElementById('packetRows');
    const count = document.getElementById('packetCount');
    const timeButtons = [...document.querySelectorAll('.time-filter button')];
    let selectedHours = 1;
    let currentPage = 1;

    function filters() { return Object.fromEntries(new FormData(form)); }
    function render(data) {
        const packets = data.items;
        count.textContent = `총 ${data.total}건`;
        rows.innerHTML = packets.length ? packets.map((packet) => `<tr><td>${new Date(packet.collectedAt).toLocaleString('ko-KR')}</td><td>${packet.protocol}</td><td><button class="ip-link" data-field="sourceIp" data-ip="${packet.sourceIp}">${packet.sourceIp}</button></td><td>${packet.sourcePort}</td><td><button class="ip-link" data-field="destinationIp" data-ip="${packet.destinationIp}">${packet.destinationIp}</button></td><td>${packet.destinationPort}</td><td><span class="action-badge ${packet.action.toLowerCase()}">${packet.action}</span></td><td>${packet.relatedPolicy}</td></tr>`).join('') : '<tr><td colspan="8" class="empty-row">검색 조건에 맞는 패킷이 없습니다.</td></tr>';
        document.querySelectorAll('.ip-link').forEach((button) => button.addEventListener('click', () => {
            [...form.elements].forEach((element) => { if (element.name) element.value = ''; });
            form.elements[button.dataset.field].value = button.dataset.ip;
            load(1);
        }));
        utmUi.renderPagination(document.getElementById('packetPagination'),
            data.page, Math.ceil(data.total / data.size), load);
    }
    async function load(page = currentPage) {
        try {
            const query = new URLSearchParams({ page, size: 50, hours: selectedHours, ...filters() });
            const data = await utmApi.request(`/api/firewall/packets?${query}`);
            currentPage = data.page; render(data);
        } catch (error) { utmUi.showToast(error.message, 'error'); }
    }
    timeButtons.forEach((button) => button.addEventListener('click', () => { selectedHours = Number(button.dataset.hours); currentPage = 1; timeButtons.forEach((item) => item.classList.toggle('active', item === button)); load(1); }));
    form.addEventListener('submit', (event) => { event.preventDefault(); load(1); });
    document.getElementById('clearSearch').addEventListener('click', () => { form.reset(); load(1); });
    await load();
})();
