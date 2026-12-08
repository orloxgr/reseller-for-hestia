// Managed by reseller-for-hestia. Poll only while a customer ZIP job runs.
(() => {
    const section = document.getElementById('reseller-archive-jobs');
    if (!section) return;
    const list = section.querySelector('ol');
    if (!list) return;
    const update = async () => {
        try {
            const response = await fetch(section.dataset.url, {credentials: 'same-origin', cache: 'no-store'});
            const result = await response.json();
            if (!response.ok || !result.ok || !Array.isArray(result.jobs)) throw new Error('ZIP status unavailable.');
            list.replaceChildren();
            for (const job of result.jobs) {
                const item = document.createElement('li');
                const operation = job.action === 'fs-archive-create' ? 'Create ZIP' : 'Extract ZIP';
                item.textContent = `${operation}: ${job.destination} — ${job.status}${job.message ? ': ' + job.message : ''}`;
                list.append(item);
            }
            if (result.jobs.some(job => job.status === 'queued' || job.status === 'running')) {
                window.setTimeout(update, 5000);
            }
        } catch (error) {
            const item = document.createElement('li');
            item.textContent = error.message || 'ZIP status unavailable.';
            list.replaceChildren(item);
        }
    };
    update();
})();
