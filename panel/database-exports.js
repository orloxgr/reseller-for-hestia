// Managed by reseller-for-hestia. Refresh the DB view when an export finishes.
(() => {
    const notice = document.getElementById('reseller-database-export-poll');
    if (!notice) return;
    const update = async () => {
        try {
            const response = await fetch(notice.dataset.url, {credentials: 'same-origin', cache: 'no-store'});
            const result = await response.json();
            if (!response.ok || !result.ok || !Array.isArray(result.jobs)) throw new Error('Export status is unavailable.');
            if (!result.jobs.some(job => job.status === 'queued' || job.status === 'running')) {
                window.location.replace(notice.dataset.page);
                return;
            }
            window.setTimeout(update, 5000);
        } catch (error) {
            notice.textContent = error.message || 'Export status is unavailable.';
        }
    };
    window.setTimeout(update, 5000);
})();
