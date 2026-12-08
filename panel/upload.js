// Managed by reseller-for-hestia. Send files below Hestia PHP's request limit.
(() => {
    const form = document.getElementById('reseller-file-upload');
    if (!form) return;
    const input = form.elements.namedItem('upload');
    const button = form.querySelector('button');
    const progress = form.querySelector('progress');
    const status = form.querySelector('[role="status"]');
    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        const file = input.files?.[0];
        if (!file) return;
        if (file.size < 1 || file.size > 4 * 1024 ** 3) {
            status.textContent = 'Choose a file between 1 byte and 4 GiB.';
            return;
        }
        const bytes = new Uint8Array(16);
        crypto.getRandomValues(bytes);
        const id = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
        const chunkSize = 1024 * 1024;
        button.disabled = true;
        progress.hidden = false;
        progress.value = 0;
        status.textContent = 'Uploading…';
        try {
            for (let offset = 0; offset < file.size; offset += chunkSize) {
                const body = new FormData();
                body.set('token', form.elements.namedItem('token').value);
                body.set('action', 'fs-upload-chunk');
                body.set('customer', form.elements.namedItem('customer').value);
                body.set('path', form.elements.namedItem('path').value);
                body.set('upload_id', id);
                body.set('size', String(file.size));
                body.set('offset', String(offset));
                body.set('upload', file.slice(offset, offset + chunkSize), file.name);
                const response = await fetch(form.action, {method: 'POST', body, credentials: 'same-origin'});
                const result = await response.json();
                if (!response.ok || !result.ok || result.received !== Math.min(offset + chunkSize, file.size)) {
                    throw new Error(result.error || 'Upload failed.');
                }
                progress.value = Math.round(result.received * 100 / file.size);
                status.textContent = `${progress.value}%`;
            }
            status.textContent = 'Upload complete.';
            window.location.reload();
        } catch (error) {
            status.textContent = error.message || 'Upload failed.';
            button.disabled = false;
        }
    });
})();
