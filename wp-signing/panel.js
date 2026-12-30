/* global wp */
document.addEventListener('click', async (event) => {
    const button = event.target.closest?.('.wpsigning-start');
    if (!button) return;
    const result = button.parentElement.querySelector('.wpsigning-result');
    if (!result) return;

    const editor = window.wp?.data?.select('core/editor');
    if (editor?.isEditedPostDirty?.() || editor?.isSavingPost?.()) {
        result.textContent = 'Save the post and wait for saving to finish first.';
        return;
    }

    button.disabled = true;
    result.textContent = 'Queuing…';
    try {
        const body = new URLSearchParams({
            action: 'wpsigning_start',
            post: button.dataset.id,
            nonce: button.dataset.nonce
        });
        const response = await fetch(button.dataset.url, {
            method: 'POST', credentials: 'same-origin', body
        });
        const data = await response.json();
        result.textContent = typeof data.data === 'string' ? data.data : 'Unexpected response.';
    } catch (error) {
        result.textContent = 'Request failed. Reload the editor and try again.';
    } finally {
        button.disabled = false;
    }
});
