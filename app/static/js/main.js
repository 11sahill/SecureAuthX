/**
 * SecureAuthX - Core Interactive Scripts
 */

document.addEventListener('DOMContentLoaded', () => {
    // Auto-dismiss alerts after 8 seconds
    const alerts = document.querySelectorAll('.alert');
    alerts.forEach(alert => {
        setTimeout(() => {
            alert.style.opacity = '0';
            alert.style.transition = 'opacity 0.5s ease';
            setTimeout(() => alert.remove(), 500);
        }, 8000);
    });

    // Auto-focus first input element on auth forms
    const firstInput = document.querySelector('.auth-wrapper input[type="text"], .auth-wrapper input[type="email"]');
    if (firstInput) {
        firstInput.focus();
    }

    // Convert UTC ISO timestamps to user's local timezone automatically
    const localTimeEls = document.querySelectorAll('.utc-to-local');
    localTimeEls.forEach(el => {
        const utcStr = el.getAttribute('data-utc');
        if (utcStr) {
            const date = new Date(utcStr);
            if (!isNaN(date.getTime())) {
                const year = date.getFullYear();
                const month = String(date.getMonth() + 1).padStart(2, '0');
                const day = String(date.getDate()).padStart(2, '0');
                let hours = date.getHours();
                const minutes = String(date.getMinutes()).padStart(2, '0');
                const seconds = String(date.getSeconds()).padStart(2, '0');
                const ampm = hours >= 12 ? 'PM' : 'AM';
                const displayHours = String(hours % 12 || 12).padStart(2, '0');
                el.textContent = `${year}-${month}-${day} ${displayHours}:${minutes}:${seconds} ${ampm}`;
            }
        }
    });
});

/**
 * Copies plain text to user clipboard with visual toast feedback
 */
function copyToClipboard(text, elementId = null) {
    navigator.clipboard.writeText(text).then(() => {
        const btn = elementId ? document.getElementById(elementId) : null;
        if (btn) {
            const originalText = btn.innerText;
            btn.innerText = 'Copied!';
            btn.style.backgroundColor = '#10B981';
            setTimeout(() => {
                btn.innerText = originalText;
                btn.style.backgroundColor = '';
            }, 2000);
        } else {
            alert('Copied to clipboard!');
        }
    }).catch(err => {
        console.error('Failed to copy text: ', err);
    });
}
