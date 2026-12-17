// ===== Tema almashtirish (yorug'/quyuq) =====
(function () {
    const saved = localStorage.getItem('fileshare-theme') || 'dark';
    document.documentElement.setAttribute('data-theme', saved);

    // Tugma yaratish
    const btn = document.createElement('button');
    btn.className = 'theme-toggle';
    btn.id = 'themeToggle';
    btn.title = 'Temani almashtirish';
    updateIcon(btn, saved);

    btn.addEventListener('click', () => {
        const current = document.documentElement.getAttribute('data-theme') || 'dark';
        const next = current === 'dark' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', next);
        localStorage.setItem('fileshare-theme', next);
        updateIcon(btn, next);
    });

    function updateIcon(btn, theme) {
        if (theme === 'dark') {
            // Quyosh (light rejimga o'tish uchun)
            btn.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
        } else {
            // Oy (dark rejimga o'tish uchun)
            btn.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
        }
    }

    // DOM tayyor bo'lganda tugmani joylashtirish — header'ga (theme toggle yoniga)
    function placeBtn() {
        const headerNav = document.querySelector('.header-nav');
        const headerTop = document.querySelector('.header-top');
        if (headerNav && headerTop) {
            headerNav.appendChild(btn);
        } else {
            document.body.appendChild(btn);
        }
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', placeBtn);
    } else {
        placeBtn();
    }
})();

// ===== Ripple effekt (barcha tugmalar, barcha sahifalar) =====
document.addEventListener('click', (e) => {
    const btn = e.target.closest('.btn');
    if (!btn || btn.disabled) return;
    const rect = btn.getBoundingClientRect();
    const size = Math.max(rect.width, rect.height);
    const x = e.clientX - rect.left - size / 2;
    const y = e.clientY - rect.top - size / 2;
    const ripple = document.createElement('span');
    ripple.className = 'ripple';
    ripple.style.width = ripple.style.height = size + 'px';
    ripple.style.left = x + 'px';
    ripple.style.top = y + 'px';
    btn.appendChild(ripple);
    setTimeout(() => ripple.remove(), 600);
});