/* ===== Dizayn (vizual uslub) almashtirgich =====
   5 ta uslub: navy (hozirgi, standart), refined, soft, dense, glass
   Tanlov localStorage('fileshare-design') da saqlanadi.
   data-design atributi <html> elementiga qo'yiladi (data-theme dan mustaqil). */
(function () {
    'use strict';

    var KEY = 'fileshare-design';
    var STYLES = [
        { id: 'navy',    label: { uz: 'Premium navy', ru: 'Премиум тёмно-синий', en: 'Premium navy' },   dot: 'linear-gradient(90deg,#0a1128 0 34%,#3b82f6 34% 67%,#06b6d4 67%)' },
        { id: 'refined', label: { uz: 'Refined navy', ru: 'Благородный синий',   en: 'Refined navy' },   dot: 'linear-gradient(90deg,#131e40 0 34%,#5b9dff 34% 67%,#22d3ee 67%)' },
        { id: 'soft',    label: { uz: 'Soft depth',   ru: 'Мягкая глубина',      en: 'Soft depth' },     dot: 'linear-gradient(90deg,#21242e 0 34%,#4f6df5 34% 67%,#a78bfa 67%)' },
        { id: 'dense',   label: { uz: 'Data dense',   ru: 'Плотный данные',      en: 'Data dense' },     dot: 'linear-gradient(90deg,#08090b 0 34%,#5e6ad2 34% 67%,#9aa0ad 67%)' },
        { id: 'glass',   label: { uz: 'Glass depth',  ru: 'Стекло',              en: 'Glass depth' },    dot: 'linear-gradient(90deg,#1a2450 0 34%,#60a5fa 34% 67%,#c084fc 67%)' }
    ];

    function lang() {
        var l = localStorage.getItem('lang') || 'uz';
        return I18N_KEYS[l] ? l : 'uz';
    }
    var I18N_KEYS = { uz: 1, ru: 1, en: 1 };

    var TITLES = {
        uz: { title: 'Vizual uslub', current: 'Joriy uslub' },
        ru: { title: 'Визуальный стиль', current: 'Текущий стиль' },
        en: { title: 'Visual style', current: 'Current style' }
    };

    // --- Dastlabki qiymat (sahifa bo'yalishidan oldin) ---
    var saved = localStorage.getItem(KEY) || 'navy';
    if (!STYLES.some(function (s) { return s.id === saved; })) saved = 'navy';
    document.documentElement.setAttribute('data-design', saved);

    function current() {
        return document.documentElement.getAttribute('data-design') || 'navy';
    }

    function apply(id) {
        document.documentElement.setAttribute('data-design', id);
        localStorage.setItem(KEY, id);
        refresh();
    }

    // --- Tugma ---
    var btn = document.createElement('button');
    btn.className = 'theme-toggle design-toggle';
    btn.id = 'designToggle';
    btn.type = 'button';
    btn.setAttribute('aria-haspopup', 'true');
    btn.setAttribute('aria-label', 'Vizual uslub');

    var PALLET = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a10 10 0 0 0 0 20c1.1 0 2-.9 2-2 0-.5-.2-1-.5-1.3-.3-.4-.5-.8-.5-1.2 0-1 .8-1.8 1.8-1.8H17a5 5 0 0 0 5-5c0-4.9-4.5-8.7-10-8.7z"/><circle cx="7.5" cy="10.5" r="1.2" fill="currentColor" stroke="none"/><circle cx="12" cy="7" r="1.2" fill="currentColor" stroke="none"/><circle cx="16.5" cy="10.5" r="1.2" fill="currentColor" stroke="none"/></svg>';
    btn.innerHTML = PALLET;

    // --- Menyu ---
    var menu = document.createElement('div');
    menu.className = 'design-menu';
    menu.id = 'designMenu';
    menu.hidden = true;

    function buildMenu() {
        var L = lang(), T = TITLES[L];
        var html = '<div class="design-menu-head">' + T.title + '</div>';
        html += STYLES.map(function (s) {
            var on = s.id === current();
            return '<button type="button" class="design-opt' + (on ? ' on' : '') + '" data-design-opt="' + s.id + '">' +
                '<span class="design-dot" style="background:' + s.dot + '"></span>' +
                '<span class="design-name">' + s.label[L] + '</span>' +
                (on ? '<svg class="design-check" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>' : '') +
                '</button>';
        }).join('');
        menu.innerHTML = html;
    }

    function refresh() {
        buildMenu();
        var s = STYLES.filter(function (x) { return x.id === current(); })[0];
        if (s) btn.title = s.label[lang()] + ' — ' + TITLES[lang()].title;
    }

    menu.addEventListener('click', function (e) {
        var opt = e.target.closest('[data-design-opt]');
        if (!opt) return;
        apply(opt.getAttribute('data-design-opt'));
        close();
    });

    function open() {
        buildMenu();
        menu.hidden = false;
        // Joyini ochilishda qayta hisoblash (place() da tugma hali bo'yalmagan bo'lishi mumkin)
        var r = btn.getBoundingClientRect();
        menu.style.top = (r.bottom + 8) + 'px';
        menu.style.right = (window.innerWidth - r.right) + 'px';
        btn.classList.add('open');
        btn.setAttribute('aria-expanded', 'true');
    }
    function close() {
        menu.hidden = true;
        btn.classList.remove('open');
        btn.setAttribute('aria-expanded', 'false');
    }
    btn.addEventListener('click', function (e) {
        e.stopPropagation();
        menu.hidden ? open() : close();
    });
    document.addEventListener('click', function (e) {
        if (!menu.hidden && !menu.contains(e.target) && e.target !== btn) close();
    });
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && !menu.hidden) { close(); btn.focus(); }
    });

    // --- Joylashtirish: theme-toggle chapga, lang-switcher undan chapga ---
    function place() {
        var themeBtn = document.getElementById('themeToggle');
        if (themeBtn && themeBtn.parentNode) {
            themeBtn.parentNode.insertBefore(btn, themeBtn);
        } else {
            document.body.appendChild(btn);
        }
        document.body.appendChild(menu);
        // Menyuni tugma ostiga bog'lash
        menu.style.position = 'fixed';
        menu.style.top = (btn.getBoundingClientRect().bottom + 8) + 'px';
        menu.style.right = '16px';
        refresh();
    }

    // Oyna o'lchami o'zgarsa menyu joyini yangilash
    window.addEventListener('resize', function () {
        if (!menu.hidden) {
            var r = btn.getBoundingClientRect();
            menu.style.top = (r.bottom + 8) + 'px';
        }
    });

    // Sahifa tayyor bo'lganda (theme.js tugmasidan keyin)
    function mount() {
        // theme.js tugmasi hali yo'q bo'lsa — biroz kutamiz
        if (!document.getElementById('themeToggle')) {
            var tries = 0;
            var t = setInterval(function () {
                if (document.getElementById('themeToggle') || ++tries > 20) {
                    clearInterval(t);
                    place();
                }
            }, 50);
        } else {
            place();
        }
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', mount);
    } else {
        mount();
    }

    // Til o'zgarganda menyu matnini yangilash (i18n setLang dan keyin)
    document.addEventListener('change', function () {});
    window.addEventListener('load', function () {
        // setLang ni o'rab olish — i18n.js da u global funksiya
        if (typeof window.setLang === 'function' && !window.__designLangHook) {
            var orig = window.setLang;
            window.setLang = function () {
                var r = orig.apply(this, arguments);
                try { refresh(); } catch (e) {}
                return r;
            };
            window.__designLangHook = true;
        }
    });
})();
