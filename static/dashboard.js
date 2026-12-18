// dashboard.js — Panel sahifasi mantiqi

// esc — HTML'ga joylanadigan har qanday tashqi (serverdan kelgan) matnni
// escape qiladi. Fayl/papka nomlari, izohlar foydalanuvchi kiritgan matn —
// ularni escape qilmaslik XSS ga olib keladi.
function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

function formatSize(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function loadShares() {
    fetch('/api/my-shares')
        .then(r => r.json())
        .then(shares => {
            const tbody = document.getElementById('sharesBody');
            if (!tbody) return;
            if (!shares || shares.length === 0) {
                tbody.innerHTML = `<tr><td colspan="9">${t('dash.noSharesLink')}</td></tr>`;
                return;
            }
            tbody.innerHTML = shares.map(s => {
                let status = '<span class="status-badge status-active"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> ' + t('dash.statusActive') + '</span>';
                if (s.expired) status = '<span class="status-badge status-expired"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg> ' + t('dash.statusExpired') + '</span>';
                else if (s.limit_hit) status = '<span class="status-badge status-limit"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> ' + t('admin.shares.limitHit') + '</span>';
                return `
                <tr>
                    <td><input type="checkbox" class="share-check" value="${s.id}" onchange="updateBulkDeleteBtn()"></td>
                    <td>
                        <div class="link-cell">
                            <a href="/s/${s.token}" target="_blank" class="token-link" title="${window.location.origin}/s/${s.token}">${s.token}</a>
                            <button class="btn btn-small btn-secondary copy-btn" onclick="copyText('${window.location.origin}/s/${s.token}')" title="${t('share.copyLink')}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
                        </div>
                    </td>
                    <td>${s.file_count}</td>
                    <td>${s.files ? s.files.map(esc).join(', ') : '—'}</td>
                    <td>${formatSize(s.total_size)}</td>
                    <td>${s.expires_at ? new Date(s.expires_at).toLocaleString() : t('home.expiry.never')}</td>
                    <td>${s.download_count}${s.max_downloads > 0 ? ' / ' + s.max_downloads : ''}</td>
                    <td>${status}</td>
                    <td>
                        <button class="btn btn-small btn-secondary" onclick="extendShare(${s.id})" title="${t('admin.common.plusDays')}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>+7</button>
                        <button class="btn btn-small btn-danger" onclick="deleteShare(${s.id})" title="${t('admin.common.deleteShort')}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></button>
                    </td>
                </tr>`;
            }).join('');
            updateBulkDeleteBtn();
        })
        .catch(() => {
            const tbody = document.getElementById('sharesBody');
            if (tbody) tbody.innerHTML = `<tr><td colspan="9">${t('dash.loadFailed')}</td></tr>`;
        });
}

function toggleAllShares(master) {
    document.querySelectorAll('.share-check').forEach(cb => cb.checked = master.checked);
    updateBulkDeleteBtn();
}

function updateBulkDeleteBtn() {
    const checked = document.querySelectorAll('.share-check:checked').length;
    const btn = document.getElementById('bulkDeleteBtn');
    if (btn) btn.style.display = checked > 0 ? 'inline-flex' : 'none';
    const master = document.getElementById('selectAllShares');
    if (master) {
        const total = document.querySelectorAll('.share-check').length;
        master.checked = total > 0 && checked === total;
    }
}

function bulkDeleteShares() {
    const ids = Array.from(document.querySelectorAll('.share-check:checked')).map(cb => cb.value);
    if (ids.length === 0) return;
    if (!confirm(t('dash.bulkDeleteConfirm').replace('{n}', ids.length))) return;
    Promise.all(ids.map(id => fetch(`/api/share/delete/${id}`, {method: 'DELETE'})))
        .then(() => loadShares());
}

function extendShare(id) {
    fetch(`/api/share/extend/${id}`, {method: 'POST'}).then(() => loadShares());
}

function deleteShare(id) {
    if (!confirm(t('dash.deleteShareConfirm'))) return;
    fetch(`/api/share/delete/${id}`, {method: 'DELETE'}).then(() => loadShares());
}

function copyText(text) {
    navigator.clipboard.writeText(text).then(() => {
        showToast(t('share.copied'), 'success');
    }).catch(() => {
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
        showToast(t('share.copied'), 'success');
    });
}

function showToast(message, type = 'info') {
    let container = document.getElementById('toastContainer');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toastContainer';
        container.style.cssText = 'position:fixed;bottom:20px;right:20px;z-index:9999;display:flex;flex-direction:column;gap:8px;';
        document.body.appendChild(container);
    }
    const toast = document.createElement('div');
    const colors = { info: 'var(--accent)', success: '#10b981', error: '#ef4444', warning: '#f59e0b' };
    toast.style.cssText = `padding:12px 20px;border-radius:10px;background:var(--card-bg);border:1px solid var(--border);color:var(--text);font-size:0.85rem;box-shadow:0 8px 24px rgba(0,0,0,0.3);animation:successIn 0.3s ease;border-left:4px solid ${colors[type] || colors.info};max-width:320px;`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(20px)';
        toast.style.transition = 'all 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

function loadFoldersDash() {
    fetch('/api/folders')
        .then(r => r.json())
        .then(folders => {
            const grid = document.getElementById('foldersGrid');
            if (!grid) return;
            if (!folders || folders.length === 0) {
                grid.innerHTML = `<p style="color:var(--text-muted);">${t('dash.noFolders')}</p>`;
                return;
            }
            grid.innerHTML = folders.map(f => `
                <div class="folder-card" data-fid="${Number(f.id) || 0}" data-fname="${esc(f.name)}" onclick="showFolderFiles(this.dataset.fid, this.dataset.fname)">
                    <div class="folder-icon" style="color:${esc(f.color)}"><svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg></div>
                    <div class="folder-name">${esc(f.name)}</div>
                    <a href="/?folder=${Number(f.id) || 0}" class="btn btn-small btn-primary folder-upload" onclick="event.stopPropagation()" title="${t('home.uploadShort')}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg></a>
                    <button class="btn btn-small btn-danger folder-del" data-fid="${Number(f.id) || 0}" onclick="event.stopPropagation(); deleteFolderDash(this.dataset.fid)" title="${t('admin.common.deleteShort')}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></button>
                </div>`).join('');
        })
        .catch(() => {
            const grid = document.getElementById('foldersGrid');
            if (grid) grid.textContent = t('dash.loadFailed');
        });
}

function createFolderDash() {
    const name = document.getElementById('newFolderNameDash').value.trim();
    if (!name) return;
    const body = new URLSearchParams({name});
    fetch('/api/folders', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body})
        .then(r => r.json())
        .then(d => {
            if (d.id) {
                document.getElementById('newFolderNameDash').value = '';
                loadFoldersDash();
            } else {
                alert(d.error || t('admin.common.error'));
            }
        });
}

function deleteFolderDash(id) {
    if (!confirm(t('dash.deleteFolderConfirm'))) return;
    fetch('/api/folders/' + id, {method:'DELETE'}).then(() => loadFoldersDash());
}

function showFolderFiles(id, name) {
    // data-* dan kelgan qiymat satr — son sifatida saqlaymiz
    // (createSubFolder `!currentFolderId` bilan tekshiradi)
    currentFolderId = Number(id) || 0;
    document.getElementById('folderFiles').style.display = 'block';
    document.getElementById('folderFilesTitle').innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg> ' + esc(name);
    document.getElementById('folderFilesBody').innerHTML = `<tr><td colspan="5">${t('dash.loading')}</td></tr>`;
    // Fayllar + ichki papkalar
    Promise.all([
        fetch('/api/folder-files/' + id).then(r => r.json()),
        fetch('/api/folders?parent=' + id).then(r => r.json())
    ])
        .then(([files, subFolders]) => {
            const tbody = document.getElementById('folderFilesBody');
            let html = '';
            // Ichki papkalar
            if (subFolders && subFolders.length > 0) {
                html += subFolders.map(f => `
                    <tr class="subfolder-row" data-fid="${Number(f.id) || 0}" data-fname="${esc(f.name)}" onclick="showFolderFiles(this.dataset.fid, this.dataset.fname)" style="cursor:pointer;">
                        <td><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg> <b>${esc(f.name)}</b></td>
                        <td>—</td>
                        <td>—</td>
                        <td>—</td>
                        <td>${new Date(f.created_at).toLocaleDateString()}</td>
                    </tr>`).join('');
            }
            // Fayllar
            if (files && files.length > 0) {
                html += files.map(f => `
                    <tr>
                        <td>${esc(f.original_name)}</td>
                        <td>${esc(f.description) || '—'}</td>
                        <td>${formatSize(f.size)}</td>
                        <td>
                            <div class="link-cell">
                                <a href="/s/${encodeURIComponent(f.share_token)}" target="_blank" class="token-link" title="${window.location.origin}/s/${f.share_token}">${esc(f.share_token)}</a>
                                <button class="btn btn-small btn-secondary copy-btn" data-link="${esc(window.location.origin + '/s/' + f.share_token)}" onclick="copyText(this.dataset.link)" title="${t('share.copyLink')}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
                            </div>
                        </td>
                        <td>${new Date(f.created_at).toLocaleDateString()}</td>
                    </tr>`).join('');
            }
            if (!html) {
                html = `<tr><td colspan="5">${t('dash.noFolderFiles')}</td></tr>`;
            }
            tbody.innerHTML = html;
        })
        .catch(() => {
            document.getElementById('folderFilesBody').innerHTML = `<tr><td colspan="5">${t('dash.loadFailed')}</td></tr>`;
        });
    document.getElementById('folderFiles').scrollIntoView({behavior: 'smooth'});
}

function closeFolderFiles() {
    document.getElementById('folderFiles').style.display = 'none';
    currentFolderId = 0;
}

// Joriy katalog ID (ichki papkalar uchun)
let currentFolderId = 0;

function createSubFolder() {
    const name = document.getElementById('newSubFolderName').value.trim();
    if (!name || !currentFolderId) return;
    const body = new URLSearchParams({name, parent_id: currentFolderId});
    fetch('/api/folders', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body})
        .then(r => r.json())
        .then(d => {
            if (d.id) {
                document.getElementById('newSubFolderName').value = '';
                showFolderFiles(currentFolderId, document.getElementById('folderFilesTitle').textContent.replace(/<svg.*?<\/svg>\s*/s, '').trim());
            } else {
                alert(d.error || t('admin.common.error'));
            }
        });
}

// Sahifa yukilganda
document.addEventListener('DOMContentLoaded', () => {
    loadShares();
    loadFoldersDash();
});