// ===== Global =====
let selectedFiles = [];

// esc — ichilgan matnni HTML'ga xavfsiz joylashtirish (fayl/papka nomlari
// foydalanuvchi nazoratida — ularni escape qilmaslik XSS ga olib keladi)
function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

// ===== DOM =====
const dropZone = document.getElementById('dropZone');
const fileInput = document.getElementById('fileInput');
const fileList = document.getElementById('fileList');
const addMoreBtn = document.getElementById('addMoreBtn');
const options = document.getElementById('options');
const uploadBtn = document.getElementById('uploadBtn');
const progressZone = document.getElementById('progressZone');
const progressFill = document.getElementById('progressFill');
const progressText = document.getElementById('progressText');
const resultZone = document.getElementById('resultZone');

// ===== Drag & Drop =====
dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.classList.add('dragover');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    handleFiles(e.dataTransfer.files, false);
});
fileInput.addEventListener('change', (e) => {
    // Options ochiq bo'lsa — qo'shimcha fayl (append), aks holda — yangi tanlov
    handleFiles(e.target.files, options.style.display === 'block');
});

// «+» tugmasi — qo'shimcha fayl qo'shish
addMoreBtn.addEventListener('click', () => {
    fileInput.click();
});

function handleFiles(files, append) {
    const newFiles = Array.from(files);
    if (newFiles.length === 0) return;

    if (append) {
        // Mavjud fayllarga qo'shish (nusxa bo'lmasligi uchun nom+hajm bo'yicha filtr)
        newFiles.forEach(f => {
            const exists = selectedFiles.some(s => s.name === f.name && s.size === f.size);
            if (!exists) selectedFiles.push(f);
        });
    } else {
        selectedFiles = newFiles;
    }

    renderFileList();
    options.style.display = 'block';
    uploadBtn.style.display = 'block';
    dropZone.style.display = 'none';
    if (!append) options.scrollIntoView({ behavior: 'smooth' });
}

function renderFileList() {
    if (!fileList) return;
    const totalSize = selectedFiles.reduce((s, f) => s + f.size, 0);
    fileList.innerHTML = selectedFiles.map((f, i) => `
        <span class="file-chip" style="display:inline-flex;align-items:center;gap:6px;background:rgba(139,92,246,0.1);border:1px solid rgba(139,92,246,0.25);border-radius:8px;padding:4px 10px;margin:2px 4px 2px 0;font-size:0.85rem;font-weight:600;color:var(--primary);">
            ${esc(f.name)} <span style="opacity:0.7;font-weight:400;">(${formatSize(f.size)})</span>
            <button onclick="removeFile(${i})" title="${t('admin.common.deleteShort')}" style="background:none;border:none;cursor:pointer;color:var(--primary);font-size:14px;padding:0 2px;line-height:1;">&times;</button>
        </span>`).join('') +
        `<span style="font-size:0.8rem;color:#6b7280;margin-left:4px;">${selectedFiles.length} fayl · ${formatSize(totalSize)}</span>`;
}

function removeFile(index) {
    selectedFiles.splice(index, 1);
    if (selectedFiles.length === 0) {
        // Barcha fayllar o'chirilsa — boshlang'ich holatga qaytish
        resetUpload();
        return;
    }
    renderFileList();
}

// ===== Options =====
document.getElementById('hasPassword').addEventListener('change', (e) => {
    document.getElementById('passwordInput').style.display = e.target.checked ? 'block' : 'none';
});
document.getElementById('hasLimit').addEventListener('change', (e) => {
    document.getElementById('maxDownloads').style.display = e.target.checked ? 'block' : 'none';
});

// ===== Kataloglar =====
function loadFolders() {
    fetch('/api/folders')
        .then(r => r.json())
        .then(folders => {
            const sel = document.getElementById('folderSelect');
            if (!sel) return;
            const current = sel.value;
            sel.innerHTML = `<option value="0">${t('app.folderNone')}</option>` +
                (folders || []).map(f => `<option value="${Number(f.id) || 0}">${esc(f.name)}</option>`).join('');
            sel.value = current;
        })
        .catch(() => {});
}

function createFolder() {
    const name = document.getElementById('newFolderName').value.trim();
    if (!name) return;
    const body = new URLSearchParams({name});
    fetch('/api/folders', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body})
        .then(r => r.json())
        .then(d => {
            if (d.id) {
                document.getElementById('newFolderName').value = '';
                loadFolders();
                // Yangi katalogni tanlab qo'yish
                document.getElementById('folderSelect').value = d.id;
            } else {
                alert(d.error || t('app.error'));
            }
        });
}

// Sahifa yukilganda kataloglarni olish
document.addEventListener('DOMContentLoaded', () => {
    loadFolders();
    // URL'dan katalog parametrini o'qish (?folder=ID)
    const params = new URLSearchParams(window.location.search);
    const folderParam = params.get('folder');
    if (folderParam) {
        // Kataloglar yuklangandan keyin tanlash
        setTimeout(() => {
            const sel = document.getElementById('folderSelect');
            if (sel) {
                sel.value = folderParam;
                // Options yuklanmagan bo'lsa — kutib tanlash
                const trySelect = () => {
                    if ([...sel.options].some(o => o.value === folderParam)) {
                        sel.value = folderParam;
                    } else {
                        setTimeout(trySelect, 200);
                    }
                };
                trySelect();
            }
        }, 300);
    }
});

// ===== Upload =====
uploadBtn.addEventListener('click', () => {
    if (selectedFiles.length === 0) return;

    const password = document.getElementById('passwordInput').value;
    const hasPassword = document.getElementById('hasPassword').checked;
    if (hasPassword && !password) { alert(t('app.enterPassword')); return; }

    options.style.display = 'none';
    progressZone.style.display = 'block';

    const formData = new FormData();
    selectedFiles.forEach(f => formData.append('files', f));
    formData.append('password', hasPassword ? password : '');
    formData.append('expires_days', document.getElementById('expiresSelect').value);
    formData.append('max_downloads', document.getElementById('hasLimit').checked
        ? document.getElementById('maxDownloads').value : '0');
    const desc = document.getElementById('fileDescription').value.trim();
    if (desc) selectedFiles.forEach(f => formData.append('description_' + f.name, desc));
    const folderId = document.getElementById('folderSelect').value;
    if (folderId && folderId !== '0') formData.append('folder_id', folderId);

    const xhr = new XMLHttpRequest();
    xhr.upload.addEventListener('progress', (e) => {
        if (e.lengthComputable) {
            const percent = Math.round((e.loaded / e.total) * 100);
            progressFill.style.width = percent + '%';
            progressText.textContent = percent + '%';
        }
    });
    xhr.addEventListener('load', () => {
        if (xhr.status === 200) {
            showResult(JSON.parse(xhr.responseText));
        } else {
            let msg = t('app.uploadError');
            try { msg = JSON.parse(xhr.responseText).error || msg; } catch(e) {}
            alert(msg);
            resetUpload();
        }
    });
    xhr.addEventListener('error', () => { alert(t('app.networkError')); resetUpload(); });
    xhr.open('POST', '/api/upload');
    xhr.send(formData);
});

// ===== Result =====
function showResult(result) {
    progressZone.style.display = 'none';
    resultZone.style.display = 'block';

    document.getElementById('resultFiles').textContent =
        result.file_count === 1 ? result.files[0].name : `${result.file_count} ${t('app.filesCount')}`;
    document.getElementById('resultSize').textContent = formatSize(result.size);
    document.getElementById('resultExpiry').textContent = result.expires_at;
    // Server BASE_URL sozlanmagan bo'lsa nisbiy yo'l qaytaradi (Host
    // sarlavhasi ishonchsiz — uni havolaga qo'yish mumkin emas). Uni
    // shu sahifaning origin'i bilan to'ldiramiz.
    let shareURL = result.url || ('/s/' + result.token);
    if (shareURL.startsWith('/')) shareURL = location.origin + shareURL;
    document.getElementById('shareUrl').value = shareURL;

    // QR kod (server tomonidan generatsiya qilinadi)
    document.getElementById('qrImage').src = '/api/qr/' + result.token;
    document.getElementById('qrDownload').href = '/api/qr/' + result.token;

    // Telegram va Email
    const text = `${t('app.fileLink')}: ${shareURL}`;
    document.getElementById('tgLink').href = `https://t.me/share/url?url=${encodeURIComponent(shareURL)}&text=${encodeURIComponent(text)}`;
    document.getElementById('mailLink').href = `mailto:?subject=${encodeURIComponent(t('app.fileLink'))}&body=${encodeURIComponent(text)}`;
}

function copyLink() {
    const input = document.getElementById('shareUrl');
    input.select();
    document.execCommand('copy');
    const btn = event.target;
    const original = btn.textContent;
    btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px"><polyline points="20 6 9 17 4 12"/></svg> ' + t('app.copied');
    setTimeout(() => btn.textContent = original, 2000);
}

function resetUpload() {
    selectedFiles = [];
    fileInput.value = '';
    if (fileList) fileList.innerHTML = '';
    dropZone.style.display = 'block';
    options.style.display = 'none';
    progressZone.style.display = 'none';
    resultZone.style.display = 'none';
    document.getElementById('hasPassword').checked = false;
    document.getElementById('passwordInput').value = '';
    document.getElementById('passwordInput').style.display = 'none';
    document.getElementById('hasLimit').checked = false;
    document.getElementById('maxDownloads').style.display = 'none';
    document.getElementById('expiresSelect').value = '7';
    progressFill.style.width = '0%';
    progressText.textContent = '0%';
}

function formatSize(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

// ===== Micro-interactions =====

// Drag-over vizual effekt
const uploadZone = document.querySelector('.drop-zone, .upload-area');
if (uploadZone) {
    ['dragenter', 'dragover'].forEach(evt => {
        uploadZone.addEventListener(evt, (e) => {
            e.preventDefault();
            uploadZone.classList.add('drag-over');
        });
    });
    ['dragleave', 'drop'].forEach(evt => {
        uploadZone.addEventListener(evt, () => {
            uploadZone.classList.remove('drag-over');
        });
    });
}

// Toast xabarlar (notification)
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

// Nusxa olish — toast bilan
const origCopy = window.copyLink;
if (origCopy) {
    window.copyLink = function() {
        origCopy.apply(this, arguments);
        showToast('Havola nusxalandi!', 'success');
    };
}