/* Akıllı Şehir Güvenlik Merkezi - Frontend */

let currentData = null;

// === CLOCK ===
setInterval(() => {
    document.getElementById('clock').textContent = new Date().toLocaleString('tr-TR');
}, 1000);
document.getElementById('clock').textContent = new Date().toLocaleString('tr-TR');

// === TABS ===
function switchTab(tab) {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    const el = document.getElementById('tab' + tab.charAt(0).toUpperCase() + tab.slice(1));
    if (el) el.classList.add('active');
    ['Zones', 'Alerts', 'Wifi', 'Logs', 'Scan', 'Pcap'].forEach(p => {
        const panel = document.getElementById('panel' + p);
        if (panel) panel.style.display = 'none';
    });
    const active = document.getElementById('panel' + tab.charAt(0).toUpperCase() + tab.slice(1));
    if (active) active.style.display = '';
}

// === DASHBOARD YÜKLE ===
let _lastDataHash = '';
let _isAutoRefresh = false;

async function loadDashboard(silent = false) {
    const btn = document.getElementById('btnRefresh');

    // Manuel tıklamada loading göster, auto-refresh'te gösterme
    if (!silent) {
        btn.disabled = true;
        btn.textContent = '⏳ Taranıyor...';
        document.getElementById('zoneList').innerHTML = '<div class="loading"><div class="spinner"></div><div class="loading-text">Altyapı taranıyor...</div></div>';
    }

    try {
        const res = await fetch('/api/dashboard');
        const data = await res.json();
        window.lastDashboardData = data;
        currentData = data;

        // Veri değişmediyse DOM'a dokunma
        const newHash = JSON.stringify(data.summary) + '|' + data.total_alerts + '|' + (data.zones||[]).map(z => z.status + z.threats?.length).join(',');
        if (silent && newHash === _lastDataHash) {
            // Sadece stat kartlarını güncelle (hafif)
            updateStatCards(data);
        } else {
            _lastDataHash = newHash;
            renderAll(data);
        }
    } catch (e) {
        if (!silent) {
            document.getElementById('zoneList').innerHTML = '<div class="empty-state"><div class="empty-state-icon">❌</div><div class="empty-state-text">Bağlantı hatası: ' + e.message + '</div></div>';
        }
    }
    btn.disabled = false;
    btn.textContent = '🔄 Tara';
}



// === RENDER ===
function updateStatCards(d) {
    const ws = d.wifi_stats || {};
    document.getElementById('statWifi').textContent = (ws.connected_clients || 0) + ' / 250';
    document.getElementById('statCam').textContent = ws.camera_count || 0;
    document.getElementById('statIot').textContent = ws.iot_count || 0;
    document.getElementById('statAlerts').textContent = d.total_alerts || 0;
    const s = d.summary || {};
    document.getElementById('statAlertSub').textContent = `🔴${s.critical || 0} 🟠${s.high || 0} 🟡${s.medium || 0} 🟢${s.low || 0}`;
}

function renderAll(d) {
    updateStatCards(d);

    renderZones(d.zones || []);
    renderAllAlerts(d);
    renderWifi(d.wifi_stats || {});
    renderHttpStats(d.log_analysis?.http_stats || {});
    renderPorts(d.log_analysis?.open_ports || []);
    renderLastLogs(d.log_analysis?.raw_logs || {});

    // Kritik uyarı varsa tarayıcı bildirimi gönder
    const s = d.summary || {};
    if ((s.critical || 0) > 0) sendNotification(s.critical + ' KRİTİK uyarı tespit edildi!');
}

// === TARAYICI BİLDİRİMİ ===
let _lastNotifTime = 0;
function sendNotification(msg) {
    if (Date.now() - _lastNotifTime < 30000) return; // 30sn spam koruması
    _lastNotifTime = Date.now();
    if ('Notification' in window && Notification.permission === 'granted') {
        new Notification('🚨 Güvenlik Merkezi', { body: msg, icon: '🏛️' });
    } else if ('Notification' in window && Notification.permission !== 'denied') {
        Notification.requestPermission();
    }
}

// === ZONE'LAR ===
function renderZones(zones) {
    const el = document.getElementById('zoneList');
    if (!zones.length) { el.innerHTML = '<div class="empty-state"><div class="empty-state-icon">🏙️</div><div class="empty-state-text">Bölge bulunamadı</div></div>'; return; }

    const statusColors = { healthy: 'var(--accent-green)', warning: 'var(--accent-orange)', critical: 'var(--accent-red)' };
    const statusText = { healthy: '🟢 Tehdit Bulunamadı', warning: '🟡 Şüpheli Aktivite', critical: '🔴 Tehdit Tespit Edildi' };

    el.innerHTML = '<div class="file-list">' + zones.map((z, i) => {
        const color = statusColors[z.status] || 'var(--text-muted)';
        const threatCount = (z.threats || []).length;
        const clients = z.network_info?.connected_clients || 0;
        return `<div class="file-item slide-in" style="animation-delay:${i * 0.08}s;border-left:3px solid ${color}" onclick="showZoneDetails('${z.name}')">
            <div class="file-info">
                <span class="file-icon">${z.icon || '📡'}</span>
                <div>
                    <div class="file-name">${z.name}</div>
                    <div class="file-size" style="margin-top:2px">📍 ${z.location} · ${z.device_count} cihaz${clients ? ' · 👥 ' + clients + ' istemci' : ''}</div>
                </div>
            </div>
            <div style="text-align:right">
                <div style="font-size:.85rem;color:${color};font-weight:600">${statusText[z.status] || '-'}</div>
                ${threatCount ? `<div style="font-size:.75rem;color:var(--accent-red);margin-top:2px">${threatCount} tehdit</div>` : ''}
            </div>
        </div>`;
    }).join('') + '</div>';
}

// === TÜM UYARILAR ===
function renderAllAlerts(d) {
    const list = document.getElementById('alertList');
    const allAlerts = [];

    // Log uyarıları
    (d.log_analysis?.alerts || []).forEach(a => {
        a._source = '📋 Sistem';
        allAlerts.push(a);
    });

    // Zone tehditleri
    (d.zones || []).forEach(z => {
        (z.threats || []).forEach(t => {
            allAlerts.push({
                type: t.name,
                severity: t.severity,
                severity_score: t.score,
                title: `${z.icon} ${t.name}`,
                description: `[${z.name}] ${t.desc}${t.details ? ' - ' + t.details : ''}`,
                recommendation: t.action,
                _source: z.name
            });
        });
    });

    allAlerts.sort((a, b) => (b.severity_score || 0) - (a.severity_score || 0));
    document.getElementById('alertCount').textContent = allAlerts.length ? allAlerts.length + ' uyarı' : '';

    if (!allAlerts.length) {
        list.innerHTML = '<div class="empty-state"><div class="empty-state-icon">✅</div><div class="empty-state-text">Tüm bölgeler güvenli. Tehdit tespit edilmedi.</div></div>';
        return;
    }

    const sevMap = { 'KRİTİK': 'critical', 'YÜKSEK': 'high', 'ORTA': 'medium', 'DÜŞÜK': 'low', 'BİLGİ': 'info' };
    list.innerHTML = allAlerts.map((a, i) => {
        const cls = sevMap[a.severity] || 'info';
        return `<div class="alert-item alert-${cls} slide-in" style="animation-delay:${i * 0.04}s">
            <div class="alert-header">
                <span class="alert-title">${a.title}</span>
                <span class="alert-severity sev-${cls}">${a.severity}</span>
            </div>
            <div class="alert-desc">${a.description}</div>
            ${a.recommendation ? `<div class="alert-rec">💡 ${a.recommendation}</div>` : ''}
        </div>`;
    }).join('');
}

// === WI-FI AĞLARI ===
function renderWifi(stats) {
    const tbody = document.getElementById('wifiTable').querySelector('tbody');
    const networks = stats.networks || [];

    if (!networks.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text-muted)">Wi-Fi ağı tespit edilmedi</td></tr>';
    } else {
        tbody.innerHTML = networks.map(n => {
            const isSuspicious = n.suspicious;
            const style = isSuspicious ? 'color:var(--accent-red);font-weight:600' : '';
            const enc = n.encryption || 'Bilinmiyor';
            const encStyle = enc === 'Open' ? 'color:var(--accent-red)' : 'color:var(--accent-green)';
            const status = isSuspicious ? '🔴 ŞÜPHELİ' : '✅';
            return `<tr style="${style}">
                <td>${n.ssid || '(Gizli)'}</td>
                <td style="font-family:'JetBrains Mono',monospace;font-size:.75rem">${n.bssid || '-'}</td>
                <td>${n.signal || '-'} dBm</td>
                <td>${n.channel || '-'}</td>
                <td style="${encStyle}">${enc}</td>
                <td>${status}</td>
            </tr>`;
        }).join('');
    }

    // Stats table
    const stb = document.getElementById('wifiStatsTable').querySelector('tbody');
    stb.innerHTML = `
        <tr><td>Toplam Wi-Fi Zone</td><td>${stats.total_zones || 0}</td></tr>
        <tr><td>Toplam AP Sayısı</td><td>${stats.total_aps || 0}</td></tr>
        <tr><td>Bağlı İstemci</td><td>${stats.connected_clients || 0}</td></tr>
        <tr><td>Çevredeki Ağ</td><td>${stats.nearby_networks || 0}</td></tr>
        <tr><td style="color:var(--accent-red)">Açık (Şifresiz) Ağ</td><td style="color:var(--accent-red)">${stats.open_networks || 0}</td></tr>
        <tr><td>Kamera Sayısı</td><td>${stats.camera_count || 0}</td></tr>
        <tr><td>IoT Sensör</td><td>${stats.iot_count || 0}</td></tr>
    `;
}

// === HTTP İSTATİSTİKLERİ ===
function renderHttpStats(stats) {
    const sectionStats = document.getElementById('sectionHttpStats');
    const sectionIPs = document.getElementById('sectionIPs');
    const sectionPaths = document.getElementById('sectionPaths');
    const sectionSusp = document.getElementById('sectionSuspicious');

    if (!stats.total_requests) {
        [sectionStats, sectionIPs, sectionPaths, sectionSusp].forEach(s => { if (s) s.style.display = 'none'; });
        return;
    }

    // --- Status Code Bar Chart ---
    if (sectionStats) {
        sectionStats.style.display = '';
        const statusCodes = stats.status_codes || {};
        const statusChart = document.getElementById('statusChart');
        const entries = Object.entries(statusCodes);
        if (entries.length) {
            const maxVal = Math.max(...entries.map(e => e[1]));
            const colorMap = { '2': 'var(--accent-green)', '3': 'var(--accent-blue)', '4': 'var(--accent-orange)', '5': 'var(--accent-red)' };
            statusChart.innerHTML = entries.map(([code, val]) => {
                const h = Math.max((val / maxVal) * 140, 12);
                const color = colorMap[code[0]] || 'var(--accent-purple)';
                return `<div class="bar" style="height:${h}px;background:${color}" title="${code}: ${val}">
                    <span class="bar-value">${val}</span>
                    <span class="bar-label">${code}</span>
                </div>`;
            }).join('');
        }

        // --- Method Bar Chart ---
        const methods = stats.methods || {};
        const methodChart = document.getElementById('methodChart');
        const mEntries = Object.entries(methods);
        if (mEntries.length) {
            const mMax = Math.max(...mEntries.map(e => e[1]));
            const mColors = { 'GET': '#00e5ff', 'POST': '#ffd600', 'PUT': '#ff9100', 'DELETE': '#ff1744', 'OPTIONS': '#b388ff', 'HEAD': '#69f0ae' };
            methodChart.innerHTML = mEntries.map(([method, val]) => {
                const h = Math.max((val / mMax) * 120, 12);
                const color = mColors[method] || 'var(--accent-cyan)';
                return `<div class="bar" style="height:${h}px;background:${color}" title="${method}: ${val}">
                    <span class="bar-value">${val}</span>
                    <span class="bar-label">${method}</span>
                </div>`;
            }).join('');
        }
    }

    // --- IP Tablosu ---
    if (sectionIPs) {
        const ips = stats.ips || {};
        const ipEntries = Object.entries(ips);
        if (ipEntries.length) {
            sectionIPs.style.display = '';
            const tbody = document.getElementById('ipTable').querySelector('tbody');
            tbody.innerHTML = ipEntries.slice(0, 15).map(([ip, count]) => {
                const style = count > 100 ? 'color:var(--accent-orange);font-weight:600' : '';
                return `<tr style="${style}"><td style="font-family:'JetBrains Mono',monospace;font-size:.8rem">${ip}</td><td>${count}</td></tr>`;
            }).join('');
        } else {
            sectionIPs.style.display = 'none';
        }
    }

    // --- Path Tablosu ---
    if (sectionPaths) {
        const paths = stats.paths || {};
        const pathEntries = Object.entries(paths);
        if (pathEntries.length) {
            sectionPaths.style.display = '';
            const tbody = document.getElementById('pathTable').querySelector('tbody');
            tbody.innerHTML = pathEntries.slice(0, 15).map(([path, count]) => {
                return `<tr><td style="font-family:'JetBrains Mono',monospace;font-size:.75rem;max-width:350px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${path}</td><td>${count}</td></tr>`;
            }).join('');
        } else {
            sectionPaths.style.display = 'none';
        }
    }

    // --- Şüpheli İstekler ---
    if (sectionSusp) {
        const suspicious = stats.suspicious_requests || [];
        if (suspicious.length) {
            sectionSusp.style.display = '';
            const tbody = document.getElementById('suspiciousTable').querySelector('tbody');
            tbody.innerHTML = suspicious.slice(0, 20).map(r => {
                return `<tr style="color:var(--accent-red)">
                    <td style="font-family:'JetBrains Mono',monospace;font-size:.8rem">${r.ip}</td>
                    <td>${r.method}</td>
                    <td style="font-family:'JetBrains Mono',monospace;font-size:.75rem;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${r.path}</td>
                    <td><span class="alert-severity sev-critical" style="font-size:.7rem;padding:2px 8px">${r.attack}</span></td>
                </tr>`;
            }).join('');
        } else {
            sectionSusp.style.display = 'none';
        }
    }
}

// === PORTLAR ===
function renderPorts(ports) {
    const section = document.getElementById('sectionPorts');
    const tbody = document.getElementById('portTable').querySelector('tbody');
    if (!ports || !ports.length) { section.style.display = 'none'; return; }
    section.style.display = '';
    tbody.innerHTML = ports.map(p => {
        const exposed = p.local?.includes('0.0.0.0') || p.local?.includes('*:');
        const style = exposed ? 'color:var(--accent-orange)' : '';
        return `<tr style="${style}"><td>${p.proto || '-'}</td><td>${p.local || '-'}</td><td>${p.state || '-'}</td></tr>`;
    }).join('');
}

// === SON LOGLAR ===
function renderLastLogs(raw) {
    const el = document.getElementById('lastLogs');
    let t = '';
    if (raw.journal_last?.length) { t += '═══ SİSTEM ═══\n'; raw.journal_last.slice(-8).forEach(l => t += l + '\n'); }
    if (raw.httpd_last?.length) { t += '\n═══ HTTP ═══\n'; raw.httpd_last.slice(-5).forEach(l => t += l + '\n'); }
    el.textContent = t || 'Log verisi bekleniyor...';
}

// === HAM LOG ===
async function loadRawLog(source) {
    const output = document.getElementById('rawLogOutput');
    output.textContent = '⏳ Yükleniyor...\n';
    try {
        const res = await fetch('/api/logs/raw/' + source);
        const data = await res.json();
        const names = { journal: 'Sistem Journal', httpd_access: 'HTTP Access', httpd_error: 'HTTP Hatalar', mariadb: 'MariaDB' };
        const lines = data.lines || [];
        output.textContent = `═══ ${names[source] || source} (${lines.length} satır) ═══\n\n`;
        if (typeof lines[0] === 'object') lines.forEach(l => output.textContent += JSON.stringify(l) + '\n');
        else lines.forEach(l => output.textContent += l + '\n');
    } catch (e) { output.textContent = '❌ ' + e.message; }
}

// === ZAFİYET TARAMA ===
async function runScan() {
    const target = document.getElementById('scanTarget').value.trim();
    if (!target) return;
    const btn = document.getElementById('btnScan');
    const output = document.getElementById('scanOutput');
    btn.disabled = true; btn.textContent = '⏳ Taranıyor...';
    output.textContent = `$ nmap -sV -sC --top-ports 100 ${target}\n⏳ Tarama devam ediyor...\n`;
    try {
        const res = await fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ target }) });
        const data = await res.json();
        if (data.error) { output.textContent += '\n❌ ' + data.error + '\n'; }
        else {
            output.textContent += '\n✅ Tamamlandı!\n';
            (data.hosts || []).forEach(h => {
                output.textContent += `\n═══ ${(h.addresses || []).map(a => a.addr).join(', ')} ═══\nDurum: ${h.status}\n`;
                (h.ports || []).forEach(p => {
                    output.textContent += `  ${p.port}/${p.protocol} [${p.state}] ${p.service} ${p.version}\n`;
                    (p.vulnerabilities || []).forEach(c => output.textContent += `    🔴 ${c}\n`);
                });
            });
            if (data.raw_output) output.textContent += '\n' + data.raw_output;
        }
    } catch (e) { output.textContent += '\n❌ ' + e.message; }
    btn.disabled = false; btn.textContent = '🚀 Taramayı Başlat';
}

// === PCAP ÖĞRENME (DOSYA YÜKLEME) ===
let _selectedPcapFile = null;

function handlePcapFile(file) {
    if (!file) return;
    _selectedPcapFile = file;

    const info = document.getElementById('pcapFileInfo');
    document.getElementById('pcapFileName').textContent = file.name;
    document.getElementById('pcapFileSize').textContent = (file.size / 1024).toFixed(1) + ' KB';
    info.style.display = 'flex';

    const output = document.getElementById('pcapOutput');
    output.textContent = `$ Dosya seçildi: ${file.name}\n> "Analiz Et & Öğren" butonuna bas.`;
    document.getElementById('pcapResults').style.display = 'none';
}

// Drag-and-drop
document.addEventListener('DOMContentLoaded', () => {
    const zone = document.getElementById('pcapDropZone');
    if (!zone) return;
    zone.addEventListener('dragover', e => { e.preventDefault(); zone.style.background = 'rgba(0,230,255,.12)'; });
    zone.addEventListener('dragleave', () => { zone.style.background = 'rgba(0,230,255,.04)'; });
    zone.addEventListener('drop', e => {
        e.preventDefault();
        zone.style.background = 'rgba(0,230,255,.04)';
        const file = e.dataTransfer.files[0];
        if (file) handlePcapFile(file);
    });
});

async function uploadAndLearnPcap() {
    if (!_selectedPcapFile) return;

    const btn = document.getElementById('btnLearn');
    const output = document.getElementById('pcapOutput');
    const results = document.getElementById('pcapResults');

    btn.disabled = true;
    btn.textContent = '⏳ Analiz Ediliyor...';
    output.textContent = `$ Yükleniyor: ${_selectedPcapFile.name}\n⏳ Paketler işleniyor, tehdit imzaları öğreniliyor...`;
    results.style.display = 'none';

    try {
        const formData = new FormData();
        formData.append('file', _selectedPcapFile);

        const res = await fetch('/api/pcap/upload', { method: 'POST', body: formData });
        const data = await res.json();

        if (data.error) {
            output.textContent += '\n\n❌ Hata: ' + data.error;
        } else {
            const p = data.parsed || {};
            const alerts = data.anomalies?.alerts || [];

            output.textContent += `\n\n✅ Analiz tamamlandı! ${alerts.length} tehdit örüntüsü öğrenildi ve imza tabanına eklendi.\n`;
            output.textContent += `   → Toplam paket: ${p.total_packets || 0}\n`;
            output.textContent += `   → Süre: ${(p.duration_seconds || 0).toFixed(2)} sn\n`;
            output.textContent += `   → Protokoller: ${Object.keys(p.protocols || {}).join(', ') || '-'}`;

            results.style.display = 'flex';

            // Tablo
            const tbody = document.getElementById('pcapStatsTable').querySelector('tbody');
            const protos = Object.entries(p.protocols || {}).map(([k,v]) => `${k}: ${v}`).join(' | ');
            tbody.innerHTML = `
                <tr><td>Toplam Paket</td><td>${p.total_packets || 0}</td></tr>
                <tr><td>Süre</td><td>${(p.duration_seconds || 0).toFixed(2)} sn</td></tr>
                <tr><td>Paket / sn</td><td>${(p.packets_per_second || 0).toFixed(0)}</td></tr>
                <tr><td>Ort. Paket</td><td>${(p.avg_packet_size || 0).toFixed(0)} bayt</td></tr>
                <tr><td>Protokoller</td><td style="font-size:.75rem">${protos || '-'}</td></tr>
            `;

            // Tehdit listesi
            const alertList = document.getElementById('pcapAlerts');
            if (!alerts.length) {
                alertList.innerHTML = '<div class="empty-state"><div class="empty-state-icon">✅</div><div class="empty-state-text">Temiz trafik. Tehdit tespit edilmedi.</div></div>';
            } else {
                const sevMap = { 'KRİTİK': 'critical', 'YÜKSEK': 'high', 'ORTA': 'medium', 'DÜŞÜK': 'low', 'BİLGİ': 'info' };
                alertList.innerHTML = alerts.map((a, i) => {
                    const cls = sevMap[a.severity] || 'info';
                    return `<div class="alert-item alert-${cls} slide-in" style="animation-delay:${i * 0.04}s">
                        <div class="alert-header">
                            <span class="alert-title">${a.title}</span>
                            <span class="alert-severity sev-${cls}">${a.severity}</span>
                        </div>
                        <div class="alert-desc">${a.description}</div>
                    </div>`;
                }).join('');
            }
        }
    } catch (e) {
        output.textContent += '\n\n❌ Bağlantı hatası: ' + e.message;
    }

    btn.disabled = false;
    btn.textContent = '🚀 Analiz Et & Öğren';
}

// === MODAL ===
function showZoneDetails(zoneName) {
    if (!window.lastDashboardData || !window.lastDashboardData.zones) return;
    const zone = window.lastDashboardData.zones.find(z => z.name === zoneName);
    if (!zone) return;

    document.getElementById('modalZoneTitle').textContent = `${zone.icon || ''} ${zone.name}`;
    
    // Zone Info
    const info = [];
    info.push(`<strong>Konum:</strong> ${zone.location}`);
    info.push(`<strong>Alt Ağ:</strong> ${zone.subnet}`);
    info.push(`<strong>Cihaz Sayısı:</strong> ${zone.device_count}`);
    if (zone.network_info?.connected_clients !== undefined) {
        info.push(`<strong>Aktif İstemci:</strong> ${zone.network_info.connected_clients}`);
    }
    document.getElementById('modalZoneInfo').innerHTML = info.join(' &nbsp;|&nbsp; ');

    // Zone Alerts
    const alertList = document.getElementById('modalZoneAlerts');
    const threats = zone.threats || [];
    
    if (!threats.length) {
        alertList.innerHTML = '<div class="empty-state" style="padding:1rem"><div class="empty-state-icon" style="font-size:2rem">✅</div><div class="empty-state-text">Bu bölgede herhangi bir tehdit bulunamadı.</div></div>';
    } else {
        const sevMap = { 'KRİTİK': 'critical', 'YÜKSEK': 'high', 'ORTA': 'medium', 'DÜŞÜK': 'low', 'BİLGİ': 'info' };
        alertList.innerHTML = threats.map((t, i) => {
            const cls = sevMap[t.severity] || 'info';
            return `<div class="alert-item alert-${cls} slide-in" style="animation-delay:${i * 0.04}s">
                <div class="alert-header">
                    <span class="alert-title">${t.name}</span>
                    <span class="alert-severity sev-${cls}">${t.severity}</span>
                </div>
                <div class="alert-desc">${t.desc} ${t.details ? '<br><i>' + t.details + '</i>' : ''}</div>
                ${t.action ? `<div class="alert-rec">💡 ${t.action}</div>` : ''}
            </div>`;
        }).join('');
    }

    document.getElementById('zoneModal').style.display = 'flex';
}

function closeZoneModal() {
    document.getElementById('zoneModal').style.display = 'none';
}

function clearAlerts() {
    const btn = document.getElementById('btnClear');
    if (btn) btn.disabled = true;
    
    fetch('/api/clear-alerts', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                loadDashboard();
                // 10 dakika boyunca temizlenmiş göster
                if (btn) {
                    btn.textContent = '✅ Temizlendi (10dk)';
                    btn.style.opacity = '0.6';
                    btn.disabled = true;
                    setTimeout(() => {
                        btn.textContent = '🗑️ Temizle';
                        btn.style.opacity = '';
                        btn.disabled = false;
                    }, 10 * 60 * 1000);
                }
            } else {
                alert('Temizleme hatası: ' + (data.error || 'Bilinmiyor'));
                if (btn) btn.disabled = false;
            }
        })
        .catch(e => {
            console.error(e);
            if (btn) btn.disabled = false;
        });
}

// === INIT + AUTO-REFRESH ===
document.addEventListener('DOMContentLoaded', () => {
    loadDashboard();
    // Bildirim izni iste
    if ('Notification' in window && Notification.permission === 'default') {
        Notification.requestPermission();
    }
    // 10 saniyede bir sessiz otomatik yenile (DOM titremesi olmadan)
    setInterval(() => {
        if (!document.hidden) loadDashboard(true);
    }, 10000);
});
