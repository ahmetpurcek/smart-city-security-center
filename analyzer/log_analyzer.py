"""
Log Analiz Motoru
Sistem loglarını (journalctl, httpd, mariadb, auth, dmesg) 
okuyup anomali ve sızma girişimlerini tespit eder.
PCAP bilgisi referans olarak kullanılır.
"""

import subprocess
import re
import os
from collections import Counter, defaultdict
from datetime import datetime, timedelta


# ==================== LOG OKUMA ====================

def read_journal_logs(lines=500, unit=None, priority=None, since=None):
    """journalctl ile sistem loglarını oku."""
    cmd = ['journalctl', '--no-pager', '-n', str(lines), '-o', 'short-iso']
    if unit:
        cmd.extend(['-u', unit])
    if priority:
        cmd.extend(['-p', str(priority)])
    if since:
        cmd.extend(['--since', since])
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return result.stdout.strip().split('\n') if result.stdout.strip() else []
    except Exception:
        return []


def read_file_logs(filepath, max_lines=500):
    """Dosyadan log satırlarını oku."""
    lines = []
    try:
        if not os.path.exists(filepath):
            return lines
        with open(filepath, 'r', errors='replace') as f:
            all_lines = f.readlines()
            lines = all_lines[-max_lines:]
    except PermissionError:
        # sudo ile dene
        try:
            result = subprocess.run(
                ['tail', '-n', str(max_lines), filepath],
                capture_output=True, text=True, timeout=5
            )
            lines = result.stdout.strip().split('\n') if result.stdout.strip() else []
        except Exception:
            pass
    except Exception:
        pass
    return [l.strip() for l in lines if l.strip()]


def read_httpd_access_log(max_lines=500):
    """Apache/httpd access log oku."""
    paths = ['/var/log/httpd/access_log', '/var/log/apache2/access.log', '/var/log/httpd/access.log']
    for p in paths:
        lines = read_file_logs(p, max_lines)
        if lines:
            return lines
    return []


def read_httpd_error_log(max_lines=200):
    """Apache/httpd error log oku."""
    paths = ['/var/log/httpd/error_log', '/var/log/apache2/error.log', '/var/log/httpd/error.log']
    for p in paths:
        lines = read_file_logs(p, max_lines)
        if lines:
            return lines
    return []


def read_mariadb_log(max_lines=300):
    """MariaDB/MySQL loglarını journalctl ile oku."""
    return read_journal_logs(max_lines, unit='mariadbd')


def read_dmesg(max_lines=200):
    """Kernel mesajlarını oku."""
    try:
        result = subprocess.run(['dmesg', '--time-format=iso', '-l', 'warn,err,crit'],
                                capture_output=True, text=True, timeout=5)
        lines = result.stdout.strip().split('\n') if result.stdout.strip() else []
        return lines[-max_lines:]
    except Exception:
        return []


def read_login_history():
    """Giriş geçmişini oku (last, lastb)."""
    entries = []
    try:
        result = subprocess.run(['last', '-n', '50', '-F'], capture_output=True, text=True, timeout=5)
        if result.stdout:
            entries.extend(result.stdout.strip().split('\n'))
    except Exception:
        pass
    return entries


def read_open_ports():
    """Açık portları listele."""
    ports = []
    try:
        result = subprocess.run(['ss', '-tulnp'], capture_output=True, text=True, timeout=5)
        if result.stdout:
            for line in result.stdout.strip().split('\n')[1:]:
                parts = line.split()
                if len(parts) >= 5:
                    ports.append({
                        'proto': parts[0],
                        'state': parts[1],
                        'local': parts[4],
                        'process': parts[-1] if len(parts) > 6 else ''
                    })
    except Exception:
        pass
    return ports


# ==================== LOG ANALİZ ====================

def collect_all_logs():
    """Tüm log kaynaklarını topla."""
    return {
        'journal': read_journal_logs(500),
        'httpd_access': read_httpd_access_log(500),
        'httpd_error': read_httpd_error_log(200),
        'mariadb': read_mariadb_log(300),
        'dmesg': read_dmesg(200),
        'login_history': read_login_history(),
        'open_ports': read_open_ports(),
    }


def analyze_all_logs():
    """Tüm logları analiz et ve sonuçları döndür."""
    import time
    # Demo reset: temizle butonu baskılama zamanı ayarlandıysa sadece uyarıları sıfırla
    _suppressed = False
    try:
        sup_path = '/tmp/alerts_suppressed_until'
        if os.path.exists(sup_path):
            with open(sup_path) as sf:
                suppress_until = float(sf.read().strip())
            if time.time() < suppress_until:
                # Temizlemeden SONRA yeni bir tehdit geldi mi? (suppress_start = suppress_until - 600)
                suppress_start = suppress_until - 600
                new_attack = False
                if os.path.exists('/tmp/detected_attacks.log'):
                    with open('/tmp/detected_attacks.log') as af:
                        for aline in af:
                            parts = aline.strip().split('|', 1)
                            if parts:
                                try:
                                    from datetime import datetime as _dt
                                    ts = _dt.fromisoformat(parts[0]).timestamp()
                                    if ts > suppress_start:
                                        new_attack = True
                                        break
                                except Exception:
                                    pass
                if not new_attack:
                    _suppressed = True
    except Exception:
        pass

    logs = collect_all_logs()
    alerts = []
    log_stats = {
        'total_lines': 0,
        'sources': {},
        'time_range': '',
    }

    # Log istatistikleri
    for source, lines in logs.items():
        if source == 'open_ports':
            count = len(lines)
        else:
            count = len(lines)
        log_stats['sources'][source] = count
        log_stats['total_lines'] += count

    # ---- 1. HTTP Access Log Analizi ----
    http_alerts, http_stats = analyze_httpd_access(logs['httpd_access'])
    alerts.extend(http_alerts)

    # ---- 2. HTTP Error Log Analizi ----
    error_alerts = analyze_httpd_errors(logs['httpd_error'])
    alerts.extend(error_alerts)

    # ---- 3. MariaDB Log Analizi ----
    db_alerts, db_stats = analyze_mariadb_logs(logs['mariadb'])
    alerts.extend(db_alerts)

    # ---- 4. Journal / Sistem Log Analizi ----
    sys_alerts = analyze_system_journal(logs['journal'])
    alerts.extend(sys_alerts)

    # ---- 5. Açık Port Analizi ----
    port_alerts = analyze_open_ports(logs['open_ports'])
    alerts.extend(port_alerts)

    # ---- 6. Login Geçmişi Analizi ----
    login_alerts = analyze_login_history(logs['login_history'])
    alerts.extend(login_alerts)

    # ---- 7. Aktif Zafiyet Taraması Tespiti (Demo İçin) ----
    if os.path.exists('/tmp/detected_attacks.log'):
        try:
            with open('/tmp/detected_attacks.log', 'r') as f:
                attack_lines = f.readlines()
            if attack_lines:
                # Sadece son 5 farklı saldırıyı göster (spam olmaması için)
                seen = set()
                for line in reversed(attack_lines):
                    if not line.strip(): continue
                    parts = line.strip().split('|', 2)
                    if len(parts) >= 2:
                        ts = parts[0]
                        attack_name = parts[1]
                        raw_line = parts[2] if len(parts) > 2 else ''
                        if attack_name not in seen:
                            seen.add(attack_name)
                            is_exploit = any(k in attack_name.lower() for k in ['meterpreter', 'session', 'webcam', 'exploit', 'force'])
                            severity = 'KRİTİK' if is_exploit else 'YÜKSEK'
                            score = 95 if is_exploit else 75
                            color_prefix = '🔴' if severity == 'KRİTİK' else '🟠'
                            alerts.append({
                                'type': 'ACTIVE_SCAN',
                                'severity': severity,
                                'severity_score': score,
                                'title': f'{color_prefix} {attack_name}',
                                'description': f'Hedef tespit edildi. Detay: {raw_line[:100]}...',
                                'recommendation': 'Sızma testini durdurun veya hedef sistemin güvenlik duvarını engelleme kuralı ekleyin.',
                                'details': {'timestamp': ts, 'raw_line': raw_line}
                            })
                            if len(seen) >= 5: break
                
                # Dosyayı temizle (Sadece yeni olanları göstermek istersen)
                # open('/tmp/detected_attacks.log', 'w').close()
        except Exception:
            pass



    summary = {
        'critical': sum(1 for a in alerts if a.get('severity') == 'KRİTİK'),
        'high': sum(1 for a in alerts if a.get('severity') == 'YÜKSEK'),
        'medium': sum(1 for a in alerts if a.get('severity') == 'ORTA'),
        'low': sum(1 for a in alerts if a.get('severity') == 'DÜŞÜK'),
        'info': sum(1 for a in alerts if a.get('severity') == 'BİLGİ'),
    }

    # Baskılama aktifse uyarıları sıfırla ama ham logları koru
    if _suppressed:
        alerts = []
        summary = {'critical':0,'high':0,'medium':0,'low':0,'info':0}

    return {
        'alerts': sorted(alerts, key=lambda x: x.get('severity_score', 0), reverse=True),
        'total_alerts': len(alerts),
        'summary': summary,
        'log_stats': log_stats,
        'http_stats': http_stats,
        'db_stats': db_stats,
        'raw_logs': {
            'journal_last': logs['journal'][-20:] if logs['journal'] else [],
            'httpd_last': logs['httpd_access'][-20:] if logs['httpd_access'] else [],
            'httpd_errors_last': logs['httpd_error'][-10:] if logs['httpd_error'] else [],
            'mariadb_last': logs['mariadb'][-10:] if logs['mariadb'] else [],
        },
        'open_ports': logs['open_ports'],
    }


# ==================== ANALİZ FONKSİYONLARI ====================

def analyze_httpd_access(lines):
    """Apache access loglarını analiz et."""
    alerts = []
    stats = {
        'total_requests': len(lines),
        'methods': Counter(),
        'status_codes': Counter(),
        'ips': Counter(),
        'paths': Counter(),
        'suspicious_requests': [],
    }

    # Saldırı kalıpları
    attack_patterns = {
        r'(?i)(union\s+select|or\s+1\s*=\s*1|drop\s+table|insert\s+into|;\s*--|\'\s*or)': ('SQL Injection', 'KRİTİK', 95),
        r'(?i)(<script|javascript:|onerror=|onload=|eval\()': ('XSS Saldırısı', 'KRİTİK', 90),
        r'(?i)(\.\./\.\./|/etc/passwd|/etc/shadow|/proc/self)': ('Path Traversal', 'KRİTİK', 90),
        r'(?i)(cmd\.exe|powershell|/bin/sh|/bin/bash|system\()': ('Komut Enjeksiyonu', 'KRİTİK', 95),
        r'(?i)(wp-admin|wp-login|xmlrpc\.php|wp-content)': ('WordPress Taraması', 'ORTA', 50),
        r'(?i)(phpmyadmin|adminer|phpinfo|\.env|\.git)': ('Hassas Dosya Taraması', 'YÜKSEK', 75),
        r'(?i)(nikto|sqlmap|nmap|masscan|dirbuster|gobuster|burp)': ('Güvenlik Aracı Tespiti', 'YÜKSEK', 80),
        r'(?i)(shell|webshell|c99|r57|b374k)': ('Webshell Erişimi', 'KRİTİK', 95),
    }

    # Yerel yönetim erişimleri - tehdit değil
    WHITELISTED_IPS = {'::1', '127.0.0.1'}
    WHITELISTED_PATHS = {'/phpmyadmin', '/adminer'}

    # Apache access log regex: IP - - [date] "METHOD PATH PROTO" STATUS SIZE
    log_pattern = re.compile(
        r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s*(\S*)"\s+(\d+)\s+(\S+)'
    )

    for line in lines:
        m = log_pattern.match(line)
        if not m:
            continue

        ip, date, method, path, proto, status, size = m.groups()
        stats['methods'][method] += 1
        stats['status_codes'][status] += 1
        stats['ips'][ip] += 1
        stats['paths'][path] += 1

        # Saldırı pattern kontrolü
        # Localhost'tan gelen phpmyadmin erişimleri whitelist
        is_local_admin = ip in WHITELISTED_IPS and any(wl in path.lower() for wl in WHITELISTED_PATHS)
        if not is_local_admin:
            for pattern, (attack_name, severity, score) in attack_patterns.items():
                if re.search(pattern, path) or re.search(pattern, line):
                    stats['suspicious_requests'].append({
                        'ip': ip, 'method': method, 'path': path,
                        'status': status, 'attack': attack_name
                    })
                    break

        # Geçersiz HTTP method
        valid_methods = {'GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH'}
        if method not in valid_methods:
            stats['suspicious_requests'].append({
                'ip': ip, 'method': method, 'path': path,
                'status': status, 'attack': 'Geçersiz HTTP Method'
            })

    # Saldırı uyarıları oluştur
    if stats['suspicious_requests']:
        attack_groups = defaultdict(list)
        for req in stats['suspicious_requests']:
            attack_groups[req['attack']].append(req)

        for attack_name, reqs in attack_groups.items():
            ips = set(r['ip'] for r in reqs)
            severity = 'ORTA' if 'Injection' in attack_name or 'Shell' in attack_name else 'DÜŞÜK'
            score = 40 if severity == 'ORTA' else 15
            alerts.append({
                'type': 'HTTP_ATTACK',
                'severity': severity,
                'severity_score': score,
                'title': f'🟡 {attack_name} Tespit Edildi' if severity == 'ORTA' else f'🔵 {attack_name}',
                'description': (
                    f'{len(reqs)} adet {attack_name} girişimi tespit edildi. '
                    f'Kaynak IP: {", ".join(ips)}. '
                    f'Örnek istek: {reqs[0]["method"]} {reqs[0]["path"][:100]}'
                ),
                'recommendation': f'{attack_name} için WAF kuralı ekle. Kaynak IP\'leri engelle.',
                'details': {
                    'attack': attack_name, 'count': len(reqs),
                    'ips': list(ips), 'sample': reqs[0]['path'][:200]
                }
            })

    # Çok fazla 404 = dizin taraması
    error_404 = int(stats['status_codes'].get('404', 0))
    if error_404 > 20:
        alerts.append({
            'type': 'DIR_SCAN',
            'severity': 'ORTA',
            'severity_score': 55,
            'title': '🟡 Dizin/Dosya Taraması Tespit Edildi',
            'description': f'{error_404} adet 404 hatası. Otomatik dizin tarama aracı kullanılıyor olabilir.',
            'recommendation': 'Rate limiting uygula. fail2ban HTTP kuralı ekle.',
            'details': {'count_404': error_404}
        })

    # IP başına çok fazla istek = brute force veya DDoS
    for ip, count in stats['ips'].most_common(5):
        if count > 100 and ip not in WHITELISTED_IPS:
            alerts.append({
                'type': 'HTTP_FLOOD',
                'severity': 'DÜŞÜK',
                'severity_score': 20,
                'title': f'🔵 Yoğun HTTP Trafiği: {ip}',
                'description': f'{ip} adresinden {count} HTTP isteği. Olası brute force veya DDoS.',
                'recommendation': f'IP {ip} için rate limiting uygula.',
                'details': {'ip': ip, 'request_count': count}
            })

    stats['methods'] = dict(stats['methods'].most_common(10))
    stats['status_codes'] = dict(stats['status_codes'].most_common(10))
    stats['ips'] = dict(stats['ips'].most_common(15))
    stats['paths'] = dict(stats['paths'].most_common(15))

    return alerts, stats


def analyze_httpd_errors(lines):
    """Apache error loglarını analiz et."""
    alerts = []
    error_types = Counter()

    for line in lines:
        # Invalid method tespiti
        if 'Invalid method' in line:
            error_types['invalid_method'] += 1
        elif 'client denied' in line.lower():
            error_types['access_denied'] += 1
        elif 'File does not exist' in line:
            error_types['file_not_found'] += 1
        elif 'ModSecurity' in line:
            error_types['waf_block'] += 1

    if error_types.get('invalid_method', 0) > 3:
        alerts.append({
            'type': 'INVALID_HTTP_METHOD',
            'severity': 'DÜŞÜK',
            'severity_score': 15,
            'title': '🔵 Geçersiz HTTP Method Tespiti',
            'description': f'{error_types["invalid_method"]} adet geçersiz HTTP method isteği. Olası fuzzing veya tarama aracı.',
            'recommendation': 'Sadece geçerli HTTP method\'larına izin ver. WAF kuralı ekle.',
            'details': {'count': error_types['invalid_method']}
        })

    return alerts


def analyze_mariadb_logs(lines):
    """MariaDB loglarını analiz et."""
    alerts = []
    stats = {
        'aborted_connections': 0,
        'auth_failures': 0,
        'warnings': 0,
        'errors': 0,
        'sources': Counter(),
    }

    for line in lines:
        if 'Aborted connection' in line:
            stats['aborted_connections'] += 1
            # IP çıkar
            ip_match = re.search(r"host:\s*'([^']+)'", line)
            if ip_match:
                stats['sources'][ip_match.group(1)] += 1

        if 'Access denied' in line:
            stats['auth_failures'] += 1

        if '[Warning]' in line:
            stats['warnings'] += 1
        if '[Error]' in line:
            stats['errors'] += 1

    if stats['aborted_connections'] > 10:
        alerts.append({
            'type': 'DB_ABORTED_CONN',
            'severity': 'ORTA',
            'severity_score': 55,
            'title': '🟡 Veritabanı Bağlantı Sorunları',
            'description': (
                f'{stats["aborted_connections"]} adet iptal edilen bağlantı. '
                f'Kaynaklar: {dict(stats["sources"].most_common(5))}'
            ),
            'recommendation': 'Veritabanı bağlantı havuzunu kontrol et. Firewall kurallarını incele.',
            'details': stats
        })

    if stats['auth_failures'] > 5:
        alerts.append({
            'type': 'DB_BRUTE_FORCE',
            'severity': 'KRİTİK',
            'severity_score': 90,
            'title': '🔴 Veritabanı Brute Force Tespiti',
            'description': f'{stats["auth_failures"]} adet başarısız veritabanı giriş denemesi.',
            'recommendation': 'Veritabanı portunu dışa kapat. Güçlü şifre kullan. IP whitelist uygula.',
            'details': stats
        })

    stats['sources'] = dict(stats['sources'].most_common(10))
    return alerts, stats


def analyze_system_journal(lines):
    """Sistem journal loglarını analiz et."""
    alerts = []
    ssh_failures = Counter()
    kernel_warnings = 0

    for line in lines:
        # SSH brute force
        if 'Failed password' in line or 'authentication failure' in line.lower():
            ip_match = re.search(r'from\s+(\d+\.\d+\.\d+\.\d+)', line)
            if ip_match:
                ssh_failures[ip_match.group(1)] += 1

        # Kernel uyarıları
        if 'kernel:' in line and ('error' in line.lower() or 'warning' in line.lower()):
            kernel_warnings += 1

        # Şüpheli servis başlatma (systemd sanal dosya sistemi gibi normal servisler hariç)
        normal_services = ['virtual filesystem', 'media tracker', 'file system']
        if 'Started' in line and any(s in line.lower() for s in ['reverse', 'proxy', 'tunnel', 'tor']):
            if not any(ns in line.lower() for ns in normal_services):
                alerts.append({
                    'type': 'SUSPICIOUS_SERVICE',
                    'severity': 'YÜKSEK',
                    'severity_score': 75,
                    'title': '🟠 Şüpheli Servis Başlatıldı',
                    'description': f'Potansiyel olarak şüpheli servis: {line.strip()[:150]}',
                    'recommendation': 'Servisi incele. Yetkisiz ise durdur ve devre dışı bırak.',
                    'details': {'log_line': line.strip()[:200]}
                })

    # SSH brute force uyarıları
    for ip, count in ssh_failures.most_common(5):
        if count >= 3:
            alerts.append({
                'type': 'SSH_BRUTE_FORCE',
                'severity': 'KRİTİK' if count > 10 else 'YÜKSEK',
                'severity_score': 90 if count > 10 else 70,
                'title': f'🔴 SSH Brute Force: {ip}' if count > 10 else f'🟠 SSH Giriş Denemeleri: {ip}',
                'description': f'{ip} adresinden {count} başarısız SSH giriş denemesi.',
                'recommendation': f'fail2ban ile {ip} adresini engelle. SSH key-only auth kullan.',
                'details': {'ip': ip, 'attempts': count}
            })

    return alerts


def analyze_open_ports(ports):
    """Açık port analizi."""
    alerts = []

    suspicious_ports = {
        '4444': 'Metasploit', '5555': 'ADB', '31337': 'BackOrifice',
        '6667': 'IRC C&C', '9050': 'Tor SOCKS', '9051': 'Tor Control',
        '1234': 'Backdoor', '12345': 'NetBus',
    }

    exposed_services = []
    for p in ports:
        local = p.get('local', '')
        # 0.0.0.0 ile dinleyen servisler (dışa açık)
        if '0.0.0.0' in local or ':::' in local or '*:' in local:
            port_num = local.split(':')[-1]
            if port_num in suspicious_ports:
                alerts.append({
                    'type': 'SUSPICIOUS_PORT',
                    'severity': 'KRİTİK',
                    'severity_score': 85,
                    'title': f'🔴 Şüpheli Açık Port: {port_num}',
                    'description': f'Port {port_num} ({suspicious_ports[port_num]}) dışa açık dinliyor.',
                    'recommendation': f'Port {port_num} servisini incele. Gerekli değilse kapat.',
                    'details': {'port': port_num, 'service': suspicious_ports[port_num]}
                })
            exposed_services.append({'port': port_num, 'local': local})

    # Çok fazla dışa açık port
    if len(exposed_services) > 10:
        alerts.append({
            'type': 'TOO_MANY_PORTS',
            'severity': 'ORTA',
            'severity_score': 50,
            'title': '🟡 Çok Fazla Açık Port',
            'description': f'{len(exposed_services)} adet dışa açık port. Saldırı yüzeyini azalt.',
            'recommendation': 'Gereksiz servisleri kapat. Firewall kurallarını sıkılaştır.',
            'details': {'count': len(exposed_services), 'ports': exposed_services[:10]}
        })

    return alerts


def analyze_login_history(lines):
    """Giriş geçmişi analizi."""
    alerts = []
    # Garip saatlerde giriş kontrolü (gece 02-05 arası)
    for line in lines:
        if 'still logged in' in line or 'reboot' in line or not line.strip():
            continue
        time_match = re.search(r'(\d{2}:\d{2})', line)
        if time_match:
            hour = int(time_match.group(1).split(':')[0])
            if 2 <= hour <= 5:
                alerts.append({
                    'type': 'ODD_LOGIN_TIME',
                    'severity': 'DÜŞÜK',
                    'severity_score': 30,
                    'title': '🟡 Olağandışı Saatte Giriş',
                    'description': f'Gece saatlerinde sistem girişi tespit edildi: {line.strip()[:100]}',
                    'recommendation': 'Girişi doğrula. Yetkisiz ise hesabı incele.',
                    'details': {'log_line': line.strip()[:200]}
                })
                break  # Bir tane yeter

    return alerts
