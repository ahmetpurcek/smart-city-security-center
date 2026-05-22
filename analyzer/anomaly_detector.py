"""
Anomali Tespit Motoru
PCAP verilerini analiz ederek ağ anomalilerini tespit eder:
- Port tarama tespiti
- ARP spoofing
- DNS tünelleme
- Brute force saldırıları
- DDoS belirtileri
- Anormal trafik paternleri
"""

from collections import Counter, defaultdict


# Bilinen tehlikeli portlar
SUSPICIOUS_PORTS = {
    4444: 'Metasploit/Meterpreter',
    5555: 'Android ADB',
    1234: 'Backdoor',
    31337: 'Back Orifice',
    6667: 'IRC (C&C)',
    6666: 'IRC Backdoor',
    8443: 'Alt HTTPS (olası C2)',
    9999: 'Backdoor',
    12345: 'NetBus Trojan',
    27374: 'SubSeven',
    1337: 'Waste/Elite',
    3389: 'RDP (brute force hedefi)',
    22: 'SSH (brute force hedefi)',
    23: 'Telnet (güvensiz)',
    445: 'SMB (WannaCry, EternalBlue)',
    139: 'NetBIOS',
    161: 'SNMP (bilgi sızıntısı)',
    502: 'Modbus (SCADA/IoT)',
    1883: 'MQTT (IoT)',
    5683: 'CoAP (IoT)',
}

# Bilinen kötü amaçlı domain kalıpları
MALICIOUS_DOMAIN_PATTERNS = [
    '.tk', '.ml', '.ga', '.cf', '.gq',     # Ücretsiz TLD'ler (sık kötüye kullanım)
    'malware', 'botnet', 'c2', 'rat',
    'phish', 'hack', 'exploit',
    '.onion.', 'tor2web',
    'dyndns', 'no-ip', 'hopto.org',
]


def detect_anomalies(parsed_data):
    """Tüm anomali tespit fonksiyonlarını çalıştır."""
    if not parsed_data or 'error' in parsed_data:
        return {'error': 'Geçersiz veri', 'alerts': []}

    alerts = []
    risk_score = 0

    # 1. Port Tarama Tespiti
    port_scan = detect_port_scan(parsed_data)
    alerts.extend(port_scan['alerts'])
    risk_score += port_scan['risk']

    # 2. ARP Spoofing Tespiti
    arp_spoof = detect_arp_spoofing(parsed_data)
    alerts.extend(arp_spoof['alerts'])
    risk_score += arp_spoof['risk']

    # 3. DNS Anomali Tespiti
    dns_anomaly = detect_dns_anomalies(parsed_data)
    alerts.extend(dns_anomaly['alerts'])
    risk_score += dns_anomaly['risk']

    # 4. Brute Force Tespiti
    brute = detect_brute_force(parsed_data)
    alerts.extend(brute['alerts'])
    risk_score += brute['risk']

    # 5. DDoS Belirtileri
    ddos = detect_ddos_indicators(parsed_data)
    alerts.extend(ddos['alerts'])
    risk_score += ddos['risk']

    # 6. Şüpheli Port Kullanımı
    sus_ports = detect_suspicious_ports(parsed_data)
    alerts.extend(sus_ports['alerts'])
    risk_score += sus_ports['risk']

    # 7. Payload Analizi
    payload = analyze_payloads(parsed_data)
    alerts.extend(payload['alerts'])
    risk_score += payload['risk']

    # 8. IoT Cihaz Tespiti
    iot = detect_iot_traffic(parsed_data)
    alerts.extend(iot['alerts'])
    risk_score += iot['risk']

    # 9. HTTP Injection / MITM Saldırısı
    http_inj = detect_http_injection(parsed_data)
    alerts.extend(http_inj['alerts'])
    risk_score += http_inj['risk']

    # 10. Şüpheli Exe İndirme
    exe_dl = detect_exe_downloads(parsed_data)
    alerts.extend(exe_dl['alerts'])
    risk_score += exe_dl['risk']

    # Risk skoru hesapla (0-100 arası)
    risk_score = min(risk_score, 100)

    # Tehdit seviyesi
    if risk_score >= 80:
        threat_level = 'KRİTİK'
        threat_color = '#ff1744'
    elif risk_score >= 60:
        threat_level = 'YÜKSEK'
        threat_color = '#ff6d00'
    elif risk_score >= 40:
        threat_level = 'ORTA'
        threat_color = '#ffd600'
    elif risk_score >= 20:
        threat_level = 'DÜŞÜK'
        threat_color = '#00e676'
    else:
        threat_level = 'BİLGİ'
        threat_color = '#00b0ff'

    return {
        'alerts': sorted(alerts, key=lambda x: x.get('severity_score', 0), reverse=True),
        'total_alerts': len(alerts),
        'risk_score': risk_score,
        'threat_level': threat_level,
        'threat_color': threat_color,
        'summary': {
            'critical': sum(1 for a in alerts if a.get('severity') == 'KRİTİK'),
            'high': sum(1 for a in alerts if a.get('severity') == 'YÜKSEK'),
            'medium': sum(1 for a in alerts if a.get('severity') == 'ORTA'),
            'low': sum(1 for a in alerts if a.get('severity') == 'DÜŞÜK'),
            'info': sum(1 for a in alerts if a.get('severity') == 'BİLGİ'),
        }
    }


def detect_port_scan(data):
    """Port tarama aktivitesi tespit et."""
    alerts = []
    risk = 0

    # Bir IP'den çok fazla farklı porta erişim = port tarama
    src_to_ports = defaultdict(set)
    conversations = data.get('conversations', {})
    dst_ports = data.get('dst_ports', {})

    # SYN flood / port scan: çok fazla farklı hedef port
    unique_dst_ports = len(dst_ports)
    if unique_dst_ports > 100:
        alerts.append({
            'type': 'PORT_SCAN',
            'severity': 'KRİTİK',
            'severity_score': 95,
            'title': '🔴 Masif Port Taraması Tespit Edildi',
            'description': f'{unique_dst_ports} farklı hedef port tespit edildi. Bu yoğun bir nmap/masscan taramasına işaret ediyor.',
            'recommendation': 'Kaynak IP adresini firewall ile engelle. IDS/IPS kurallarını güncelle.',
            'details': {'unique_ports': unique_dst_ports}
        })
        risk += 35
    elif unique_dst_ports > 50:
        alerts.append({
            'type': 'PORT_SCAN',
            'severity': 'YÜKSEK',
            'severity_score': 75,
            'title': '🟠 Port Taraması Tespit Edildi',
            'description': f'{unique_dst_ports} farklı hedef port. Olası port tarama aktivitesi.',
            'recommendation': 'Kaynak IP\'yi izle ve gerekirse engelle.',
            'details': {'unique_ports': unique_dst_ports}
        })
        risk += 20

    # TCP flags analizi - SYN taraması
    tcp_flags = data.get('tcp_flags', {})
    syn_count = tcp_flags.get('S', 0)
    sa_count = tcp_flags.get('SA', 0)
    if syn_count > 50 and sa_count < syn_count * 0.3:
        alerts.append({
            'type': 'SYN_SCAN',
            'severity': 'YÜKSEK',
            'severity_score': 80,
            'title': '🟠 SYN Taraması Tespit Edildi',
            'description': f'{syn_count} SYN paketi, sadece {sa_count} SYN-ACK yanıtı. Yarı-açık (half-open) port taraması.',
            'recommendation': 'SYN flood koruması aktifleştir. Rate limiting uygula.',
            'details': {'syn': syn_count, 'syn_ack': sa_count}
        })
        risk += 25

    return {'alerts': alerts, 'risk': risk}


def detect_arp_spoofing(data):
    """ARP spoofing tespiti."""
    alerts = []
    risk = 0

    arp_requests = data.get('arp_requests', [])
    if not arp_requests:
        return {'alerts': alerts, 'risk': risk}

    # Aynı IP için farklı MAC adresleri
    ip_to_macs = defaultdict(set)
    for arp in arp_requests:
        ip_to_macs[arp['src_ip']].add(arp['src_mac'])

    for ip, macs in ip_to_macs.items():
        if len(macs) > 1:
            macs_str = []
            for m in macs:
                if isinstance(m, bytes):
                    macs_str.append(m.hex(':') if len(m) == 6 else m.decode('ascii', errors='replace'))
                else:
                    macs_str.append(str(m))
            alerts.append({
                'type': 'ARP_SPOOFING',
                'severity': 'KRİTİK',
                'severity_score': 90,
                'title': '🔴 ARP Spoofing Tespit Edildi!',
                'description': f'IP {ip} için {len(macs)} farklı MAC adresi tespit edildi: {", ".join(macs_str)}',
                'recommendation': 'Statik ARP tablosu kullan. ARP inspection aktifleştir. MITM saldırısı olabilir!',
                'details': {'ip': ip, 'macs': macs_str}
            })
            risk += 30

    # Çok fazla ARP isteği = ARP taraması
    if len(arp_requests) > 100:
        alerts.append({
            'type': 'ARP_SCAN',
            'severity': 'ORTA',
            'severity_score': 50,
            'title': '🟡 ARP Taraması Tespit Edildi',
            'description': f'{len(arp_requests)} ARP isteği. Ağ keşif aktivitesi.',
            'recommendation': 'ARP rate limiting uygula.',
            'details': {'count': len(arp_requests)}
        })
        risk += 10

    return {'alerts': alerts, 'risk': risk}


def detect_dns_anomalies(data):
    """DNS anomali tespiti."""
    alerts = []
    risk = 0

    dns_queries = data.get('dns_queries', [])
    if not dns_queries:
        return {'alerts': alerts, 'risk': risk}

    # Şüpheli domain tespiti
    for query in dns_queries:
        q_lower = query.lower()
        for pattern in MALICIOUS_DOMAIN_PATTERNS:
            if pattern in q_lower:
                alerts.append({
                    'type': 'SUSPICIOUS_DNS',
                    'severity': 'YÜKSEK',
                    'severity_score': 70,
                    'title': '🟠 Şüpheli DNS Sorgusu',
                    'description': f'Şüpheli domain: {query} (kalıp: {pattern})',
                    'recommendation': 'DNS sorgusunu blokla. Kaynak cihazı izole et.',
                    'details': {'domain': query, 'pattern': pattern}
                })
                risk += 15
                break

    # DNS tünelleme tespiti: çok uzun subdomain isimleri
    for query in dns_queries:
        if len(query) > 60:
            alerts.append({
                'type': 'DNS_TUNNEL',
                'severity': 'KRİTİK',
                'severity_score': 85,
                'title': '🔴 DNS Tünelleme Şüphesi',
                'description': f'Anormal uzunlukta DNS sorgusu ({len(query)} karakter): {query[:80]}...',
                'recommendation': 'DNS trafik analizi yap. DNS tünelleme engelleme kuralı ekle.',
                'details': {'domain': query, 'length': len(query)}
            })
            risk += 20

    # Çok fazla benzersiz DNS sorgusu
    unique_dns = len(set(dns_queries))
    if unique_dns > 100:
        alerts.append({
            'type': 'DNS_FLOOD',
            'severity': 'ORTA',
            'severity_score': 55,
            'title': '🟡 Yoğun DNS Aktivitesi',
            'description': f'{unique_dns} benzersiz DNS sorgusu tespit edildi.',
            'recommendation': 'DNS cache poisoning veya DGA (Domain Generation Algorithm) kontrolü yap.',
            'details': {'unique_queries': unique_dns}
        })
        risk += 10

    return {'alerts': alerts, 'risk': risk}


def detect_brute_force(data):
    """Brute force saldırı tespiti."""
    alerts = []
    risk = 0

    dst_ports = data.get('dst_ports', {})
    brute_force_ports = {22: 'SSH', 23: 'Telnet', 3389: 'RDP', 21: 'FTP', 3306: 'MySQL', 5432: 'PostgreSQL'}

    for port, service in brute_force_ports.items():
        count = dst_ports.get(port, 0)
        if count > 50:
            alerts.append({
                'type': 'BRUTE_FORCE',
                'severity': 'KRİTİK' if count > 200 else 'YÜKSEK',
                'severity_score': 90 if count > 200 else 70,
                'title': f'🔴 {service} Brute Force Saldırısı' if count > 200 else f'🟠 Olası {service} Brute Force',
                'description': f'{service} portuna (:{port}) {count} bağlantı girişimi.',
                'recommendation': f'{service} için fail2ban kur. Rate limiting uygula. MFA aktifleştir.',
                'details': {'port': port, 'service': service, 'attempts': count}
            })
            risk += 25 if count > 200 else 15

    return {'alerts': alerts, 'risk': risk}


def detect_ddos_indicators(data):
    """DDoS saldırı belirtileri."""
    alerts = []
    risk = 0

    pps = data.get('packets_per_second', 0)
    total = data.get('total_packets', 0)

    if pps > 1000:
        alerts.append({
            'type': 'DDOS',
            'severity': 'KRİTİK',
            'severity_score': 95,
            'title': '🔴 DDoS Saldırısı Şüphesi',
            'description': f'Saniyede {pps:.0f} paket. Bu normal trafiğin çok üstünde.',
            'recommendation': 'DDoS mitigasyon servisi devreye al. Upstream ISP ile iletişime geç.',
            'details': {'pps': pps, 'total': total}
        })
        risk += 30

    # Çok fazla kaynak IP (distributed)
    src_ips = data.get('src_ips', {})
    if len(src_ips) > 50 and total > 1000:
        alerts.append({
            'type': 'DISTRIBUTED_ATTACK',
            'severity': 'YÜKSEK',
            'severity_score': 75,
            'title': '🟠 Dağıtık Saldırı Belirtisi',
            'description': f'{len(src_ips)} farklı kaynak IP adresi, {total} toplam paket.',
            'recommendation': 'GeoIP tabanlı filtreleme uygula. Anormal IP bloklarını engelle.',
            'details': {'unique_sources': len(src_ips), 'total_packets': total}
        })
        risk += 15

    return {'alerts': alerts, 'risk': risk}


def detect_suspicious_ports(data):
    """Şüpheli port kullanımı tespiti."""
    alerts = []
    risk = 0

    all_ports = set()
    for port_str in data.get('dst_ports', {}).keys():
        try:
            all_ports.add(int(port_str))
        except (ValueError, TypeError):
            all_ports.add(port_str)
    for port_str in data.get('src_ports', {}).keys():
        try:
            all_ports.add(int(port_str))
        except (ValueError, TypeError):
            all_ports.add(port_str)

    for port in all_ports:
        if port in SUSPICIOUS_PORTS:
            alerts.append({
                'type': 'SUSPICIOUS_PORT',
                'severity': 'YÜKSEK',
                'severity_score': 70,
                'title': f'🟠 Şüpheli Port Kullanımı: {port}',
                'description': f'Port {port} ({SUSPICIOUS_PORTS[port]}) trafiği tespit edildi.',
                'recommendation': f'Port {port} trafiğini incele ve gerekirse engelle.',
                'details': {'port': port, 'service': SUSPICIOUS_PORTS[port]}
            })
            risk += 10

    return {'alerts': alerts, 'risk': min(risk, 30)}


def analyze_payloads(data):
    """Şüpheli payload analizi."""
    alerts = []
    risk = 0

    suspicious = data.get('suspicious_payloads', [])
    if suspicious:
        # Grupla
        patterns = Counter(s['pattern'] for s in suspicious)

        # <script> tag'i normal web sayfalarında meşru HTML'dir.
        # Sadece gerçek saldırı kalıpları varsa uyarı ver.
        benign_patterns = {'<script'}
        malicious_patterns = {p for p in patterns if p not in benign_patterns}

        for pattern, count in patterns.most_common(10):
            if pattern in benign_patterns:
                # <script> sadece başka saldırı kalıplarıyla birlikteyse şüpheli
                if not malicious_patterns:
                    continue
            alerts.append({
                'type': 'MALICIOUS_PAYLOAD',
                'severity': 'KRİTİK',
                'severity_score': 90,
                'title': f'🔴 Kötücül Payload Tespit Edildi',
                'description': f'"{pattern}" kalıbı {count} pakette tespit edildi. Olası saldırı vektörü.',
                'recommendation': 'WAF kurallarını güncelle. IPS imzalarını kontrol et. Etkilenen sistemleri izole et.',
                'details': {'pattern': pattern, 'count': count}
            })
            risk += 20

    return {'alerts': alerts, 'risk': min(risk, 40)}


def detect_iot_traffic(data):
    """IoT cihaz trafiği tespiti."""
    alerts = []
    risk = 0

    dst_ports = data.get('dst_ports', {})
    iot_ports = {
        1883: 'MQTT', 8883: 'MQTT/TLS', 5683: 'CoAP',
        502: 'Modbus', 47808: 'BACnet', 20000: 'DNP3',
    }

    for port, proto in iot_ports.items():
        if port in dst_ports:
            alerts.append({
                'type': 'IOT_TRAFFIC',
                'severity': 'ORTA',
                'severity_score': 50,
                'title': f'🟡 IoT Protokolü Tespit Edildi: {proto}',
                'description': f'{proto} trafiği (port {port}) tespit edildi. IoT cihaz iletişimi.',
                'recommendation': f'{proto} trafiğini segmente et. Güvenlik politikası uygula.',
                'details': {'port': port, 'protocol': proto}
            })
            risk += 5

    return {'alerts': alerts, 'risk': min(risk, 15)}


def detect_http_injection(data):
    """HTTP injection / MITM redirect saldırısı tespiti."""
    alerts = []
    risk = 0

    redirects = data.get('http_redirects', [])
    http_requests = data.get('http_requests', [])

    if not redirects and not http_requests:
        return {'alerts': alerts, 'risk': risk}

    # MITM injection tespiti: redirect + exe indirme korelasyonu gerekli
    # Az sayıda redirect (< 10) normal web davranışıdır (login redirect vs.)
    exe_downloads = data.get('exe_downloads', [])
    has_exe = len(exe_downloads) > 0

    if len(redirects) >= 10 or (len(redirects) >= 3 and has_exe):
        # Redirect kaynaklarını analiz et
        redirect_sources = Counter(r['src'] for r in redirects)
        redirect_targets = [r.get('location', '') for r in redirects]
        status_codes = Counter(r['status'] for r in redirects)

        severity = 'KRİTİK' if has_exe else 'YÜKSEK'
        score = 95 if has_exe else 70

        alerts.append({
            'type': 'HTTP_INJECTION',
            'severity': severity,
            'severity_score': score,
            'title': '🔴 HTTP Injection / MITM Saldırısı Tespit Edildi!' if has_exe else '🟠 Şüpheli HTTP Redirect Aktivitesi',
            'description': (
                f'{len(redirects)} HTTP redirect ({dict(status_codes)}) tespit edildi. '
                f'Kaynak IP\'ler: {", ".join(redirect_sources.keys())}. '
                + (f'EXE indirme ile korelasyon: {len(exe_downloads)} şüpheli dosya. '
                   f'Bu, ağ trafiğinin manipüle edildiğine (MITM) işaret eder.' if has_exe
                   else 'Yoğun redirect aktivitesi tespit edildi.')
            ),
            'recommendation': (
                'HTTPS zorunlu kıl. HSTS aktifleştir. '
                'Şüpheli redirect kaynaklarını engelle. '
                'Public Wi-Fi üzerinde VPN kullanımını zorunlu tut.'
            ),
            'details': {
                'redirect_count': len(redirects),
                'sources': dict(redirect_sources),
                'status_codes': dict(status_codes),
                'sample_targets': redirect_targets[:5],
                'exe_correlation': has_exe,
            }
        })
        risk += 35 if has_exe else 15

    # Tek IP'den çok hedefe aynı istek = injection dağıtımı
    if http_requests:
        src_counter = Counter(r['src'] for r in http_requests)
        dst_counter = Counter(r['dst'] for r in http_requests)
        for src_ip, count in src_counter.items():
            targets = set(r['dst'] for r in http_requests if r['src'] == src_ip)
            if len(targets) >= 3 and count >= 5:
                alerts.append({
                    'type': 'HTTP_MASS_INJECTION',
                    'severity': 'YÜKSEK',
                    'severity_score': 85,
                    'title': f'🟠 Toplu HTTP Injection: {src_ip}',
                    'description': (
                        f'{src_ip} adresinden {len(targets)} farklı hedefe '
                        f'{count} HTTP isteği gönderildi. '
                        f'Olası MITM veya watering hole saldırısı.'
                    ),
                    'recommendation': f'IP {src_ip} adresini izole et ve trafiğini incele.',
                    'details': {'src': src_ip, 'target_count': len(targets), 'request_count': count}
                })
                risk += 20

    return {'alerts': alerts, 'risk': min(risk, 50)}


def detect_exe_downloads(data):
    """Şüpheli yürütülebilir dosya indirme tespiti."""
    alerts = []
    risk = 0

    exe_downloads = data.get('exe_downloads', [])
    if not exe_downloads:
        return {'alerts': alerts, 'risk': risk}

    # Her exe indirmesi bir uyarı
    exe_uris = Counter(d['uri'] for d in exe_downloads)
    for uri, count in exe_uris.most_common(10):
        sample = next(d for d in exe_downloads if d['uri'] == uri)
        alerts.append({
            'type': 'EXE_DOWNLOAD',
            'severity': 'KRİTİK',
            'severity_score': 88,
            'title': f'🔴 Şüpheli Dosya İndirme: {uri}',
            'description': (
                f'Yürütülebilir dosya indirmesi tespit edildi: {uri} '
                f'({count} kez). Kaynak: {sample["src"]} → Hedef: {sample["dst"]}. '
                f'HTTP üzerinden exe indirme, malware injection riski taşır.'
            ),
            'recommendation': (
                'HTTPS olmadan exe indirmeyi engelle. '
                'Dosyayı sandbox ortamında analiz et. '
                'Hash kontrolü yap.'
            ),
            'details': {'uri': uri, 'count': count, 'src': sample['src'], 'dst': sample['dst']}
        })
        risk += 15

    return {'alerts': alerts, 'risk': min(risk, 40)}
