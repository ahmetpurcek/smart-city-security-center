"""
Tehdit İstihbaratı Modülü
IP/domain kara listeleri ve tehdit puanlama.
"""

import ipaddress

# Bilinen kötü amaçlı IP aralıkları (örnek)
BLACKLISTED_RANGES = [
    '10.0.0.0/8',       # Private - dış trafikte şüpheli
    '192.168.0.0/16',   # Private
    '172.16.0.0/12',    # Private
]

# Bilinen tehlikeli User-Agent'lar
MALICIOUS_USER_AGENTS = [
    'sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab',
    'gobuster', 'dirbuster', 'hydra', 'medusa',
    'burpsuite', 'metasploit', 'cobalt',
]

# Bilinen kötü amaçlı hash'ler (örnek MD5)
KNOWN_MALWARE_HASHES = {
    'd41d8cd98f00b204e9800998ecf8427e': 'Empty file (şüpheli)',
}


def check_ip_reputation(ip_address):
    """IP adresinin tehdit skorunu kontrol et."""
    result = {
        'ip': ip_address,
        'is_private': False,
        'is_reserved': False,
        'risk_level': 'DÜŞÜK',
        'notes': [],
    }

    try:
        ip = ipaddress.ip_address(ip_address)
        result['is_private'] = ip.is_private
        result['is_reserved'] = ip.is_reserved

        if ip.is_private:
            result['notes'].append('Özel ağ adresi')
        if ip.is_reserved:
            result['notes'].append('Ayrılmış adres bloğu')
            result['risk_level'] = 'ORTA'
        if ip.is_multicast:
            result['notes'].append('Multicast adresi')
        if ip.is_loopback:
            result['notes'].append('Loopback adresi')

    except ValueError:
        result['notes'].append('Geçersiz IP adresi')
        result['risk_level'] = 'BİLGİ'

    return result


def generate_threat_report(parsed_data, anomaly_data):
    """Kapsamlı tehdit raporu oluştur."""
    report = {
        'timestamp': __import__('datetime').datetime.now().isoformat(),
        'executive_summary': '',
        'network_overview': {},
        'threat_assessment': {},
        'recommendations': [],
        'ioc_list': [],   # Indicators of Compromise
    }

    # Ağ genel bakış
    report['network_overview'] = {
        'total_packets': parsed_data.get('total_packets', 0),
        'unique_sources': len(parsed_data.get('src_ips', {})),
        'unique_destinations': len(parsed_data.get('dst_ips', {})),
        'protocols': parsed_data.get('protocols', {}),
        'duration': parsed_data.get('duration_seconds', 0),
        'avg_pps': parsed_data.get('packets_per_second', 0),
    }

    # Tehdit değerlendirmesi
    report['threat_assessment'] = {
        'risk_score': anomaly_data.get('risk_score', 0),
        'threat_level': anomaly_data.get('threat_level', 'BİLGİ'),
        'total_alerts': anomaly_data.get('total_alerts', 0),
        'alert_breakdown': anomaly_data.get('summary', {}),
    }

    # IoC listesi (Indicators of Compromise)
    alerts = anomaly_data.get('alerts', [])
    for alert in alerts:
        if alert.get('severity') in ('KRİTİK', 'YÜKSEK'):
            ioc = {
                'type': alert.get('type', ''),
                'description': alert.get('description', ''),
                'severity': alert.get('severity', ''),
            }
            details = alert.get('details', {})
            if 'ip' in details:
                ioc['indicator'] = details['ip']
                ioc['indicator_type'] = 'IP'
            elif 'domain' in details:
                ioc['indicator'] = details['domain']
                ioc['indicator_type'] = 'Domain'
            elif 'port' in details:
                ioc['indicator'] = str(details['port'])
                ioc['indicator_type'] = 'Port'
            report['ioc_list'].append(ioc)

    # Öneriler
    risk = anomaly_data.get('risk_score', 0)
    if risk >= 80:
        report['recommendations'] = [
            '🚨 ACİL: Ağ segmentasyonunu kontrol et ve şüpheli trafiği izole et',
            '🔒 Tüm firewall kurallarını gözden geçir',
            '📊 SIEM sisteminde korelasyon kuralları oluştur',
            '🔄 Tüm kritik sistem şifrelerini değiştir',
            '📱 Olay müdahale ekibini bilgilendir',
        ]
    elif risk >= 50:
        report['recommendations'] = [
            '⚠️ Şüpheli IP adreslerini izle',
            '🔍 Log analizi derinleştir',
            '🛡️ IDS/IPS imzalarını güncelle',
            '📋 Güvenlik politikalarını gözden geçir',
        ]
    else:
        report['recommendations'] = [
            '✅ Rutin güvenlik taramalarına devam et',
            '📊 Trafik baseline\'ını güncelle',
            '🔄 Güvenlik yamalarını kontrol et',
        ]

    # Yönetici özeti
    report['executive_summary'] = (
        f"Analiz edilen trafik {report['network_overview']['total_packets']} paket içermektedir. "
        f"Toplam {report['threat_assessment']['total_alerts']} güvenlik uyarısı tespit edilmiştir. "
        f"Genel risk seviyesi: {report['threat_assessment']['threat_level']} "
        f"(Skor: {report['threat_assessment']['risk_score']}/100)."
    )

    return report
