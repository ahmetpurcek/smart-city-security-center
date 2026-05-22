"""
Akıllı Şehir Altyapı İzleme Modülü
Belediye public Wi-Fi, akıllı kamera ve IoT cihaz güvenliği.
"""

import subprocess
import re
import os
import time
import random
from datetime import datetime, timedelta
from collections import Counter

# ==================== ZONE / BÖLGE TANIMLARI ====================

CITY_ZONES = [
    {
        'id': 'meydan_wifi_1',
        'name': 'Cumhuriyet Meydanı Wi-Fi',
        'type': 'public_wifi',
        'icon': '📶',
        'location': 'Cumhuriyet Meydanı',
        'devices': ['AP-MEYDAN-01', 'AP-MEYDAN-02', 'AP-MEYDAN-03'],
        'expected_ssid': 'Belediye_Free_WiFi',
        'subnet': '10.10.1.0/24',
    },
    {
        'id': 'park_wifi',
        'name': 'Şehir Parkı Wi-Fi',
        'type': 'public_wifi',
        'icon': '📶',
        'location': 'Atatürk Parkı',
        'devices': ['AP-PARK-01', 'AP-PARK-02'],
        'expected_ssid': 'Belediye_Free_WiFi',
        'subnet': '10.10.2.0/24',
    },
    {
        'id': 'kamera_agi',
        'name': 'Akıllı Kamera Ağı',
        'type': 'camera',
        'icon': '📹',
        'location': 'Şehir Geneli',
        'devices': ['CAM-01', 'CAM-02', 'CAM-03', 'CAM-04', 'CAM-05',
                     'CAM-06', 'CAM-07', 'CAM-08'],
        'subnet': '10.20.1.0/24',
    },
    {
        'id': 'iot_sensor',
        'name': 'IoT Sensör Ağı',
        'type': 'iot',
        'icon': '🌡️',
        'location': 'Altyapı',
        'devices': ['SENSOR-HAVA-01', 'SENSOR-TRAFIK-01', 'SENSOR-AYDINLATMA-01',
                     'SENSOR-PARK-01', 'SENSOR-SU-01'],
        'subnet': '10.30.1.0/24',
    },
    {
        'id': 'belediye_lan',
        'name': 'Belediye İç Ağ',
        'type': 'internal',
        'icon': '🏛️',
        'location': 'Belediye Binası',
        'devices': ['SW-CORE-01', 'FW-MAIN-01', 'SRV-DB-01', 'SRV-WEB-01'],
        'subnet': '192.168.1.0/24',
    },
]


# ==================== WI-FI GÜVENLİK TEHDİTLERİ ====================

PUBLIC_WIFI_THREATS = {
    'rogue_ap': {
        'name': 'Sahte Erişim Noktası (Rogue AP)',
        'severity': 'KRİTİK',
        'score': 95,
        'desc': 'Yetkisiz erişim noktası tespit edildi. Saldırgan kullanıcı trafiğini yakalıyor olabilir.',
        'action': 'AP\'yi derhal devre dışı bırak. MAC adresini kara listeye ekle. Kullanıcıları uyar.',
    },
    'evil_twin': {
        'name': 'Evil Twin Saldırısı',
        'severity': 'KRİTİK',
        'score': 95,
        'desc': 'Belediye SSID\'sini taklit eden sahte AP tespit edildi. MITM saldırısı riski.',
        'action': 'Sahte AP\'yi lokalize et ve fiziksel olarak kaldır. WIDS alarmı oluştur.',
    },
    'deauth_attack': {
        'name': 'Deauth Saldırısı',
        'severity': 'YÜKSEK',
        'score': 80,
        'desc': 'Yoğun deauthentication frame\'leri tespit edildi. Kullanıcılar ağdan düşürülüyor.',
        'action': '802.11w (PMF) aktifleştir. Saldırı kaynağını tespit et.',
    },
    'mitm': {
        'name': 'MITM (Ortadaki Adam) Saldırısı',
        'severity': 'KRİTİK',
        'score': 90,
        'desc': 'ARP spoofing veya DNS hijacking ile kullanıcı trafiği dinleniyor.',
        'action': 'Client isolation aktifleştir. ARP inspection uygula. VPN zorunlu kıl.',
    },
    'unauthorized_device': {
        'name': 'Yetkisiz Cihaz',
        'severity': 'ORTA',
        'score': 55,
        'desc': 'Bilinmeyen cihaz altyapı ağına bağlanmaya çalışıyor.',
        'action': '802.1X authentication uygula. MAC filtering kontrol et.',
    },
    'camera_offline': {
        'name': 'Kamera Çevrimdışı',
        'severity': 'YÜKSEK',
        'score': 70,
        'desc': 'Akıllı kamera yanıt vermiyor. Fiziksel sabotaj veya ağ kesintisi olabilir.',
        'action': 'Fiziksel kontrol yap. Ağ bağlantısını doğrula. Yedek kayıt sistemini devreye al.',
    },
    'iot_anomaly': {
        'name': 'IoT Anormal Trafik',
        'severity': 'YÜKSEK',
        'score': 75,
        'desc': 'IoT sensör normalin dışında trafik üretiyor. Botnet veya veri sızıntısı olabilir.',
        'action': 'Cihazı izole et. Firmware güncelle. Trafik analizi yap.',
    },
    'bandwidth_abuse': {
        'name': 'Bant Genişliği Suistimali',
        'severity': 'DÜŞÜK',
        'score': 35,
        'desc': 'Tek kullanıcı aşırı bant genişliği tüketiyor. Torrent veya büyük dosya transferi.',
        'action': 'QoS politikası uygula. Kullanıcı başı bant genişliği limiti koy.',
    },
}


def discover_real_zones():
    """Gerçek ağ verilerini bul ve orijinal CITY_ZONES görünümüne giydir."""
    real_nets = []
    try:
        import ipaddress
        # Arayüzleri bul (lo hariç)
        ip_out = subprocess.run(['ip', '-o', '-4', 'addr', 'show'], capture_output=True, text=True).stdout
        interfaces = {}
        for line in ip_out.split('\n'):
            parts = line.split()
            if len(parts) >= 4 and parts[1] != 'lo':
                iface = parts[1]
                ip_cidr = parts[3]
                interfaces[iface] = ip_cidr
                
                # Ağa ping atarak (broadcast) diğer cihazları ARP tablosuna düşmeye zorla
                try:
                    net = ipaddress.IPv4Interface(ip_cidr).network
                    bcast = str(net.broadcast_address)
                    subprocess.run(['ping', '-c', '1', '-b', '-W', '1', bcast], capture_output=True, timeout=2)
                except Exception:
                    pass

        arp_out = subprocess.run(['arp', '-n'], capture_output=True, text=True).stdout
        arp_by_iface = {}
        for line in arp_out.split('\n'):
            parts = line.split()
            if len(parts) >= 5 and '.' in parts[0]:
                ip, mac, iface = parts[0], parts[2], parts[-1]
                if mac != '(incomplete)':
                    arp_by_iface.setdefault(iface, []).append(ip)

        for iface, ip_cidr in interfaces.items():
            devices = arp_by_iface.get(iface, [])
            my_ip = ip_cidr.split('/')[0]
            if my_ip not in devices:
                devices.append(my_ip)
            
            ntype = 'eth'
            if any(w in iface for w in ['wl', 'wifi', 'wlan']):
                ntype = 'wifi'
            elif any(w in iface for w in ['docker', 'br-', 'vbox', 'vm', 'virbr']):
                ntype = 'vm'
                
            real_nets.append({
                'type': ntype,
                'subnet': ip_cidr,
                'devices': devices,
                'iface': iface
            })

        # Sanal Makine (VM) Tespiti
        vm_out = subprocess.run(['ps', 'aux'], capture_output=True, text=True).stdout
        vms = []
        for line in vm_out.split('\n'):
            if 'VirtualBoxVM' in line and '--comment' in line:
                try:
                    name = line.split('--comment')[1].split()[0]
                    vms.append(name)
                except:
                    pass
            elif 'qemu-system' in line and '-name' in line:
                try:
                    name = line.split('-name')[1].split()[0]
                    vms.append(name)
                except:
                    pass
        
        for vm in vms:
            real_nets.append({
                'type': 'vm',
                'subnet': f'VM NAT ({vm})',
                'devices': ['VM-Istemci-01'],
                'iface': f'vm_{vm}'
            })

    except Exception:
        pass

    # Şimdi gerçek verileri CITY_ZONES şablonuna haritalayalım
    zones = []
    for cz in CITY_ZONES:
        zones.append(dict(cz))
        
    wifi_nets = [n for n in real_nets if n['type'] == 'wifi']
    vm_nets = [n for n in real_nets if n['type'] == 'vm']
    eth_nets = [n for n in real_nets if n['type'] == 'eth']
    
    # 1. Cumhuriyet Meydanı Wi-Fi (İlk Wi-Fi)
    if wifi_nets:
        net = wifi_nets.pop(0)
        zones[0]['subnet'] = net['subnet']
        zones[0]['devices'] = net['devices']
    else:
        zones[0]['devices'] = []
        zones[0]['subnet'] = ''

    # 2. Şehir Parkı Wi-Fi (İkinci Wi-Fi veya boş)
    if wifi_nets:
        net = wifi_nets.pop(0)
        zones[1]['subnet'] = net['subnet']
        zones[1]['devices'] = net['devices']
    else:
        zones[1]['devices'] = []
        zones[1]['subnet'] = ''

    # 3. Akıllı Kamera Ağı (İlk VM)
    if vm_nets:
        net = vm_nets.pop(0)
        zones[2]['subnet'] = net['subnet']
        zones[2]['devices'] = net['devices']
    else:
        zones[2]['devices'] = []
        zones[2]['subnet'] = ''

    # 4. IoT Sensör Ağı (İkinci VM veya boş)
    if vm_nets:
        net = vm_nets.pop(0)
        zones[3]['subnet'] = net['subnet']
        zones[3]['devices'] = net['devices']
    else:
        zones[3]['devices'] = []
        zones[3]['subnet'] = ''

    # 5. Belediye İç Ağ (Ethernet veya kalan herhangi bir ağ)
    leftovers = eth_nets + wifi_nets + vm_nets
    if leftovers:
        net = leftovers.pop(0)
        zones[4]['subnet'] = net['subnet']
        zones[4]['devices'] = net['devices']
    else:
        zones[4]['devices'] = []
        zones[4]['subnet'] = ''

    return zones


def get_zone_status():
    """Tüm zone'ların durumunu döndür."""
    zones = []
    real_zones = discover_real_zones()
    for zone in real_zones:
        z = dict(zone)
        z['device_count'] = len(zone['devices'])
        # Gerçek ağ tespiti yap
        z['network_info'] = scan_zone_network(zone)
        z['threats'] = detect_zone_threats(zone)
        z['status'] = 'critical' if any(t['severity'] == 'KRİTİK' for t in z['threats']) \
            else 'warning' if z['threats'] else 'healthy'
        zones.append(z)
    return zones


def scan_zone_network(zone):
    """Zone ağ bilgilerini topla."""
    info = {
        'connected_clients': 0,
        'active_devices': 0,
        'rogue_aps': [],
        'wifi_networks': [],
    }

    # Gerçek Wi-Fi taraması (iwlist/iw scan)
    if zone['type'] == 'public_wifi':
        info['wifi_networks'] = scan_wifi_networks()
        # Sahte SSID kontrolü
        expected = zone.get('expected_ssid', '')
        for net in info['wifi_networks']:
            if net['ssid'] == expected and net.get('suspicious', False):
                info['rogue_aps'].append(net)

    # ARP tablosundan bağlı cihazları say
    info['connected_clients'] = count_arp_clients(zone.get('subnet', ''))

    return info


# Basit cache — aynı dashboard yüklemesinde tekrarlı taramaları önler
_wifi_scan_cache = {'data': None, 'ts': 0}


def scan_wifi_networks():
    """Çevredeki Wi-Fi ağlarını tara (nmcli kullanarak)."""
    if _wifi_scan_cache['data'] is not None and time.time() - _wifi_scan_cache['ts'] < 5:
        return _wifi_scan_cache['data']

    networks = []
    try:
        result = subprocess.run(
            ['nmcli', '-t', '-f', 'BSSID,SSID,CHAN,SIGNAL,SECURITY', 'dev', 'wifi', 'list'],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode != 0 or not result.stdout:
            return networks

        for line in result.stdout.split('\n'):
            line = line.strip()
            if not line: continue
            
            # Escape edilmiş ':' karakterlerini (nmcli -t formatı) geçici olarak değiştir
            safe_line = line.replace(r'\:', '|||')
            parts = safe_line.split(':')
            if len(parts) >= 5:
                bssid = parts[0].replace('|||', ':')
                ssid = parts[1].replace('|||', ':')
                
                # nmcli Sinyal gücünü % olarak verir. dBm'ye kabaca çevirelim (0% = -100dBm, 100% = -50dBm)
                try:
                    signal_percent = int(parts[3])
                    signal_dbm = -100 + (signal_percent / 2)
                except ValueError:
                    signal_dbm = -80
                    
                enc = parts[4].replace('|||', ':')
                encryption = 'Open' if not enc or enc == '--' else enc
                
                networks.append({
                    'bssid': bssid,
                    'ssid': ssid,
                    'signal': int(signal_dbm),
                    'channel': int(parts[2]) if parts[2].isdigit() else 0,
                    'encryption': encryption,
                    'suspicious': False
                })

        # Şüpheli AP tespiti - aynı SSID farklı BSSID ve şifresiz olanlar
        ssid_groups = {}
        for net in networks:
            if net['ssid']:
                ssid_groups.setdefault(net['ssid'], []).append(net)
        for ssid, nets in ssid_groups.items():
            if len(nets) > 1:
                for n in nets:
                    if n['encryption'] == 'Open':
                        n['suspicious'] = True
    except Exception:
        pass

    _wifi_scan_cache['data'] = networks
    _wifi_scan_cache['ts'] = time.time()
    return networks


def count_arp_clients(subnet):
    """ARP tablosundan bağlı istemci sayısı."""
    try:
        result = subprocess.run(['arp', '-n'], capture_output=True, text=True, timeout=5)
        if result.stdout:
            count = 0
            prefix = subnet.rsplit('.', 1)[0] if subnet else ''
            for line in result.stdout.split('\n'):
                if prefix and prefix in line:
                    count += 1
                elif not prefix:
                    count += 1
            return max(count - 1, 0)  # header satırını çıkar
    except Exception:
        pass
    return 0


def detect_zone_threats(zone):
    """Zone'a özel tehdit tespiti."""
    threats = []

    # Demo reset: baskılama aktifse boş dön — ama temizlemeden sonra yeni tehdit geldiyse baskılamayı kaldır
    try:
        sup_path = '/tmp/alerts_suppressed_until'
        if os.path.exists(sup_path):
            with open(sup_path) as sf:
                suppress_until = float(sf.read().strip())
            if time.time() < suppress_until:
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
                    return []  # Temizleme aktif, yeni tehdit yok
    except Exception:
        pass

    # Aktif Nmap / Ağ Taraması (Süreç İzleyici Tarafından Bulunan)
    if os.path.exists('/tmp/detected_attacks.log'):
        try:
            with open('/tmp/detected_attacks.log', 'r') as f:
                attack_lines = f.readlines()
            
            zone_ips = zone.get('devices', [])
            
            for line in reversed(attack_lines):
                if not line.strip(): continue
                parts = line.strip().split('|', 2)
                if len(parts) >= 3:
                    attack_name = parts[1]
                    raw_cmd = parts[2]
                    
                    # Remote IP'yi ham komuttan da çıkar (Meterpreter için)
                    hedef_ip = ''
                    if '-> Hedef:' in raw_cmd:
                        hedef_ip = raw_cmd.split('-> Hedef:')[-1].strip()
                    
                    # Eğer nmap komutu bu bölgedeki bir IP'yi veya alt ağı içeriyorsa
                    zone_subnet_prefix = zone.get('subnet', '').rsplit('.', 1)[0]
                    in_zone = (
                        any(ip in raw_cmd for ip in zone_ips)
                        or (zone_subnet_prefix and zone_subnet_prefix in raw_cmd)
                        or (hedef_ip and any(ip in hedef_ip for ip in zone_ips))
                        or (hedef_ip and zone_subnet_prefix and zone_subnet_prefix in hedef_ip)
                    )
                    
                    # Meterpreter / MSF için kamera bölgesi özel kural:
                    # Eğer Meterpreter session varsa ve bölge kamera bölgesiyse + hedef IP bölgede değilse bile göster
                    if zone['type'] == 'camera' and ('meterpreter' in attack_name.lower() or 'metasploit' in attack_name.lower() or 'webcam' in attack_name.lower()):
                        in_zone = True
                    if in_zone:
                        is_exploit = any(k in attack_name.lower() for k in ['meterpreter', 'session', 'webcam', 'exploit', 'force'])
                        severity = 'KRİTİK' if is_exploit else 'YÜKSEK'
                        score = 95 if is_exploit else 75
                        icon = '🔴' if severity == 'KRİTİK' else '🟠'
                        desc = 'Bu bölgeye sızma saldırısı tespit edildi.'
                        if 'webcam' in attack_name.lower():
                            desc = 'Kamera/Webcam stream ele geçirilmiş olabilir!'
                        elif not is_exploit:
                            desc = 'Bu bölgede aktif zafiyet ve port taraması yapılıyor.'
                            
                        threats.append({
                            'severity': severity,
                            'severity_score': score,
                            'name': f'{icon} Aktif Hedefleme: {attack_name}',
                            'desc': desc,
                            'details': f'{raw_cmd[:120]}',
                            'action': 'Bağlantıyı hemen kesin. Firewall’dan kaynaklanan IP’yi bloklayın.',
                            'zone': zone['name']
                        })
                        break
        except Exception:
            pass

    if zone['type'] == 'public_wifi':
        threats.extend(detect_wifi_threats(zone))
    elif zone['type'] == 'camera':
        threats.extend(detect_camera_threats(zone))
    elif zone['type'] == 'iot':
        threats.extend(detect_iot_threats(zone))

    return threats


def detect_wifi_threats(zone):
    """Public Wi-Fi tehditleri tespit et."""
    threats = []
    net_info = scan_wifi_networks()

    expected_ssid = zone.get('expected_ssid', '')

    # 1. Evil Twin / Rogue AP tespiti (Sadece beklenen SSID varsa)
    if expected_ssid:
        matching = [n for n in net_info if n['ssid'] == expected_ssid]
        if len(matching) > len(zone['devices']):
            extra = len(matching) - len(zone['devices'])
            threat = dict(PUBLIC_WIFI_THREATS['evil_twin'])
            threat['zone'] = zone['name']
            threat['details'] = f'{extra} adet fazla AP "{expected_ssid}" SSID yayınlıyor'
            threats.append(threat)

    # 2. Açık ağ kontrolü (şifresiz AP'ler)
    safe_ssids = [expected_ssid, 'EBB_BILIM_MERKEZI']
    
    open_nets = [n for n in net_info if n['encryption'] == 'Open' and n['ssid']]
    for net in open_nets:
        if net['ssid'] not in safe_ssids:
            threat = dict(PUBLIC_WIFI_THREATS['rogue_ap'])
            threat['zone'] = zone['name']
            threat['details'] = f'Açık ağ: "{net["ssid"]}" (BSSID: {net["bssid"]})'
            threats.append(threat)

    # 3. Deauth saldırısı - dmesg/journal'dan Wi-Fi disconnect pattern'i
    try:
        result = subprocess.run(
            ['journalctl', '-u', 'NetworkManager', '--no-pager', '-n', '100', '--since', '1 hour ago'],
            capture_output=True, text=True, timeout=5
        )
        deauth_count = 0
        for line in (result.stdout or '').split('\n'):
            if any(w in line.lower() for w in ['deauthentication', 'disassociat', 'disconnected from']):
                deauth_count += 1
        if deauth_count >= 5:
            threat = dict(PUBLIC_WIFI_THREATS['deauth_attack'])
            threat['zone'] = zone['name']
            threat['details'] = f'Son 1 saatte {deauth_count} deauth/disconnect olayı'
            threats.append(threat)
    except Exception:
        pass

    # 4. MITM / ARP Spoofing - ARP tablosundan aynı IP farklı MAC kontrolü
    try:
        result = subprocess.run(['arp', '-n'], capture_output=True, text=True, timeout=5)
        ip_to_mac = {}
        for line in (result.stdout or '').split('\n'):
            parts = line.split()
            if len(parts) >= 3 and '.' in parts[0]:
                ip, mac = parts[0], parts[2]
                if mac != '(incomplete)':
                    if ip in ip_to_mac and ip_to_mac[ip] != mac:
                        threat = dict(PUBLIC_WIFI_THREATS['mitm'])
                        threat['zone'] = zone['name']
                        threat['details'] = f'IP {ip} için 2 farklı MAC: {ip_to_mac[ip]} ve {mac}'
                        threats.append(threat)
                    ip_to_mac[ip] = mac
    except Exception:
        pass

    # 5. Yetkisiz cihaz - bilinen MAC prefix dışında bağlanan cihazlar
    try:
        result = subprocess.run(['arp', '-n'], capture_output=True, text=True, timeout=5)
        subnet_prefix = zone.get('subnet', '').rsplit('.', 1)[0]
        unknown_count = 0
        for line in (result.stdout or '').split('\n'):
            parts = line.split()
            if len(parts) >= 3 and subnet_prefix and subnet_prefix in parts[0]:
                unknown_count += 1
        if unknown_count > 20:
            threat = dict(PUBLIC_WIFI_THREATS['unauthorized_device'])
            threat['zone'] = zone['name']
            threat['details'] = f'{unknown_count} cihaz subnet {subnet_prefix}.x üzerinde tespit edildi'
            threats.append(threat)
    except Exception:
        pass

    return threats


def detect_camera_threats(zone):
    """Kamera ağı tehdit tespiti - ping ile erişilebilirlik kontrolü."""
    threats = []
    subnet_prefix = zone.get('subnet', '').rsplit('.', 1)[0]

    # Kamera subnet'indeki cihazlara hızlı ping
    # Gerçek ortamda her kamera IP'si kontrol edilir
    # Burada ARP tablosundan subnet'teki cihaz sayısını kontrol ediyoruz
    expected_count = len(zone['devices'])
    # Eğer bu bir Sanal Makine ağı ise (süreç üzerinden bulunduysa), aktif kabul et.
    if zone.get('subnet', '').startswith('VM NAT'):
        actual_count = expected_count
    else:
        actual_count = count_arp_clients(zone.get('subnet', ''))

    if actual_count < expected_count and expected_count > 0:
        offline = expected_count - actual_count
        threat = dict(PUBLIC_WIFI_THREATS['camera_offline'])
        threat['zone'] = zone['name']
        threat['details'] = f'{offline}/{expected_count} kamera yanıt vermiyor (subnet: {subnet_prefix}.x)'
        threats.append(threat)

    return threats


def detect_iot_threats(zone):
    """IoT sensör tehditleri - anormal trafik ve erişilebilirlik."""
    threats = []

    # IoT cihazların ağda olup olmadığını kontrol et
    expected_count = len(zone['devices'])
    if zone.get('subnet', '').startswith('VM NAT'):
        actual_count = expected_count
    else:
        actual_count = count_arp_clients(zone.get('subnet', ''))

    # IoT protokol portlarının açık olup olmadığını kontrol et
    try:
        result = subprocess.run(['ss', '-tuln'], capture_output=True, text=True, timeout=5)
        iot_ports = {'1883': 'MQTT', '5683': 'CoAP', '502': 'Modbus'}
        for port, proto in iot_ports.items():
            if f':{port}' in (result.stdout or ''):
                threat = dict(PUBLIC_WIFI_THREATS['iot_anomaly'])
                threat['zone'] = zone['name']
                threat['severity'] = 'BİLGİ'
                threat['score'] = 30
                threat['details'] = f'{proto} portu ({port}) aktif - IoT iletişimi tespit edildi'
                threats.append(threat)
    except Exception:
        pass

    return threats



# ==================== KAMU İSTATİSTİKLERİ ====================

def get_public_wifi_stats():
    """Public Wi-Fi kullanım istatistikleri."""
    # Gerçek ağ verilerinden
    clients = count_arp_clients('')
    wifi_nets = scan_wifi_networks()
    real_zones = discover_real_zones()

    return {
        'total_zones': len([z for z in real_zones if z['type'] == 'public_wifi' and len(z['devices']) > 0]),
        'total_aps': sum(len(z['devices']) for z in real_zones if z['type'] == 'public_wifi') + len(wifi_nets),
        'connected_clients': clients,
        'nearby_networks': len(wifi_nets),
        'open_networks': len([n for n in wifi_nets if n['encryption'] == 'Open']),
        'camera_count': sum(len(z['devices']) for z in real_zones if z['type'] == 'camera'),
        'iot_count': sum(len(z['devices']) for z in real_zones if z['type'] == 'iot'),
        'networks': wifi_nets[:20],
    }


def get_full_dashboard():
    """Tam dashboard verisi."""
    from analyzer.log_analyzer import analyze_all_logs

    log_analysis = analyze_all_logs()
    wifi_stats = get_public_wifi_stats()
    zones = get_zone_status()

    # Eğer bir saldırı (Nmap vb.) bir bölgeye atanmışsa (Zone Threat), genel log uyarılarından çıkar (Mükerrer olmaması için)
    zone_attack_names = set()
    for z in zones:
        for t in z.get('threats', []):
            if 'Aktif Hedefleme: ' in t['name']:
                atk_name = t['name'].split('Aktif Hedefleme: ')[-1].strip()
                zone_attack_names.add(atk_name)

    filtered_alerts = []
    for a in log_analysis.get('alerts', []):
        if a.get('type') == 'ACTIVE_SCAN':
            # a['title'] formatı "🔴 Meterpreter Session" veya "🟠 Nmap Ağ/Port Taraması" şeklinde
            base_name = a['title'][2:].strip()
            if base_name in zone_attack_names:
                continue
        filtered_alerts.append(a)
    
    log_analysis['alerts'] = filtered_alerts
    log_analysis['total_alerts'] = len(filtered_alerts)

    # Zone bazlı toplam tehdit
    total_zone_threats = sum(len(z['threats']) for z in zones)
    total_alerts = log_analysis['total_alerts'] + total_zone_threats

    return {
        'total_alerts': total_alerts,
        'zones': zones,
        'wifi_stats': wifi_stats,
        'log_analysis': log_analysis,
        'summary': {
            'critical': sum(1 for a in filtered_alerts if a.get('severity') == 'KRİTİK') + sum(1 for z in zones for t in z['threats'] if t.get('severity') == 'KRİTİK'),
            'high': sum(1 for a in filtered_alerts if a.get('severity') == 'YÜKSEK') + sum(1 for z in zones for t in z['threats'] if t.get('severity') == 'YÜKSEK'),
            'medium': sum(1 for a in filtered_alerts if a.get('severity') == 'ORTA') + sum(1 for z in zones for t in z['threats'] if t.get('severity') == 'ORTA'),
            'low': sum(1 for a in filtered_alerts if a.get('severity') == 'DÜŞÜK') + sum(1 for z in zones for t in z['threats'] if t.get('severity') == 'DÜŞÜK'),
            'info': sum(1 for a in filtered_alerts if a.get('severity') == 'BİLGİ'),
        },
        'timestamp': datetime.now().isoformat(),
    }
