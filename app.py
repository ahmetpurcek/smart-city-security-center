"""
Akıllı Şehir Siber Güvenlik Agent - Flask API
Belediye Public Wi-Fi, Akıllı Kamera ve IoT Altyapısı Güvenliği
"""

from flask import Flask, render_template, jsonify, request
import os
from analyzer.log_analyzer import analyze_all_logs, collect_all_logs
from analyzer.smart_city import get_full_dashboard, get_zone_status, get_public_wifi_stats
from analyzer.vuln_scanner import quick_nmap_scan, get_scan_history
from analyzer.threat_intel import check_ip_reputation
import subprocess
import threading
import time
from datetime import datetime

# --- Arka Plan Süreç + Bağlantı İzleyici (Nmap, MSF, Webcam vs.) ---
def attack_process_monitor():
    while True:
        try:
            out = subprocess.run(['ps', 'aux'], capture_output=True, text=True).stdout
            detected = []
            for line in out.split('\n'):
                l_lower = line.lower()
                if 'grep' in l_lower: continue
                
                if ' nmap ' in l_lower or l_lower.endswith('nmap'):
                    detected.append(('Nmap Ağ/Port Taraması', line.strip()))
                elif 'sqlmap' in l_lower:
                    detected.append(('SQLMap Veritabanı Taraması', line.strip()))
                elif 'dirb ' in l_lower or 'gobuster ' in l_lower or 'ffuf ' in l_lower:
                    detected.append(('Web Dizin Taraması (Dirb/Gobuster)', line.strip()))
                elif 'nikto' in l_lower:
                    detected.append(('Nikto Web Zafiyet Taraması', line.strip()))
                elif 'hydra ' in l_lower or 'medusa ' in l_lower:
                    detected.append(('Brute Force Saldırısı (Hydra/Medusa)', line.strip()))
                elif 'msfconsole' in l_lower or 'metasploit' in l_lower:
                    detected.append(('Metasploit Framework', line.strip()))

            # Aktif network bağlantılarını kontrol et (Meterpreter session)
            ss_out = subprocess.run(['ss', '-tnp', '--no-header'], capture_output=True, text=True).stdout
            for conn_line in ss_out.split('\n'):
                cl = conn_line.strip()
                if not cl or 'estab' not in cl.lower(): continue
                # Ruby/MSF process + kurulmuş bağlantı
                if 'ruby' in cl.lower() or 'msf' in cl.lower() or 'msfconsole' in cl.lower():
                    # Format: ESTAB  0  128  local_ip:port  remote_ip:port  users:...
                    tokens = cl.split()
                    # Uzak IP:PORT genellikle 5. token (index 4)
                    remote_addr = ''
                    for tok in tokens:
                        if ':' in tok and '.' in tok.rsplit(':',1)[0] and 'users' not in tok:
                            remote_addr = tok
                    remote_ip = remote_addr.rsplit(':', 1)[0] if remote_addr else ''
                    
                    attack_label = 'Meterpreter Remote Access Session'
                    if 'webcam' in ss_out.lower() or any(p in cl for p in ['554', '8080', '8554']):
                        attack_label = 'Meterpreter Webcam Stream (Yetkisiz Kamera Erişimi)'
                    detected.append((attack_label, f'{cl} -> Hedef: {remote_ip}'))
                    break

            if detected:
                with open('/tmp/detected_attacks.log', 'a') as f:
                    for d, raw_line in detected:
                        f.write(f"{datetime.now().isoformat()}|{d}|{raw_line}\n")
        except Exception:
            pass
        time.sleep(1.5)

monitor_thread = threading.Thread(target=attack_process_monitor, daemon=True)
monitor_thread.start()
# -------------------------------------------------------------------

app = Flask(__name__)
app.secret_key = os.urandom(24)


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/dashboard')
def api_dashboard():
    """Tam dashboard verisi - zone'lar + log analizi."""
    return jsonify(get_full_dashboard())


@app.route('/api/zones')
def api_zones():
    """Zone durumlarını getir."""
    return jsonify({'zones': get_zone_status()})


@app.route('/api/wifi/stats')
def api_wifi_stats():
    """Wi-Fi istatistikleri."""
    return jsonify(get_public_wifi_stats())


@app.route('/api/logs/analyze')
def api_analyze_logs():
    """Sistem loglarını analiz et."""
    return jsonify(analyze_all_logs())


@app.route('/api/logs/raw/<source>')
def api_raw_logs(source):
    """Ham log satırlarını getir."""
    logs = collect_all_logs()
    if source in logs:
        return jsonify({'lines': logs[source], 'count': len(logs[source])})
    return jsonify({'error': 'Geçersiz kaynak'}), 404


@app.route('/api/scan', methods=['POST'])
def api_scan():
    """Zafiyet taraması."""
    data = request.get_json() or {}
    target = data.get('target', '127.0.0.1')
    import ipaddress
    try:
        ip = ipaddress.ip_address(target)
        if not (ip.is_private or ip.is_loopback):
            return jsonify({'error': 'Sadece özel ağ adreslerine tarama yapılabilir'}), 403
    except ValueError:
        return jsonify({'error': 'Geçersiz IP adresi'}), 400
    return jsonify(quick_nmap_scan(target))


@app.route('/api/scan/history')
def api_scan_history():
    return jsonify({'scans': get_scan_history()})

@app.route('/api/clear-alerts', methods=['POST'])
def api_clear_alerts():
    """Demo için tüm uyarıları sıfırla."""
    try:
        import os, time
        if os.path.exists('/tmp/detected_attacks.log'):
            os.remove('/tmp/detected_attacks.log')
        # Uyarıları 10 dakika baskıla (demo reset)
        suppress_until = time.time() + 600
        with open('/tmp/alerts_suppressed_until', 'w') as f:
            f.write(str(suppress_until))
        return jsonify({'success': True, 'suppressed_until': suppress_until})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/pcap/upload', methods=['POST'])
def api_pcap_upload():
    """PCAP dosyası yükle ve analiz et."""
    from analyzer.pcap_parser import parse_pcap_scapy
    from analyzer.anomaly_detector import detect_anomalies
    from werkzeug.utils import secure_filename

    if 'file' not in request.files:
        return jsonify({'error': 'Dosya bulunamadı'}), 400

    f = request.files['file']
    if f.filename == '':
        return jsonify({'error': 'Dosya seçilmedi'}), 400

    fname = secure_filename(f.filename)
    if not (fname.endswith('.pcap') or fname.endswith('.pcapng')):
        return jsonify({'error': 'Sadece .pcap veya .pcapng dosyaları desteklenir'}), 400

    pcap_dir = os.path.join(os.path.dirname(__file__), 'pcap_files')
    os.makedirs(pcap_dir, exist_ok=True)
    save_path = os.path.join(pcap_dir, fname)
    f.save(save_path)

    # Magic bytes kontrolü — gerçek PCAP mi?
    # PCAP: d4 c3 b2 a1 veya a1 b2 c3 d4
    # PCAPng: 0a 0d 0d 0a
    try:
        with open(save_path, 'rb') as fb:
            header = fb.read(4)
        valid_magic = header in (
            b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
            b'\x0a\x0d\x0d\x0a',
            b'\xd4\xc3\xb2\xa1'[::-1],
        )
        if not valid_magic:
            os.remove(save_path)
            return jsonify({
                'error': f'"{fname}" geçerli bir PCAP/PCAPng dosyası değil. '
                         'Wireshark veya tcpdump ile kaydedilmiş gerçek bir yakalama dosyası yükleyin.'
            }), 400
    except Exception as e:
        return jsonify({'error': f'Dosya okunamadı: {str(e)}'}), 500

    try:
        parsed = parse_pcap_scapy(save_path, max_packets=10000)
        if not parsed:
            return jsonify({'error': 'PCAP ayrıştırılamadı. Dosya bozuk olabilir.'}), 500
        anomalies = detect_anomalies(parsed)
        return jsonify({
            'filename': fname,
            'parsed': parsed,
            'anomalies': anomalies
        })
    except Exception as e:
        return jsonify({'error': f'Analiz hatası: {str(e)}'}), 500


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
