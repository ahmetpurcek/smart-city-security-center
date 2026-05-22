"""
Zafiyet Tarayıcı
nmap ve tshark wrapper ile ağ zafiyet taraması yapar.
"""

import subprocess
import json
import re
import os
import xml.etree.ElementTree as ET
from datetime import datetime


SCAN_RESULTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'scan_results')
os.makedirs(SCAN_RESULTS_DIR, exist_ok=True)


def quick_nmap_scan(target, ports='1-1024'):
    """Hızlı nmap port taraması."""
    try:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        xml_output = os.path.join(SCAN_RESULTS_DIR, f'scan_{timestamp}.xml')

        cmd = [
            'nmap', '-sV', '-sC', '--top-ports', '100',
            '-T4', '--open', '-oX', xml_output,
            '--host-timeout', '30s',
            target
        ]

        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=60
        )

        scan_result = {
            'target': target,
            'timestamp': timestamp,
            'command': ' '.join(cmd),
            'hosts': [],
            'raw_output': result.stdout[-2000:] if result.stdout else '',
            'errors': result.stderr[-500:] if result.stderr else '',
        }

        # XML çıktısını parse et
        if os.path.exists(xml_output):
            scan_result['hosts'] = parse_nmap_xml(xml_output)

        return scan_result

    except subprocess.TimeoutExpired:
        return {'error': 'Tarama zaman aşımına uğradı (60s)', 'target': target}
    except FileNotFoundError:
        return {'error': 'nmap bulunamadı. Lütfen yükleyin: apt install nmap', 'target': target}
    except Exception as e:
        return {'error': str(e), 'target': target}


def parse_nmap_xml(xml_path):
    """Nmap XML çıktısını parse et."""
    hosts = []
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()

        for host in root.findall('.//host'):
            host_info = {
                'status': 'unknown',
                'addresses': [],
                'hostnames': [],
                'ports': [],
                'os': [],
                'scripts': [],
            }

            # Status
            status = host.find('status')
            if status is not None:
                host_info['status'] = status.get('state', 'unknown')

            # Addresses
            for addr in host.findall('.//address'):
                host_info['addresses'].append({
                    'addr': addr.get('addr'),
                    'type': addr.get('addrtype')
                })

            # Hostnames
            for hostname in host.findall('.//hostname'):
                host_info['hostnames'].append(hostname.get('name', ''))

            # Ports
            for port in host.findall('.//port'):
                port_info = {
                    'port': port.get('portid'),
                    'protocol': port.get('protocol'),
                    'state': 'unknown',
                    'service': '',
                    'version': '',
                    'scripts': [],
                    'vulnerabilities': [],
                }

                state = port.find('state')
                if state is not None:
                    port_info['state'] = state.get('state')

                service = port.find('service')
                if service is not None:
                    port_info['service'] = service.get('name', '')
                    port_info['version'] = f"{service.get('product', '')} {service.get('version', '')}".strip()

                # Scripts (vuln tespiti)
                for script in port.findall('script'):
                    script_data = {
                        'id': script.get('id', ''),
                        'output': script.get('output', '')[:500]
                    }
                    port_info['scripts'].append(script_data)

                    # CVE tespiti
                    cves = re.findall(r'CVE-\d{4}-\d+', script.get('output', ''))
                    port_info['vulnerabilities'].extend(cves)

                host_info['ports'].append(port_info)

            # OS Detection
            for osmatch in host.findall('.//osmatch'):
                host_info['os'].append({
                    'name': osmatch.get('name', ''),
                    'accuracy': osmatch.get('accuracy', '')
                })

            hosts.append(host_info)

    except Exception as e:
        hosts.append({'error': f'XML parse hatası: {str(e)}'})

    return hosts


def tshark_analyze(pcap_path):
    """tshark ile detaylı PCAP analizi."""
    results = {}

    try:
        # Protokol dağılımı
        cmd_proto = ['tshark', '-r', pcap_path, '-q', '-z', 'io,phs']
        proto_result = subprocess.run(cmd_proto, capture_output=True, text=True, timeout=30)
        results['protocol_hierarchy'] = proto_result.stdout[-3000:] if proto_result.stdout else ''

        # Konuşma istatistikleri
        cmd_conv = ['tshark', '-r', pcap_path, '-q', '-z', 'conv,ip']
        conv_result = subprocess.run(cmd_conv, capture_output=True, text=True, timeout=30)
        results['conversations'] = conv_result.stdout[-3000:] if conv_result.stdout else ''

        # HTTP istekleri
        cmd_http = ['tshark', '-r', pcap_path, '-Y', 'http.request', '-T', 'fields',
                     '-e', 'ip.src', '-e', 'http.host', '-e', 'http.request.uri',
                     '-e', 'http.request.method', '-c', '50']
        http_result = subprocess.run(cmd_http, capture_output=True, text=True, timeout=30)
        http_requests = []
        if http_result.stdout:
            for line in http_result.stdout.strip().split('\n'):
                parts = line.split('\t')
                if len(parts) >= 4:
                    http_requests.append({
                        'src': parts[0], 'host': parts[1],
                        'uri': parts[2], 'method': parts[3]
                    })
        results['http_requests'] = http_requests

        # DNS sorguları
        cmd_dns = ['tshark', '-r', pcap_path, '-Y', 'dns.flags.response == 0',
                    '-T', 'fields', '-e', 'ip.src', '-e', 'dns.qry.name', '-c', '50']
        dns_result = subprocess.run(cmd_dns, capture_output=True, text=True, timeout=30)
        dns_queries = []
        if dns_result.stdout:
            for line in dns_result.stdout.strip().split('\n'):
                parts = line.split('\t')
                if len(parts) >= 2:
                    dns_queries.append({'src': parts[0], 'query': parts[1]})
        results['dns_queries'] = dns_queries

    except subprocess.TimeoutExpired:
        results['error'] = 'tshark analizi zaman aşımına uğradı'
    except FileNotFoundError:
        results['error'] = 'tshark bulunamadı'
    except Exception as e:
        results['error'] = str(e)

    return results


def get_scan_history():
    """Geçmiş tarama sonuçlarını listele."""
    scans = []
    if os.path.isdir(SCAN_RESULTS_DIR):
        for f in os.listdir(SCAN_RESULTS_DIR):
            if f.endswith('.xml'):
                fpath = os.path.join(SCAN_RESULTS_DIR, f)
                scans.append({
                    'name': f,
                    'path': fpath,
                    'size': os.path.getsize(fpath),
                    'date': datetime.fromtimestamp(os.path.getmtime(fpath)).isoformat()
                })
    return sorted(scans, key=lambda x: x['date'], reverse=True)
