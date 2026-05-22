"""
PCAP Parser Motoru
Scapy ve dpkt kullanarak PCAP dosyalarını parse eder,
paket istatistiklerini ve akış bilgilerini çıkarır.
"""

import os
import struct
import datetime
from collections import Counter, defaultdict

try:
    from scapy.all import rdpcap, IP, TCP, UDP, DNS, ARP, ICMP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import dpkt
    DPKT_AVAILABLE = True
except ImportError:
    DPKT_AVAILABLE = False


PCAP_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'pcap_files')


def list_pcap_files():
    """Mevcut PCAP dosyalarını listele."""
    files = []
    if not os.path.isdir(PCAP_DIR):
        return files
    for f in os.listdir(PCAP_DIR):
        if f.endswith(('.pcap', '.pcapng')):
            fpath = os.path.join(PCAP_DIR, f)
            files.append({
                'name': f,
                'path': fpath,
                'size': os.path.getsize(fpath),
                'modified': datetime.datetime.fromtimestamp(
                    os.path.getmtime(fpath)
                ).isoformat()
            })
    return sorted(files, key=lambda x: x['name'])


def parse_pcap_scapy(filepath, max_packets=5000):
    """Scapy ile PCAP dosyasını parse et."""
    if not SCAPY_AVAILABLE:
        return None

    packets = rdpcap(filepath, count=max_packets)
    result = {
        'total_packets': len(packets),
        'protocols': Counter(),
        'src_ips': Counter(),
        'dst_ips': Counter(),
        'src_ports': Counter(),
        'dst_ports': Counter(),
        'dns_queries': [],
        'arp_requests': [],
        'suspicious_payloads': [],
        'http_requests': [],
        'http_redirects': [],
        'exe_downloads': [],
        'packet_sizes': [],
        'timestamps': [],
        'conversations': defaultdict(int),
        'tcp_flags': Counter(),
    }

    for pkt in packets:
        # Zaman damgası
        if hasattr(pkt, 'time'):
            result['timestamps'].append(float(pkt.time))

        # Paket boyutu
        result['packet_sizes'].append(len(pkt))

        # IP katmanı
        if pkt.haslayer(IP):
            ip = pkt[IP]
            result['src_ips'][ip.src] += 1
            result['dst_ips'][ip.dst] += 1
            conv_key = f"{ip.src} -> {ip.dst}"
            result['conversations'][conv_key] += 1

            # TCP
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                result['protocols']['TCP'] += 1
                result['src_ports'][tcp.sport] += 1
                result['dst_ports'][tcp.dport] += 1

                # TCP flag analizi
                flags = str(tcp.flags)
                result['tcp_flags'][flags] += 1

            # UDP
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                result['protocols']['UDP'] += 1
                result['src_ports'][udp.sport] += 1
                result['dst_ports'][udp.dport] += 1

            # ICMP
            elif pkt.haslayer(ICMP):
                result['protocols']['ICMP'] += 1

        # DNS
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 0 and dns.qd:
                qname = dns.qd.qname.decode() if isinstance(dns.qd.qname, bytes) else str(dns.qd.qname)
                result['dns_queries'].append(qname)
            result['protocols']['DNS'] += 1

        # ARP
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            src_mac = arp.hwsrc
            if isinstance(src_mac, bytes):
                src_mac = src_mac.hex(':') if len(src_mac) == 6 else src_mac.decode('ascii', errors='replace')
            result['arp_requests'].append({
                'op': int(arp.op),
                'src_ip': str(arp.psrc),
                'dst_ip': str(arp.pdst),
                'src_mac': str(src_mac),
            })
            result['protocols']['ARP'] += 1

        # Şüpheli payload tespiti
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            suspicious_patterns = [
                b'<script', b'SELECT ', b'UNION ', b'DROP ',
                b'/etc/passwd', b'/bin/sh', b'cmd.exe',
                b'powershell', b'wget ', b'curl ',
                b'\x90\x90\x90\x90',  # NOP sled
            ]
            for pattern in suspicious_patterns:
                if pattern.lower() in payload.lower():
                    result['suspicious_payloads'].append({
                        'pattern': pattern.decode(errors='replace'),
                        'src': pkt[IP].src if pkt.haslayer(IP) else 'N/A',
                        'dst': pkt[IP].dst if pkt.haslayer(IP) else 'N/A',
                        'size': len(payload),
                    })

            # HTTP derin analiz
            try:
                payload_str = payload.decode('utf-8', errors='replace')

                # HTTP request tespiti
                if payload_str.startswith(('GET ', 'POST ', 'PUT ', 'HEAD ')):
                    lines = payload_str.split('\r\n')
                    method_line = lines[0]
                    host = ''
                    for line in lines[1:]:
                        if line.lower().startswith('host:'):
                            host = line.split(':', 1)[1].strip()
                            break
                    uri = method_line.split(' ')[1] if len(method_line.split(' ')) > 1 else ''
                    result['http_requests'].append({
                        'method': method_line.split(' ')[0],
                        'uri': uri,
                        'host': host,
                        'src': pkt[IP].src if pkt.haslayer(IP) else 'N/A',
                        'dst': pkt[IP].dst if pkt.haslayer(IP) else 'N/A',
                    })
                    result['protocols']['HTTP'] = result['protocols'].get('HTTP', 0) + 1

                    # .exe indirme tespiti
                    if uri.lower().endswith(('.exe', '.msi', '.bat', '.ps1', '.dll', '.scr')):
                        result['exe_downloads'].append({
                            'uri': uri,
                            'host': host,
                            'src': pkt[IP].src if pkt.haslayer(IP) else 'N/A',
                            'dst': pkt[IP].dst if pkt.haslayer(IP) else 'N/A',
                        })

                # HTTP redirect tespiti (301, 302, 307, 308)
                if payload_str.startswith('HTTP/'):
                    status_line = payload_str.split('\r\n')[0]
                    parts = status_line.split(' ', 2)
                    if len(parts) >= 2:
                        try:
                            status_code = int(parts[1])
                            if 300 <= status_code < 400:
                                location = ''
                                for line in payload_str.split('\r\n')[1:]:
                                    if line.lower().startswith('location:'):
                                        location = line.split(':', 1)[1].strip()
                                        break
                                result['http_redirects'].append({
                                    'status': status_code,
                                    'location': location,
                                    'src': pkt[IP].src if pkt.haslayer(IP) else 'N/A',
                                    'dst': pkt[IP].dst if pkt.haslayer(IP) else 'N/A',
                                })
                        except ValueError:
                            pass
            except Exception:
                pass

    # Counter'ları dict'e çevir
    result['protocols'] = dict(result['protocols'].most_common(20))
    result['src_ips'] = dict(result['src_ips'].most_common(20))
    result['dst_ips'] = dict(result['dst_ips'].most_common(20))
    result['src_ports'] = dict(result['src_ports'].most_common(20))
    result['dst_ports'] = dict(result['dst_ports'].most_common(20))
    result['tcp_flags'] = dict(result['tcp_flags'].most_common(20))
    result['conversations'] = dict(
        sorted(result['conversations'].items(), key=lambda x: x[1], reverse=True)[:20]
    )

    # İstatistikler
    if result['packet_sizes']:
        result['avg_packet_size'] = sum(result['packet_sizes']) / len(result['packet_sizes'])
        result['max_packet_size'] = max(result['packet_sizes'])
        result['min_packet_size'] = min(result['packet_sizes'])
    else:
        result['avg_packet_size'] = 0
        result['max_packet_size'] = 0
        result['min_packet_size'] = 0

    # Zaman aralığı
    if result['timestamps']:
        result['duration_seconds'] = max(result['timestamps']) - min(result['timestamps'])
        result['packets_per_second'] = (
            result['total_packets'] / result['duration_seconds']
            if result['duration_seconds'] > 0 else result['total_packets']
        )
    else:
        result['duration_seconds'] = 0
        result['packets_per_second'] = 0

    # Büyük listeleri temizle (JSON serialization için)
    del result['packet_sizes']
    del result['timestamps']

    # JSON serialization için Counter'ları dict'e çevir, key'leri string yap
    for key in ['protocols', 'src_ips', 'dst_ips', 'src_ports', 'dst_ports', 'tcp_flags']:
        if key in result and isinstance(result[key], Counter):
            result[key] = {str(k): v for k, v in result[key].most_common(50)}

    # DNS query'lerdeki bytes'ları string yap
    result['dns_queries'] = [
        q.decode('utf-8', errors='replace') if isinstance(q, bytes) else str(q)
        for q in result.get('dns_queries', [])[:100]
    ]

    return result


def parse_pcap_dpkt(filepath, max_packets=5000):
    """dpkt ile PCAP dosyasını parse et (fallback)."""
    if not DPKT_AVAILABLE:
        return None

    result = {
        'total_packets': 0,
        'protocols': Counter(),
        'src_ips': Counter(),
        'dst_ips': Counter(),
        'src_ports': Counter(),
        'dst_ports': Counter(),
    }

    try:
        with open(filepath, 'rb') as f:
            try:
                pcap = dpkt.pcap.Reader(f)
            except ValueError:
                f.seek(0)
                pcap = dpkt.pcapng.Reader(f)

            for i, (ts, buf) in enumerate(pcap):
                if i >= max_packets:
                    break
                result['total_packets'] += 1
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    if isinstance(eth.data, dpkt.ip.IP):
                        ip = eth.data
                        import socket
                        src = socket.inet_ntoa(ip.src)
                        dst = socket.inet_ntoa(ip.dst)
                        result['src_ips'][src] += 1
                        result['dst_ips'][dst] += 1

                        if isinstance(ip.data, dpkt.tcp.TCP):
                            result['protocols']['TCP'] += 1
                            result['src_ports'][ip.data.sport] += 1
                            result['dst_ports'][ip.data.dport] += 1
                        elif isinstance(ip.data, dpkt.udp.UDP):
                            result['protocols']['UDP'] += 1
                            result['src_ports'][ip.data.sport] += 1
                            result['dst_ports'][ip.data.dport] += 1
                        elif isinstance(ip.data, dpkt.icmp.ICMP):
                            result['protocols']['ICMP'] += 1
                except Exception:
                    continue
    except Exception as e:
        return {'error': str(e)}

    result['protocols'] = dict(result['protocols'].most_common(20))
    result['src_ips'] = dict(result['src_ips'].most_common(20))
    result['dst_ips'] = dict(result['dst_ips'].most_common(20))
    result['src_ports'] = dict(result['src_ports'].most_common(20))
    result['dst_ports'] = dict(result['dst_ports'].most_common(20))
    return result


def parse_pcap(filepath, max_packets=5000):
    """PCAP dosyasını en uygun kütüphane ile parse et."""
    if SCAPY_AVAILABLE:
        return parse_pcap_scapy(filepath, max_packets)
    elif DPKT_AVAILABLE:
        return parse_pcap_dpkt(filepath, max_packets)
    else:
        return {'error': 'Ne scapy ne de dpkt yüklü. Lütfen birini yükleyin.'}
