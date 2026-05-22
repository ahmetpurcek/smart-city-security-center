# 🏛️ Akıllı Şehir Siber Güvenlik Merkezi

Belediye Public Wi-Fi, Akıllı Kamera ve IoT Altyapısı için gerçek zamanlı siber güvenlik izleme ve tehdit tespit platformu.

## 🚀 Kurulum

```bash
# Bağımlılıkları yükle
pip install -r requirements.txt

# Uygulamayı başlat
python3 app.py
```

Tarayıcıda `http://localhost:5000` adresine gidin.

## 📋 Özellikler

- **Bölge İzleme** — Wi-Fi, Kamera, IoT ve İç Ağ bölgelerini gerçek zamanlı izleme
- **Tehdit Tespiti** — Rogue AP, Evil Twin, Deauth, MITM, ARP Spoofing tespiti
- **Log Analizi** — Sistem, HTTP, MariaDB loglarından anomali tespiti
- **Zafiyet Tarama** — Nmap entegrasyonu ile port/servis taraması
- **PCAP Analizi** — Paket yakalama dosyalarından tehdit öğrenme
- **Wi-Fi Güvenliği** — Çevredeki kablosuz ağ güvenlik değerlendirmesi

## 🛠️ Gereksinimler

- Python 3.10+
- nmap (zafiyet taraması için)
- tshark (PCAP analizi için, opsiyonel)
- NetworkManager (Wi-Fi taraması için, opsiyonel)
