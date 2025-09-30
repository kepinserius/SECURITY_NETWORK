# Security Network - Gateway Keamanan Jaringan untuk UKM

Security Network adalah perangkat gateway kecil (appliance) "plug-and-play" untuk keamanan jaringan berbasis IoT, ditujukan bagi UKM/SME yang membutuhkan solusi keamanan canggih dengan harga terjangkau.

## Fitur Utama

- **Stateful Firewall & NAT** - Menggunakan nftables untuk filtering jaringan tingkat lanjut
- **IDS/IPS** - Integrasi Suricata dengan update rules otomatis
- **VPN** - WireGuard untuk koneksi site-to-site dan remote access
- **Monitoring** - Integrasi Prometheus + Grafana untuk analisis
- **OTA Updates** - Update firmware aman dengan signature verification
- **Web Dashboard** - Antarmuka manajemen intuitif

## Arsitektur Sistem

```
[Internet] → [WAN Interface] → [Security Network] → [LAN Interface] → [Local Network]
                                    |
                            [Firewall] [IDS/IPS] [VPN] [Monitoring]
                                    |
                            [Web Management Interface]
```

## Persyaratan Sistem

### Hardware
- **Platform**: Raspberry Pi 4 Model B (4GB) atau setara
- **CPU**: ARM Cortex-A72 quad-core (1.5GHz) atau setara
- **RAM**: 4GB LPDDR4
- **Storage**: 32GB eMMC/microSD
- **Network**: 2x Ethernet ports (WAN & LAN)

### Software
- **OS**: Raspberry Pi OS, Ubuntu 20.04+ (ARM64)
- **Python**: 3.8+
- **Dependencies**: nftables, Suricata, WireGuard, PostgreSQL

## Instalasi

### Instalasi Otomatis
```bash
# Clone repository
git clone https://github.com/yourorganization/security-network.git
cd security-network

# Setup virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Setup sistem
sudo ./setup_system.sh
```

### Konfigurasi Manual
Lihat dokumentasi instalasi lengkap di [Deployment Installation Guide](Deployment_Installation_Guide.md)

## Konfigurasi

Konfigurasi utama disimpan di `/etc/security_network/config.yaml`:

```yaml
# Contoh konfigurasi
network:
  interfaces:
    wan: "eth0"
    lan: "eth1"
  ip_forwarding: true
  nat_enabled: true

firewall:
  enabled: true
  default_policy: "drop"
  allow_established: true
```

## Penggunaan

### Memulai Layanan
```bash
# Mulai layanan utama
sudo systemctl start security-network

# Cek status
sudo systemctl status security-network

# Lihat log
sudo journalctl -u security-network -f
```

### Akses Web Interface
Buka browser dan akses `https://[IP_PERANGKAT]:8080`

## Dokumentasi

- [Dokumentasi Integrasi Hardware](Hardware_Integration.md)
- [Panduan Deployment dan Instalasi](Deployment_Installation_Guide.md)
- [API Documentation](src/api/web_server.py) - API dokumentasi tersedia di source code

## Struktur Proyek

```
security-network/
├── src/                    # Source code utama
│   ├── main.py            # Entry point aplikasi
│   ├── api/               # Web interface dan API
│   ├── firewall/          # Manajemen firewall
│   ├── ids/               # Manajemen IDS/IPS
│   ├── vpn/               # Manajemen VPN
│   ├── ota/               # Over-the-air updates
│   ├── monitoring/        # Sistem monitoring
│   └── utils/             # Fungsi utilitas
├── config/                # File konfigurasi
├── docs/                  # Dokumentasi tambahan
├── requirements.txt       # Dependencies Python
├── setup.py              # Setup script
├── README.md             # File ini
└── Hardware_Integration.md    # Dokumentasi hardware
└── Deployment_Installation_Guide.md  # Panduan instalasi
```

## Kontribusi

Kontribusi sangat diterima! Silakan buat issue atau pull request di repository ini.

## Lisensi

Proyek ini dilisensikan di bawah lisensi MIT - lihat file [LICENSE](LICENSE) untuk detail lengkap.

## Dukungan

Untuk dukungan teknis atau pertanyaan bisnis:
- Email: support@securitynetwork.io
- Dokumentasi: Repository ini
- Komunitas: Forum komunitas (akan datang)

---

*Dikembangkan untuk memberdayakan UKM dengan solusi keamanan jaringan enterprise-class dengan harga terjangkau.*