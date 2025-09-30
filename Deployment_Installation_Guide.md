# Panduan Deployment dan Instalasi Security Network

## Daftar Isi
1. [Prasyarat Sistem](#prasyarat-sistem)
2. [Proses Instalasi](#proses-instalasi)
3. [Konfigurasi Awal](#konfigurasi-awal)
4. [Setup Jaringan](#setup-jaringan)
5. [Pengujian Fungsional](#pengujian-fungsional)
6. [Setup Produksi](#setup-produksi)
7. [Manajemen dan Pemeliharaan](#manajemen-dan-pemeliharaan)

## Prasyarat Sistem

### Hardware
- **Platform**: Raspberry Pi 4 Model B (4GB RAM) atau setara
- **Penyimpanan**: 32GB microSD atau eMMC
- **Interface Jaringan**: 2x port Ethernet (bisa melalui USB-to-Ethernet)
- **Power Supply**: 5V/3A DC atau USB-C

### Software
- **OS**: Raspberry Pi OS (Debian 11+) atau Ubuntu 20.04+
- **Dependencies**:
  - Python 3.8+
  - nftables
  - Suricata
  - WireGuard
  - PostgreSQL (opsional)
  - Docker (opsional)

### Koneksi Internet
- Akses internet untuk download dependencies dan update

## Proses Instalasi

### 1. Persiapan Sistem
```bash
# Update sistem
sudo apt update && sudo apt upgrade -y

# Instal dependencies utama
sudo apt install -y python3 python3-pip python3-venv
sudo apt install -y nftables suricata wireguard
sudo apt install -y prometheus-node-exporter
```

### 2. Clone Repository
```bash
cd /opt
sudo git clone https://github.com/yourorganization/security-network.git
sudo chown -R root:root security-network
```

### 3. Setup Virtual Environment
```bash
cd /opt/security-network
python3 -m venv venv
source venv/bin/activate

# Instal Python dependencies
pip install -r requirements.txt

# Jika tidak ada file requirements.txt, instal dependencies manual
pip install fastapi uvicorn pydantic psutil cryptography aiofiles requests
pip install prometheus-client
```

### 4. Setup Direktori dan Permissions
```bash
# Buat direktori konfigurasi
sudo mkdir -p /etc/security_network
sudo mkdir -p /var/log/security_network
sudo mkdir -p /opt/security_network/firmware
sudo mkdir -p /opt/security_network/backup

# Set permission
sudo chown -R root:security_network /etc/security_network
sudo chown -R root:security_network /var/log/security_network
sudo chmod -R 750 /etc/security_network
sudo chmod -R 750 /var/log/security_network
```

### 5. Instalasi Service Systemd
```bash
# Buat service file
sudo tee /etc/systemd/system/security-network.service << EOF
[Unit]
Description=Security Network Gateway
After=network.target
Wants=network.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/opt/security-network
Environment=PATH=/opt/security-network/venv/bin
ExecStart=/opt/security-network/venv/bin/python3 /opt/security-network/src/main.py
Restart=always
RestartSec=3
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

# Enable dan start service
sudo systemctl daemon-reload
sudo systemctl enable security-network
sudo systemctl start security-network
```

## Konfigurasi Awal

### 1. Konfigurasi Jaringan Dasar
```bash
# Identifikasi interface jaringan
ip addr show

# Contoh asumsi:
# eth0 = WAN interface (koneksi internet)
# eth1 = LAN interface (jaringan lokal)
```

### 2. Setup Konfigurasi Utama
```bash
# Buat file konfigurasi utama
sudo tee /etc/security_network/config.yaml << EOF
# Konfigurasi Utama Security Network
version: "1.0"

# Konfigurasi Jaringan
network:
  interfaces:
    wan: "eth0"
    lan: "eth1"
  ip_forwarding: true
  nat_enabled: true

# Konfigurasi Firewall
firewall:
  enabled: true
  default_policy: "drop"
  allow_established: true
  rules_file: "/etc/nftables.conf"
  rate_limiting:
    enabled: true
    threshold: 100

# Konfigurasi IDS/IPS
ids:
  engine: "suricata"
  config_file: "/etc/suricata/suricata.yaml"
  rules_update_interval: 3600
  alert_threshold: 5
  log_level: "info"

# Konfigurasi VPN
vpn:
  enabled: true
  protocol: "wireguard"
  config_dir: "/etc/wireguard"
  port: 51280
  allowed_ips: ["10.8.0.0/24"]

# Konfigurasi Monitoring
monitoring:
  prometheus_enabled: true
  prometheus_port: 9090
  grafana_dashboard: true
  log_retention_days: 30
  metrics_interval: 30

# Konfigurasi OTA Update
ota:
  enabled: true
  update_server: "https://updates.securitynetwork.io"
  check_interval: 86400
  signature_verification: true
  backup_before_update: true

# Konfigurasi Web UI
web:
  port: 8080
  ssl_enabled: true
  ssl_cert: "/etc/ssl/certs/security-network.crt"
  ssl_key: "/etc/ssl/private/security-network.key"
  session_timeout: 3600
  allowed_origins: ["https://localhost:8080"]

# Konfigurasi Database
database:
  type: "postgresql"
  host: "localhost"
  port: 5432
  name: "security_network"
  user: "security_user"
  ssl_mode: "require"
EOF
```

### 3. Konfigurasi Firewall Dasar
```bash
# Setup nftables default rules
sudo tee /etc/nftables.conf << EOF
#!/usr/sbin/nft -f

flush ruleset

table inet security_network {
    chain input {
        type filter hook input priority 0; policy accept;
        ct state established,related accept
        iifname "lo" accept
        ip saddr 127.0.0.0/8 drop
        ip protocol icmp limit rate 5/second accept
        tcp dport { 22, 80, 443, 8080 } ct state new counter accept
        counter drop
    }

    chain forward {
        type filter hook forward priority 0; policy accept;
        ct state established,related accept
        iifname "eth1" oifname "eth0" accept
        iifname "eth0" oifname "eth1" ct state established,related accept
        counter drop
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }

    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
    }

    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "eth0" ip saddr 10.8.0.0/24 masquerade
    }
}
EOF

# Aktifkan nftables
sudo nft -f /etc/nftables.conf
sudo systemctl enable nftables
```

### 4. Aktifkan IP Forwarding
```bash
# Aktifkan IP forwarding
echo 'net.ipv4.ip_forward = 1' | sudo tee -a /etc/sysctl.conf
echo 'net.ipv6.conf.all.forwarding = 1' | sudo tee -a /etc/sysctl.conf
sudo sysctl -p
```

## Setup Jaringan

### 1. Konfigurasi DHCP Server (untuk LAN)
```bash
# Instal DHCP server
sudo apt install -y dnsmasq

# Konfigurasi DHCP
sudo tee /etc/dnsmasq.d/security-network.conf << EOF
# DHCP configuration for Security Network
interface=eth1
dhcp-range=10.8.0.100,10.8.0.200,12h
dhcp-option=option:router,10.8.0.1
dhcp-option=option:dns-server,8.8.8.8,8.8.4.4
dhcp-leasefile=/var/lib/misc/dnsmasq.leases
no-ping
EOF

# Restart dnsmasq
sudo systemctl restart dnsmasq
sudo systemctl enable dnsmasq
```

### 2. Setup DNS Forwarding
```bash
# Konfigurasi dnsmasq untuk DNS forwarding
sudo tee -a /etc/dnsmasq.d/security-network.conf << EOF
# DNS configuration
server=8.8.8.8
server=8.8.4.4
server=1.1.1.1
server=1.0.0.1
cache-size=1000
log-queries
EOF

# Restart service
sudo systemctl restart dnsmasq
```

### 3. Konfigurasi Hostname dan Timezone
```bash
# Set hostname
sudo hostnamectl set-hostname security-network-gateway

# Set timezone
sudo timedatectl set-timezone Asia/Jakarta
```

## Pengujian Fungsional

### 1. Pengujian Konektivitas
```bash
# Periksa status service
sudo systemctl status security-network

# Periksa listening ports
sudo netstat -tlnp | grep -E "(8080|51280|9090)"

# Uji koneksi WAN
ping -c 3 8.8.8.8

# Uji koneksi LAN
ping -c 3 10.8.0.1
```

### 2. Pengujian Firewall
```bash
# Periksa rules nftables
sudo nft list ruleset

# Uji koneksi dari LAN ke WAN
# Hubungkan perangkat ke LAN dan coba akses internet
```

### 3. Pengujian Web Interface
```bash
# Akses web interface
curl -k https://localhost:8080

# Atau gunakan browser ke
# https://[IP_LAN_PERANGKAT]:8080
```

### 4. Pengujian VPN (jika diaktifkan)
```bash
# Periksa status WireGuard
sudo wg show

# Test koneksi VPN dari remote client
# Gunakan konfigurasi client yang dihasilkan
```

## Setup Produksi

### 1. Konfigurasi Keamanan Tambahan
```bash
# Instal fail2ban untuk proteksi brute force
sudo apt install fail2ban -y

# Konfigurasi fail2ban
sudo cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local
sudo systemctl enable fail2ban
sudo systemctl start fail2ban
```

### 2. Setup Monitoring Log
```bash
# Konfigurasi logrotate
sudo tee /etc/logrotate.d/security-network << EOF
/var/log/security_network/*.log {
    daily
    missingok
    rotate 52
    compress
    delaycompress
    notifempty
    create 640 root security_network
    sharedscripts
    postrotate
        systemctl reload security-network > /dev/null 2>&1 || true
    endscript
}
EOF
```

### 3. Setup Backup Otomatis
```bash
# Buat script backup
sudo tee /opt/security_network/backup.sh << 'EOF'
#!/bin/bash
BACKUP_DIR="/opt/security_network/backups"
DATE=$(date +%Y%m%d_%H%M%S)

mkdir -p $BACKUP_DIR

# Backup konfigurasi
tar -czf $BACKUP_DIR/config_backup_$DATE.tar.gz /etc/security_network/
tar -czf $BACKUP_DIR/wireguard_backup_$DATE.tar.gz /etc/wireguard/

# Hapus backup lebih dari 30 hari
find $BACKUP_DIR -name "*.tar.gz" -mtime +30 -delete

echo "Backup selesai: $DATE"
EOF

# Set permission
sudo chmod +x /opt/security_network/backup.sh

# Setup cron job
echo "0 2 * * * /opt/security_network/backup.sh" | sudo crontab -
```

### 4. Optimasi Performa
```bash
# Tuning kernel untuk gateway
sudo tee -a /etc/sysctl.conf << EOF
# Security Network optimizations
net.core.rmem_max = 134217728
net.core.wmem_max = 134217728
net.ipv4.tcp_rmem = 4096 65536 134217728
net.ipv4.tcp_wmem = 4096 65536 134217728
net.core.netdev_max_backlog = 5000
net.core.netdev_budget = 600
net.ipv4.ip_forward_use_pmtu = 1
EOF

# Terapkan tuning
sudo sysctl -p
```

## Manajemen dan Pemeliharaan

### 1. Command untuk Manajemen
```bash
# Restart service
sudo systemctl restart security-network

# Lihat log
sudo journalctl -u security-network -f

# Lihat log aplikasi
sudo tail -f /var/log/security_network/*.log

# Backup manual
sudo /opt/security_network/backup.sh

# Cek status sistem
python3 -c "from src.main import SecurityNetworkAppliance; app=SecurityNetworkAppliance(); print(app.get_status())"
```

### 2. Update dan Upgrade
```bash
# Untuk update versi baru (melalui OTA)
# Gunakan interface web atau API

# Update sistem dasar
sudo apt update && sudo apt upgrade -y

# Update Python packages
source /opt/security-network/venv/bin/activate
pip install --upgrade -r requirements.txt
```

### 3. Recovery Prosedur
Jika sistem bermasalah:

1. **Service tidak start**:
   ```bash
   sudo systemctl stop security-network
   # Cek konfigurasi
   python3 -m py_compile /opt/security-network/src/*.py
   # Restart
   sudo systemctl start security-network
   ```

2. **Jaringan bermasalah**:
   ```bash
   # Reset firewall ke default
   sudo nft flush ruleset
   # Terapkan rules dasar
   sudo nft -f /etc/nftables.conf
   ```

3. **Restore dari backup**:
   ```bash
   # Ambil backup terbaru
   LATEST_BACKUP=$(ls -t /opt/security_network/backups/config_backup_*.tar.gz | head -1)
   sudo tar -xzf $LATEST_BACKUP -C /
   sudo systemctl restart security-network
   ```

### 4. Monitoring Kesehatan Sistem
```bash
# Cek konsumsi resource
top -p $(pgrep -f security-network)

# Cek status disk
df -h

# Cek suhu sistem (jika tersedia)
vcgencmd measure_temp  # untuk Raspberry Pi
```

---

*Pastikan untuk mencadangkan konfigurasi penting sebelum melakukan perubahan signifikan. Panduan ini mencakup setup dasar hingga produksi untuk sistem Security Network.*