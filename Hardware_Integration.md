# Dokumentasi Integrasi Hardware Security Network

## Daftar Isi
1. [Spesifikasi Hardware](#spesifikasi-hardware)
2. [Diagram Arsitektur Hardware](#diagram-arsitektur-hardware)
3. [Komponen Utama](#komponen-utama)
4. [Setup dan Konfigurasi Hardware](#setup-dan-konfigurasi-hardware)
5. [Koneksi Jaringan](#koneksi-jaringan)
6. [Modul Keamanan](#modul-keamanan)
7. [Troubleshooting](#troubleshooting)

## Spesifikasi Hardware

### Platform Target
- **Utama**: Raspberry Pi 4 Model B (4GB/8GB RAM)
- **Alternatif**: ODROID N2+, Khadas VIM3, atau custom ARM board
- **Arsitektur**: ARM64 (aarch64)

### Spesifikasi Minimum
- **CPU**: Quad-core ARM Cortex-A72 atau setara (1.5GHz+)
- **RAM**: 4GB LPDDR4
- **Penyimpanan**: 32GB eMMC atau microSD UHS-I
- **Interface Jaringan**: 
  - 2x Ethernet port (WAN & LAN)
  - Opsi: 1x WiFi 802.11ac
- **Port Tambahan**: 
  - 2x USB 3.0 untuk ekspansi NIC
  - 1x USB-C untuk power
- **Keamanan**: TPM 2.0 atau secure element

## Diagram Arsitektur Hardware

```
[Internet]
     |
[WAN Port] 
     |
[Security Network Device]
     |
[LAN Port]
     |
[Local Network]
```

### Komponen Internal
```
+-----------------------------+
|     Security Network        |
|    +-------------------+    |
|    |  CPU: ARM A72     |    |
|    +-------------------+    |
|    +-------------------+    |
|    |  RAM: 4GB LPDDR4  |    |
|    +-------------------+    |
|    +-------------------+    |
|    |  Storage: eMMC    |    |
|    +-------------------+    |
|    +-------------------+    |
|    |  WAN NIC          |    |
|    +-------------------+    |
|    +-------------------+    |
|    |  LAN NIC          |    |
|    +-------------------+    |
|    +-------------------+    |
|    |  Secure Element   |    |
|    +-------------------+    |
+-----------------------------+
```

## Komponen Utama

### 1. Single Board Computer (SBC)
**Rekomendasi:**
- Raspberry Pi 4 Model B (4GB)
- ODROID N2+ 
- Khadas VIM3

**Spesifikasi:**
- CPU: ARM Cortex-A72 quad-core (1.5GHz) atau setara
- RAM: 4GB LPDDR4
- Storage: 32GB eMMC minimum
- Power: 5V/3A DC jack atau USB-C

### 2. Network Interface Controllers (NIC)
**Pilihan:**
1. **Onboard Ethernet**: 2-port Ethernet controller
2. **USB-to-Ethernet**: 2x adapters USB 3.0 to Gigabit Ethernet
3. **PCIe-to-Ethernet**: Untuk board yang mendukung PCIe

**Rekomendasi USB NIC:**
- ASIX AX88179 (USB 3.0 to Gigabit Ethernet)
- Realtek RTL8153 (USB 3.0 to Gigabit Ethernet)
- Wistron WN-WNIX136 (USB 3.0 to 2.5G Ethernet)

### 3. Secure Element/TPM
**Pilihan:**
1. **Discrete TPM 2.0**: Optiga TPM SLB9670 atau STSAFE-A TPM
2. **Secure Element**: ATECC608A dari Microchip
3. **On-chip Security**: Keamanan terintegrasi pada SoC (jika tersedia)

### 4. Storage
**Pilihan:**
1. **Internal**: 32GB eMMC atau microSD Class 10
2. **Eksternal**: USB SSD untuk logging jangka panjang
3. **Keamanan**: FDE (Full Disk Encryption) dengan LUKS

### 5. Power Supply
- Input: 5V/3A DC atau USB-C
- Opsi redundansi: UPS kecil atau power bank
- Perlindungan: Surge protector

## Setup dan Konfigurasi Hardware

### 1. Persiapan Awal
```bash
# Instalasi sistem operasi
# Gunakan Raspberry Pi Imager untuk Raspberry Pi
# Atau balenaEtcher untuk board lain
```

### 2. Konfigurasi BIOS/UEFI (jika tersedia)
- Aktifkan IOMMU (untuk virtualisasi NIC)
- Aktifkan TPM/Secure Boot
- Atur boot order

### 3. Identifikasi Interface Jaringan
```bash
# Identifikasi interface setelah boot
ip link show

# Contoh output:
# eth0: WAN interface (internet-facing)
# eth1: LAN interface (local network)
# wlan0: WiFi interface (opsional)
```

### 4. Konfigurasi Jaringan Permanen
```bash
# /etc/network/interfaces.d/wan
auto eth0
iface eth0 inet dhcp

# /etc/network/interfaces.d/lan  
auto eth1
iface eth1 inet static
    address 10.8.0.1
    netmask 255.255.255.0
    post-up iptables-restore < /etc/iptables/rules.v4
```

## Koneksi Jaringan

### Skema Koneksi
```
ISP Router/Modem
       |
  [WAN Port] Security Network
       |
  [LAN Port]
       |
+-------------+-------------+
|             |             |
PC/Server  IoT Devices  Wireless AP
```

### Konfigurasi Interface
1. **WAN Interface (eth0)**:
   - DHCP atau static IP dari ISP
   - Default gateway ke ISP
   - DNS forwarder

2. **LAN Interface (eth1)**:
   - Static IP: 10.8.0.1/24
   - DHCP server untuk perangkat lokal
   - NAT forwarding ke WAN

### Agregasi Bandwidth (Opsional)
Untuk board dengan banyak interface:
```bash
# Agregasi 2 interface WAN untuk bandwidth tambahan
modprobe bonding
ip link add bond0 type bond mode balance-rr
ip link set eth0 master bond0
ip link set eth1 master bond0
```

## Modul Keamanan

### 1. Implementasi TPM
```bash
# Instalasi tools TPM
sudo apt-get install tpm2-tools tpm2-tss

# Cek ketersediaan TPM
tpm2_startup -c
tpm2_getrandom 8
```

### 2. Full Disk Encryption
```bash
# Enkripsi partisi root dengan LUKS
cryptsetup luksFormat /dev/sda2
cryptsetup luksOpen /dev/sda2 encrypted_root
```

### 3. Secure Boot
- Konfigurasi UEFI untuk hanya menjalankan firmware yang ditandatangani
- Gunakan mokutil untuk mengelola Machine Owner Key

### 4. Penggunaan Secure Element
```python
# Contoh penggunaan secure element untuk penyimpanan kunci
import tpm2_pytss

# Dapatkan objek TPM
ectx = tpm2_pytss.ESAPI()
ectx.startup(tpm2_pytss.constants.startup_type.STARTUP_CLEAR)

# Gunakan TPM untuk operasi kriptografi
# (implementasi spesifik tergantung secure element)
```

## Troubleshooting

### 1. Masalah Jaringan
**Gejala**: Tidak ada koneksi internet setelah instalasi

**Solusi**:
```bash
# Periksa interface
ip addr show

# Periksa routing
ip route show

# Restart network
sudo systemctl restart networking
# atau
sudo systemctl restart dhcpcd
```

### 2. Masalah Performa
**Gejala**: Latensi tinggi atau throughput rendah

**Diagnosis**:
```bash
# Monitoring interface
iftop -i eth0

# Monitoring CPU
htop

# Monitoring disk I/O
iotop
```

**Optimasi**:
- Gunakan interface dedicated untuk WAN/LAN
- Tambahkan RAM jika sistem kekurangan memori
- Gunakan SSD untuk logging intensif

### 3. Masalah Boot
**Gejala**: Sistem tidak boot dengan benar

**Solusi**:
```bash
# Boot dari USB jika eMMC bermasalah
# Gunakan mode recovery
# Periksa integritas partisi
fsck /dev/mmcblk0p2  # untuk Raspberry Pi
```

## Daftar Komponen dan Sumber

### Rekomendasi Vendor
1. **SBC**:
   - Raspberry Pi: https://www.raspberrypi.org/
   - ODROID: https://www.hardkernel.com/
   - Khadas: https://www.khadas.com/

2. **NIC USB**:
   - ASIX Electronics
   - Realtek Semiconductor
   - TP-Link

3. **Secure Element**:
   - Infineon OPTIGA
   - Microchip ATECC608A
   - STMicroelectronics STSAFE

4. **Enclosure**:
   - ABS atau metal case dengan ventilasi
   - Panel I/O untuk akses mudah

## Pengujian dan Validasi

### 1. Pengujian Fungsional
- [ ] Boot dengan benar
- [ ] Koneksi WAN aktif
- [ ] Koneksi LAN aktif  
- [ ] Forwarding antar interface
- [ ] Web UI dapat diakses
- [ ] Konfigurasi persisten setelah reboot

### 2. Pengujian Keamanan
- [ ] Secure boot aktif
- [ ] FDE berfungsi
- [ ] Kunci disimpan dengan aman
- [ ] Update firmware aman

### 3. Pengujian Performa
- [ ] Throughput sesuai spesifikasi
- [ ] Latensi dalam batas normal
- [ ] Stabilitas 24/7
- [ ] Konsumsi daya efisien

---

*Dokumentasi ini merupakan bagian dari implementasi lengkap Security Network dan akan terus diperbarui seiring pengembangan sistem.*