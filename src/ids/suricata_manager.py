"""
Manajer IDS/IPS berbasis Suricata
Menangani deteksi dan pencegahan intrusi jaringan
"""

import subprocess
import logging
import asyncio
import os
import json
import time
from typing import Dict, List, Optional
from datetime import datetime
import aiofiles


class SuricataManager:
    """
    Kelas untuk mengelola Suricata IDS/IPS
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.logger = logging.getLogger('SecurityNetwork.Suricata')
        self.config_file = config.get('config_file', '/etc/suricata/suricata.yaml')
        self.rules_update_interval = config.get('rules_update_interval', 3600)  # detik
        self.alert_threshold = config.get('alert_threshold', 5)
        self.log_level = config.get('log_level', 'info')
        self.last_update_time = 0
        
        # Direktori untuk menyimpan log Suricata - gunakan konfigurasi atau default
        self.log_dir = config.get('log_dir', "/var/log/suricata")
        self.rules_dir = config.get('rules_dir', "/etc/suricata/rules")
    
    async def initialize(self):
        """Inisialisasi Suricata dan konfigurasi awal"""
        self.logger.info("Menginisialisasi Suricata IDS/IPS...")
        
        try:
            # Verifikasi apakah Suricata terinstal
            await self._verify_suricata_installation()
            
            # Buat direktori log jika belum ada
            os.makedirs(self.log_dir, exist_ok=True)
            os.makedirs(self.rules_dir, exist_ok=True)
            
            # Konfigurasi Suricata
            await self._configure_suricata()
            
            # Update aturan jika perlu
            await self._update_rules_if_needed()
            
            self.logger.info("Suricata IDS/IPS berhasil diinisialisasi")
        except Exception as e:
            self.logger.error(f"Error inisialisasi Suricata: {e}")
            raise
    
    async def _verify_suricata_installation(self):
        """Memverifikasi apakah Suricata terinstal"""
        try:
            result = subprocess.run(['suricata', '--version'], 
                                  capture_output=True, text=True, check=True)
            self.logger.info(f"Versi Suricata: {result.stdout.strip()}")
        except subprocess.CalledProcessError:
            self.logger.error("Suricata tidak ditemukan. Mohon instal Suricata terlebih dahulu.")
            raise RuntimeError("Suricata tidak terinstal")
        except FileNotFoundError:
            self.logger.error("Suricata tidak ditemukan di sistem.")
            raise RuntimeError("Suricata tidak ditemukan di PATH")
    
    async def _configure_suricata(self):
        """Mengkonfigurasi Suricata sesuai kebutuhan"""
        # Dalam implementasi nyata, kita akan membuat file konfigurasi Suricata
        # berdasarkan kebutuhan, tapi untuk contoh, kita asumsikan konfigurasi dasar telah ada
        
        # Pastikan direktori konfigurasi ada
        config_dir = os.path.dirname(self.config_file)
        os.makedirs(config_dir, exist_ok=True)
        
        # Buat file konfigurasi minimal jika belum ada
        if not os.path.exists(self.config_file):
            await self._create_default_config()
    
    async def _create_default_config(self):
        """Membuat file konfigurasi default Suricata"""
        default_config = {
            "vars": {
                "address-groups": {
                    "HOME_NET": "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]",
                    "EXTERNAL_NET": "!$HOME_NET",
                    "HTTP_SERVERS": "$HOME_NET",
                    "SMTP_SERVERS": "$HOME_NET",
                    "SQL_SERVERS": "$HOME_NET",
                    "DNS_SERVERS": "$HOME_NET",
                    "TELNET_SERVERS": "$HOME_NET",
                    "AIM_SERVERS": "$EXTERNAL_NET"
                },
                "port-groups": {
                    "HTTP_PORTS": "80",
                    "SHELLCODE_PORTS": "!80",
                    "ORACLE_PORTS": "1521",
                    "SSH_PORTS": "22",
                    "DNP3_PORTS": "20000",
                    "MODBUS_PORTS": "502",
                    "ENIP_PORTS": "44818,2222"
                }
            },
            "default-log-dir": self.log_dir,
            "logging": {
                "default-log-level": self.log_level,
                "outputs": [
                    {
                        "eve-log": {
                            "enabled": True,
                            " filetype": "regular",
                            "filename": "eve.json",
                            "types": [
                                {
                                    "alert": {
                                        "payload": True,
                                        "payload-buffer-size": "4kb",
                                        "payload-printable": True,
                                        "packet": True,
                                        "metadata": True
                                    }
                                },
                                {
                                    "http": {
                                        "extended": True
                                    }
                                },
                                {
                                    "dns": {}
                                },
                                {
                                    "tls": {
                                        "extended": True
                                    }
                                },
                                {
                                    "files": {
                                        "force-magic": True,
                                        "force-hash": True
                                    }
                                }
                            ]
                        }
                    },
                    {
                        "alert-fast": {
                            "enabled": True,
                            "filename": "alert-fast.log"
                        }
                    }
                ]
            },
            "app-layer": {
                "protocols": {
                    "tls": {
                        "enabled": True,
                        "ja3-fingerprints": True
                    },
                    "http": {
                        "enabled": True
                    },
                    "dns": {
                        "enabled": True
                    }
                }
            },
            "af-packet": {
                "interface": "eth0",
                "threads": 1,
                "cluster-id": 99,
                "cluster-type": "cluster_flow",
                "defrag": True,
                "use-mmap": True
            }
        }
        
        async with aiofiles.open(self.config_file, 'w') as f:
            await f.write(json.dumps(default_config, indent=2))
        
        self.logger.info(f"File konfigurasi default Suricata dibuat: {self.config_file}")
    
    async def _update_rules_if_needed(self):
        """Update aturan Suricata jika interval telah terlewati"""
        current_time = time.time()
        
        if current_time - self.last_update_time >= self.rules_update_interval:
            await self.update_rules()
            self.last_update_time = current_time
    
    async def update_rules(self):
        """Melakukan update aturan Suricata"""
        try:
            self.logger.info("Memperbarui aturan Suricata...")
            
            # Dalam implementasi nyata, ini akan mengunduh aturan dari sumber terpercaya
            # dan menempatkannya di direktori aturan Suricata
            
            # Contoh: unduh aturan komunitas
            # subprocess.run(['suricata-update', 'update-sources'], check=True)
            # subprocess.run(['suricata-update', 'enable-source', 'oisf/trafficid'], check=True)
            # subprocess.run(['suricata-update', 'enable-source', 'et/open'], check=True)
            # subprocess.run(['suricata-update', 'reload'], check=True)
            
            # Untuk contoh, kita akan membuat aturan sederhana
            await self._create_sample_rules()
            
            self.logger.info("Aturan Suricata berhasil diperbarui")
            
            # Restart Suricata untuk menerapkan aturan baru
            await self.reload_suricata()
            
        except Exception as e:
            self.logger.error(f"Error saat update aturan: {e}")
            raise
    
    async def _create_sample_rules(self):
        """Membuat aturan contoh untuk Suricata"""
        sample_rules = [
            # Aturan untuk mendeteksi port scanning
            'alert tcp any any -> any any (msg:"DETECT Port Scanning"; flags:S; threshold:type both, track by_src, count 10, seconds 60; classtype:attempted-recon; sid:1000001; rev:1;)',
            
            # Aturan untuk mendeteksi SQL injection sederhana
            'alert http any any -> any any (msg:"DETECT SQL Injection Attempt"; content:"SELECT"; nocase; pcre:"/SELECT\\s+\\w+\\s+FROM\\s+\\w+/i"; classtype:web-application-attack; sid:1000002; rev:1;)',
            
            # Aturan untuk mendeteksi buffer overflow
            'alert tcp any any -> any any (msg:"DETECT Potential Buffer Overflow"; content:"A"; depth:1000; classtype:attempted-admin; sid:1000003; rev:1;)',
            
            # Aturan untuk mendeteksi shellshock
            'alert http any any -> any any (msg:"DETECT Shellshock Attempt"; content:"()"; content:"{ :; };"; distance:0; classtype:web-application-attack; sid:1000004; rev:1;)'
        ]
        
        rules_file = os.path.join(self.rules_dir, 'security_network.rules')
        
        async with aiofiles.open(rules_file, 'w') as f:
            for rule in sample_rules:
                await f.write(rule + '\n')
        
        self.logger.info(f"Aturan contoh dibuat di: {rules_file}")
    
    async def start_suricata(self):
        """Memulai layanan Suricata"""
        try:
            # Dalam implementasi nyata, kita akan menjalankan Suricata sebagai service
            # Untuk contoh ini, kita hanya log pesan
            cmd = [
                'suricata',
                '-c', self.config_file,
                '-l', self.log_dir,
                '--af-packet'
            ]
            
            self.logger.info(f"Memulai Suricata dengan perintah: {' '.join(cmd)}")
            
            # Dalam implementasi nyata, kita akan menjalankan proses Suricata
            # process = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            # return process
            
        except Exception as e:
            self.logger.error(f"Error memulai Suricata: {e}")
            raise
    
    async def reload_suricata(self):
        """Reload konfigurasi dan aturan Suricata"""
        try:
            self.logger.info("Mengirim sinyal reload ke Suricata...")
            
            # Kirim sinyal SIGUSR2 ke proses Suricata untuk reload rules
            subprocess.run(['pkill', '-USR2', 'suricata'], check=False)
            
            self.logger.info("Sinyal reload dikirim ke Suricata")
            
        except Exception as e:
            self.logger.error(f"Error saat reload Suricata: {e}")
            raise
    
    async def stop_suricata(self):
        """Menghentikan layanan Suricata"""
        try:
            self.logger.info("Menghentikan layanan Suricata...")
            
            # Kirim sinyal SIGTERM ke proses Suricata
            subprocess.run(['pkill', 'suricata'], check=False)
            
            self.logger.info("Layanan Suricata dihentikan")
            
        except Exception as e:
            self.logger.error(f"Error saat menghentikan Suricata: {e}")
            raise
    
    async def run(self):
        """Fungsi utama loop untuk Suricata"""
        # Periksa apakah perlu update aturan
        await self._update_rules_if_needed()
        
        # Baca log untuk mendeteksi ancaman
        await self._process_alerts()
    
    async def _process_alerts(self):
        """Memproses alert dari Suricata"""
        try:
            # Lokasi file log Suricata
            eve_log = os.path.join(self.log_dir, 'eve.json')
            
            if os.path.exists(eve_log):
                # Baca file log Suricata
                async with aiofiles.open(eve_log, 'r') as f:
                    lines = await f.readlines()
                    
                    # Proses setiap baris alert
                    alert_count = 0
                    for line in lines:
                        try:
                            event = json.loads(line)
                            if event.get('event_type') == 'alert':
                                self._handle_alert(event)
                                alert_count += 1
                        except json.JSONDecodeError:
                            continue  # Lewati baris yang tidak valid
                    
                    if alert_count > 0:
                        self.logger.info(f"{alert_count} alert diproses dari Suricata")
                    
            # Kosongkan file log setelah diproses jika terlalu besar
            if os.path.exists(eve_log) and os.path.getsize(eve_log) > 10 * 1024 * 1024:  # 10MB
                async with aiofiles.open(eve_log, 'w') as f:
                    await f.write('')
                    
        except Exception as e:
            self.logger.error(f"Error memproses alert Suricata: {e}")
    
    def _handle_alert(self, alert: Dict):
        """Menangani alert dari Suricata"""
        # Log alert
        self.logger.warning(f"Alert Suricata: {alert.get('alert', {}).get('signature', 'Unknown')}")
        
        # Di implementasi nyata, kita mungkin ingin:
        # - Mengirim notifikasi ke admin
        # - Memblokir IP sumber
        # - Menyimpan ke database
        # - Mencatat untuk analisis lanjut
        
        # Contoh: dapatkan informasi dari alert
        src_ip = alert.get('src_ip')
        dst_ip = alert.get('dest_ip')
        severity = alert.get('alert', {}).get('severity', 0)
        
        if src_ip:
            self.logger.info(f"Alamat sumber: {src_ip}")
        if dst_ip:
            self.logger.info(f"Alamat tujuan: {dst_ip}")
        if severity >= self.alert_threshold:
            self.logger.critical(f"Alert dengan tingkat kritis terdeteksi (severity: {severity})")
    
    async def stop(self):
        """Menghentikan layanan Suricata"""
        self.logger.info("Menghentikan layanan Suricata...")
        await self.stop_suricata()
        self.logger.info("Layanan Suricata dihentikan")
    
    def get_status(self) -> Dict:
        """Mendapatkan status Suricata"""
        try:
            # Cek apakah proses Suricata sedang berjalan
            result = subprocess.run(['pgrep', 'suricata'], 
                                  capture_output=True, text=True, check=False)
            running = len(result.stdout.strip()) > 0
            
            return {
                'running': running,
                'config_file': self.config_file,
                'rules_directory': self.rules_dir,
                'last_update': datetime.fromtimestamp(self.last_update_time).isoformat() if self.last_update_time > 0 else 'Never'
            }
        except Exception as e:
            return {'running': False, 'error': str(e)}