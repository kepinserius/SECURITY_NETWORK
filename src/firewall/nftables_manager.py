"""
Manajer Firewall berbasis nftables
Menangani konfigurasi firewall, NAT, dan rate limiting
"""

import subprocess
import logging
from typing import Dict, List, Optional
import asyncio
import os


class NftablesManager:
    """
    Kelas untuk mengelola firewall menggunakan nftables
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.logger = logging.getLogger('SecurityNetwork.Firewall')
        self.nftables_rules_file = config.get('rules_file', '/etc/nftables.conf')
        self.default_policy = config.get('default_policy', 'drop')
        self.allow_established = config.get('allow_established', True)
        self.rate_limiting = config.get('rate_limiting', {})
        
        # Nama tabel dan chain utama
        self.table_name = "security_network"
        self.filter_chain = "filter"
        self.nat_chain = "nat"
    
    async def initialize(self):
        """Inisialisasi firewall dan membuat aturan dasar"""
        self.logger.info("Menginisialisasi firewall nftables...")
        
        try:
            # Buat tabel dasar
            await self._create_basic_tables()
            
            # Buat aturan default
            await self._create_default_rules()
            
            # Aktifkan IP forwarding jika perlu
            await self._enable_ip_forwarding()
            
            # Terapkan rate limiting jika diaktifkan
            if self.rate_limiting.get('enabled', False):
                await self._setup_rate_limiting()
            
            self.logger.info("Firewall nftables berhasil diinisialisasi")
        except Exception as e:
            self.logger.error(f"Error inisialisasi firewall: {e}")
            raise
    
    async def _create_basic_tables(self):
        """Membuat tabel dan chain dasar untuk firewall"""
        try:
            # Hapus tabel lama jika ada
            subprocess.run(['nft', 'delete', 'table', 'inet', self.table_name], 
                          stderr=subprocess.DEVNULL, check=False)
            
            # Buat tabel inet (IPv4 dan IPv6)
            subprocess.run(['nft', 'add', 'table', 'inet', self.table_name], 
                          check=True, capture_output=True)
            
            # Buat chain filter input
            subprocess.run(['nft', 'add', 'chain', 'inet', self.table_name, 'input', 
                           '{ type filter hook input priority 0; policy accept; }'], 
                          check=True, capture_output=True)
            
            # Buat chain filter forward
            subprocess.run(['nft', 'add', 'chain', 'inet', self.table_name, 'forward', 
                           '{ type filter hook forward priority 0; policy accept; }'], 
                          check=True, capture_output=True)
            
            # Buat chain filter output
            subprocess.run(['nft', 'add', 'chain', 'inet', self.table_name, 'output', 
                           '{ type filter hook output priority 0; policy accept; }'], 
                          check=True, capture_output=True)
            
            # Buat chain untuk NAT jika diaktifkan
            if self.config.get('nat_enabled', True):
                subprocess.run(['nft', 'add', 'chain', 'inet', self.table_name, 'prerouting', 
                               '{ type nat hook prerouting priority -100; policy accept; }'], 
                              check=True, capture_output=True)
                
                subprocess.run(['nft', 'add', 'chain', 'inet', self.table_name, 'postrouting', 
                               '{ type nat hook postrouting priority 100; policy accept; }'], 
                              check=True, capture_output=True)
                
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error membuat tabel nftables: {e}")
            raise
        except Exception as e:
            self.logger.error(f"Error tidak terduga saat membuat tabel: {e}")
            raise
    
    async def _create_default_rules(self):
        """Membuat aturan default untuk firewall"""
        try:
            # Aturan untuk koneksi established dan related
            if self.allow_established:
                subprocess.run([
                    'nft', 'add', 'rule', 'inet', self.table_name, 'input',
                    'ct', 'state', 'established,related', 'accept'
                ], check=True, capture_output=True)
                
                subprocess.run([
                    'nft', 'add', 'rule', 'inet', self.table_name, 'forward',
                    'ct', 'state', 'established,related', 'accept'
                ], check=True, capture_output=True)
            
            # Aturan untuk loopback
            subprocess.run([
                'nft', 'add', 'rule', 'inet', self.table_name, 'input',
                'iifname', '"lo"', 'accept'
            ], check=True, capture_output=True)
            
            # Aturan untuk lalu lintas lokal
            subprocess.run([
                'nft', 'add', 'rule', 'inet', self.table_name, 'input',
                'ip', 'saddr', '127.0.0.0/8', 'drop'
            ], check=True, capture_output=True)
            
            # Set default policy berdasarkan konfigurasi
            if self.default_policy.lower() == 'drop':
                subprocess.run([
                    'nft', 'add', 'rule', 'inet', self.table_name, 'input',
                    'drop'
                ], check=True, capture_output=True)
            
            # Aturan untuk protokol penting (ICMP)
            subprocess.run([
                'nft', 'add', 'rule', 'inet', self.table_name, 'input',
                'icmp', 'type', 'echo-request', 'limit', 'rate', '5/second', 'accept'
            ], check=True, capture_output=True)
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error membuat aturan default: {e}")
            raise
        except Exception as e:
            self.logger.error(f"Error tidak terduga saat membuat aturan default: {e}")
            raise
    
    async def _enable_ip_forwarding(self):
        """Mengaktifkan IP forwarding untuk NAT"""
        try:
            # Aktifkan IP forwarding
            with open('/proc/sys/net/ipv4/ip_forward', 'w') as f:
                f.write('1\n')
                
            # Aktifkan IPv6 forwarding
            with open('/proc/sys/net/ipv6/conf/all/forwarding', 'w') as f:
                f.write('1\n')
                
            self.logger.info("IP forwarding diaktifkan")
        except Exception as e:
            self.logger.error(f"Gagal mengaktifkan IP forwarding: {e}")
            raise
    
    async def _setup_rate_limiting(self):
        """Mengatur rate limiting untuk proteksi DDoS"""
        try:
            threshold = self.rate_limiting.get('threshold', 100)
            
            # Buat set untuk rate limiting
            subprocess.run([
                'nft', 'add', 'map', 'inet', self.table_name, 'rate_limit_map',
                '{ type ipv4_addr : verdict; }'
            ], check=True, capture_output=True)
            
            # Tambahkan aturan rate limiting di chain input
            subprocess.run([
                'nft', 'add', 'rule', 'inet', self.table_name, 'input',
                'tcp', 'limit', f'rate', f'{threshold}pps', 'burst', f'{threshold*2}pkts', 'accept'
            ], check=True, capture_output=True)
            
            self.logger.info(f"Rate limiting diaktifkan: {threshold} pps")
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error mengatur rate limiting: {e}")
            raise
        except Exception as e:
            self.logger.error(f"Error tidak terduga saat mengatur rate limiting: {e}")
            raise
    
    async def add_rule(self, rule_spec: str):
        """Menambahkan aturan firewall baru"""
        try:
            cmd = ['nft', 'add', 'rule', 'inet', self.table_name, 'input'] + rule_spec.split()
            subprocess.run(cmd, check=True, capture_output=True)
            self.logger.info(f"Aturan ditambahkan: {' '.join(cmd[5:])}")
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error menambahkan aturan: {e}")
            raise
    
    async def remove_rule(self, rule_spec: str):
        """Menghapus aturan firewall"""
        try:
            cmd = ['nft', 'delete', 'rule', 'inet', self.table_name, 'input'] + rule_spec.split()
            subprocess.run(cmd, check=True, capture_output=True)
            self.logger.info(f"Aturan dihapus: {' '.join(cmd[6:])}")
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error menghapus aturan: {e}")
            raise
    
    async def add_port_forwarding(self, proto: str, ext_port: int, int_ip: str, int_port: int):
        """Menambahkan aturan port forwarding (NAT)"""
        try:
            subprocess.run([
                'nft', 'add', 'rule', 'inet', self.table_name, 'prerouting',
                'ip', 'proto', proto, 'dport', str(ext_port),
                'dnat', f'to {int_ip}:{int_port}'
            ], check=True, capture_output=True)
            
            # Izinkan forward untuk koneksi yang diteruskan
            subprocess.run([
                'nft', 'add', 'rule', 'inet', self.table_name, 'forward',
                'ip', 'saddr', int_ip, 'ip', 'daddr', '!=', int_ip,
                'tcp', 'dport', str(int_port), 'accept'
            ], check=True, capture_output=True)
            
            self.logger.info(f"Port forwarding ditambahkan: {ext_port} -> {int_ip}:{int_port}")
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error menambahkan port forwarding: {e}")
            raise
    
    async def run(self):
        """Fungsi utama loop untuk firewall"""
        # Di implementasi nyata, ini akan memantau dan menyesuaikan aturan secara dinamis
        # Untuk saat ini, kita hanya cek status nftables
        try:
            result = subprocess.run(['nft', 'list', 'tables'], 
                                  capture_output=True, text=True, check=True)
            if self.table_name not in result.stdout:
                self.logger.warning("Tabel nftables tidak ditemukan, merekonstruksi...")
                await self.initialize()
        except subprocess.CalledProcessError:
            self.logger.error("nftables tidak berjalan, mencoba inisialisasi ulang...")
            await self.initialize()
    
    async def stop(self):
        """Menghentikan layanan firewall"""
        self.logger.info("Menghentikan layanan firewall...")
        
        # Opsional: Hapus tabel yang dibuat
        # Hati-hati dengan ini karena bisa memutus semua koneksi
        try:
            subprocess.run(['nft', 'flush', 'table', 'inet', self.table_name], 
                          stderr=subprocess.DEVNULL, check=False)
        except Exception as e:
            self.logger.error(f"Error saat membersihkan tabel: {e}")
        
        self.logger.info("Layanan firewall dihentikan")
    
    def get_status(self) -> Dict:
        """Mendapatkan status firewall"""
        try:
            result = subprocess.run(['nft', 'list', 'ruleset'], 
                                  capture_output=True, text=True, check=True)
            tables = result.stdout.count(self.table_name)
            return {
                'active': tables > 0,
                'table_name': self.table_name,
                'rules_count': len(result.stdout.split('\n')) - 1 if result.stdout else 0
            }
        except subprocess.CalledProcessError:
            return {'active': False, 'error': 'nftables command failed'}