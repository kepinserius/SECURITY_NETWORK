"""
Manajer VPN berbasis WireGuard
Menangani koneksi site-to-site dan remote access VPN
"""

import subprocess
import logging
import asyncio
import os
import ipaddress
from typing import Dict, List, Optional
from dataclasses import dataclass
import secrets
import base64


@dataclass
class VPNPeer:
    """Kelas untuk mengelola peer WireGuard"""
    public_key: str
    allowed_ips: List[str]
    endpoint: Optional[str] = None
    persistent_keepalive: int = 25
    name: str = ""
    description: str = ""


class WireguardManager:
    """
    Kelas untuk mengelola VPN WireGuard
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.logger = logging.getLogger('SecurityNetwork.WireGuard')
        self.config_dir = config.get('config_dir', '/etc/wireguard')
        self.interface_name = 'wg0'  # Nama interface WireGuard default
        self.listen_port = config.get('port', 51280)
        self.allowed_ips = config.get('allowed_ips', ['10.0.0.0/24'])
        self.peers: Dict[str, VPNPeer] = {}
        
        # Pastikan direktori konfigurasi ada
        try:
            os.makedirs(self.config_dir, exist_ok=True)
        except PermissionError:
            # Jika tidak bisa membuat di sistem, gunakan temp sebagai fallback untuk testing
            import tempfile
            self.config_dir = tempfile.mkdtemp(prefix='security_network_wireguard_')
            self.logger.warning(f"Using temporary directory for WireGuard config due to permission issues: {self.config_dir}")
    
    async def initialize(self):
        """Inisialisasi layanan WireGuard"""
        self.logger.info("Menginisialisasi WireGuard VPN...")
        
        try:
            # Verifikasi apakah WireGuard terinstal
            await self._verify_wireguard_installation()
            
            # Generate key pair jika belum ada
            await self._ensure_key_pair()
            
            # Buat konfigurasi default
            await self._create_default_config()
            
            # Hidupkan interface WireGuard
            await self._up_interface()
            
            self.logger.info("WireGuard VPN berhasil diinisialisasi")
        except Exception as e:
            self.logger.error(f"Error inisialisasi WireGuard: {e}")
            raise
    
    async def _verify_wireguard_installation(self):
        """Memverifikasi apakah WireGuard terinstal"""
        try:
            result = subprocess.run(['wg', '--version'], 
                                  capture_output=True, text=True, check=True)
            self.logger.info(f"WireGuard versi: {result.stdout.strip()}")
        except subprocess.CalledProcessError:
            self.logger.error("WireGuard tidak ditemukan. Mohon instal WireGuard terlebih dahulu.")
            raise RuntimeError("WireGuard tidak terinstal")
        except FileNotFoundError:
            self.logger.error("WireGuard tidak ditemukan di sistem.")
            raise RuntimeError("WireGuard tidak ditemukan di PATH")
    
    async def _ensure_key_pair(self):
        """Membuat key pair WireGuard jika belum ada"""
        private_key_path = os.path.join(self.config_dir, f'{self.interface_name}.private')
        public_key_path = os.path.join(self.config_dir, f'{self.interface_name}.public')
        
        if not os.path.exists(private_key_path):
            # Generate private key
            result = subprocess.run(['wg', 'genkey'], 
                                  capture_output=True, text=True, check=True)
            private_key = result.stdout.strip()
            
            # Simpan private key dengan permission aman
            with open(private_key_path, 'w') as f:
                f.write(private_key)
            os.chmod(private_key_path, 0o600)  # Hanya owner yang bisa baca
            
            # Generate public key dari private key
            result = subprocess.run(['wg', 'pubkey'], 
                                  input=private_key, 
                                  capture_output=True, text=True, check=True)
            public_key = result.stdout.strip()
            
            # Simpan public key
            with open(public_key_path, 'w') as f:
                f.write(public_key)
            
            self.logger.info("Key pair WireGuard dibuat")
        else:
            self.logger.info("Key pair WireGuard sudah ada")
    
    async def _create_default_config(self):
        """Membuat file konfigurasi default WireGuard"""
        config_path = os.path.join(self.config_dir, f'{self.interface_name}.conf')
        
        # Baca private key
        private_key_path = os.path.join(self.config_dir, f'{self.interface_name}.private')
        with open(private_key_path, 'r') as f:
            private_key = f.read().strip()
        
        # Buat konfigurasi default
        config_content = f"""[Interface]
PrivateKey = {private_key}
Address = 10.0.0.1/24
ListenPort = {self.listen_port}
SaveConfig = false

# Peer configurations will be added dynamically
"""
        
        with open(config_path, 'w') as f:
            f.write(config_content)
        
        # Set permission aman
        os.chmod(config_path, 0o600)
        
        self.logger.info(f"File konfigurasi WireGuard dibuat: {config_path}")
    
    async def _up_interface(self):
        """Menghidupkan interface WireGuard"""
        try:
            config_path = os.path.join(self.config_dir, f'{self.interface_name}.conf')
            
            # Hidupkan interface
            subprocess.run(['wg-quick', 'up', config_path], 
                          capture_output=True, check=True)
            
            self.logger.info(f"Interface {self.interface_name} dihidupkan")
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error menghidupkan interface WireGuard: {e}")
            raise
        except FileNotFoundError:
            self.logger.error("wg-quick tidak ditemukan. Pastikan wireguard-tools terinstal.")
            raise RuntimeError("wireguard-tools tidak terinstal")
    
    async def _down_interface(self):
        """Menurunkan interface WireGuard"""
        try:
            config_path = os.path.join(self.config_dir, f'{self.interface_name}.conf')
            
            # Turunkan interface
            subprocess.run(['wg-quick', 'down', config_path], 
                          capture_output=True, check=False)  # Jangan check karena mungkin interface tidak aktif
            
            self.logger.info(f"Interface {self.interface_name} diturunkan")
        except Exception as e:
            self.logger.error(f"Error menurunkan interface WireGuard: {e}")
    
    async def add_peer(self, peer: VPNPeer) -> str:
        """Menambahkan peer baru ke WireGuard"""
        try:
            # Tambahkan peer ke daftar
            self.peers[peer.public_key] = peer
            
            # Update konfigurasi
            await self._update_config_with_peers()
            
            # Reload konfigurasi
            await self._reload_config()
            
            self.logger.info(f"Peer ditambahkan: {peer.name or peer.public_key[:16]}...")
            return peer.public_key
        except Exception as e:
            self.logger.error(f"Error menambahkan peer: {e}")
            raise
    
    async def remove_peer(self, public_key: str):
        """Menghapus peer dari WireGuard"""
        try:
            if public_key in self.peers:
                del self.peers[public_key]
                
                # Update konfigurasi
                await self._update_config_with_peers()
                
                # Reload konfigurasi
                await self._reload_config()
                
                self.logger.info(f"Peer dihapus: {public_key[:16]}...")
            else:
                self.logger.warning(f"Peer tidak ditemukan: {public_key[:16]}...")
        except Exception as e:
            self.logger.error(f"Error menghapus peer: {e}")
            raise
    
    async def _update_config_with_peers(self):
        """Memperbarui file konfigurasi dengan semua peer"""
        config_path = os.path.join(self.config_dir, f'{self.interface_name}.conf')
        
        # Baca private key
        private_key_path = os.path.join(self.config_dir, f'{self.interface_name}.private')
        with open(private_key_path, 'r') as f:
            private_key = f.read().strip()
        
        # Bangun konfigurasi
        config_content = f"""[Interface]
PrivateKey = {private_key}
Address = 10.0.0.1/24
ListenPort = {self.listen_port}
SaveConfig = false

"""
        
        # Tambahkan semua peer
        for peer in self.peers.values():
            config_content += f"""[Peer]
PublicKey = {peer.public_key}
AllowedIPs = {','.join(peer.allowed_ips)}
PersistentKeepalive = {peer.persistent_keepalive}
{'# ' + peer.name if peer.name else ''}
{'# ' + peer.description if peer.description else ''}

"""
        
        with open(config_path, 'w') as f:
            f.write(config_content)
        
        # Set permission aman
        os.chmod(config_path, 0o600)
    
    async def _reload_config(self):
        """Reload konfigurasi WireGuard"""
        try:
            config_path = os.path.join(self.config_dir, f'{self.interface_name}.conf')
            
            # Gunakan wg untuk reload konfigurasi (tanpa mematikan interface)
            subprocess.run(['wg', 'setconf', self.interface_name, config_path], 
                          capture_output=True, check=True)
            
            self.logger.info("Konfigurasi WireGuard direload")
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error reload konfigurasi WireGuard: {e}")
            raise
    
    def generate_client_config(self, server_public_key: str, client_private_key: str, 
                              client_ip: str, server_endpoint: str) -> str:
        """Generate konfigurasi client WireGuard"""
        client_config = f"""[Interface]
PrivateKey = {client_private_key}
Address = {client_ip}
DNS = 10.0.0.1

[Peer]
PublicKey = {server_public_key}
Endpoint = {server_endpoint}:{self.listen_port}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""
        return client_config
    
    async def get_vpn_status(self) -> Dict:
        """Mendapatkan status koneksi VPN"""
        try:
            result = subprocess.run(['wg', 'show', self.interface_name, 'dump'], 
                                  capture_output=True, text=True, check=True)
            
            # Parse output wg dump
            lines = result.stdout.strip().split('\n')[1:]  # Lewati header
            peers = []
            
            for line in lines:
                if line.strip():
                    fields = line.split('\t')
                    if len(fields) >= 5:
                        peers.append({
                            'public_key': fields[0],
                            'endpoint': fields[1],
                            'allowed_ips': fields[2],
                            'latest_handshake': fields[4],
                            'transfer_rx': fields[5],
                            'transfer_tx': fields[6]
                        })
            
            return {
                'interface': self.interface_name,
                'port': self.listen_port,
                'total_peers': len(self.peers),
                'connected_peers': len(peers),
                'peers': peers
            }
        except subprocess.CalledProcessError:
            return {
                'interface': self.interface_name,
                'active': False,
                'error': 'Interface tidak aktif'
            }
        except Exception as e:
            return {
                'interface': self.interface_name,
                'active': False,
                'error': str(e)
            }
    
    async def create_site_to_site_vpn(self, remote_endpoint: str, remote_public_key: str, 
                                    allowed_networks: List[str]) -> str:
        """Membuat konfigurasi site-to-site VPN"""
        try:
            # Generate key pair untuk tunnel site-to-site
            private_key = subprocess.run(['wg', 'genkey'], 
                                       capture_output=True, text=True, check=True).stdout.strip()
            public_key = subprocess.run(['wg', 'pubkey'], 
                                      input=private_key, 
                                      capture_output=True, text=True, check=True).stdout.strip()
            
            # Tentukan IP internal untuk tunnel ini
            # Dalam implementasi nyata, ini akan diambil dari pool IP yang tersedia
            tunnel_ip = f"10.0.100.{len(self.peers)+1}/32"
            
            # Buat peer untuk site-to-site
            peer = VPNPeer(
                public_key=remote_public_key,
                allowed_ips=allowed_networks,
                endpoint=f"{remote_endpoint}:{self.listen_port}",
                persistent_keepalive=25,
                name=f"site-to-site-{len(self.peers)+1}",
                description=f"Site-to-site tunnel ke {remote_endpoint}"
            )
            
            # Tambahkan peer ke konfigurasi
            await self.add_peer(peer)
            
            # Generate konfigurasi client untuk remote site
            client_config = self.generate_client_config(
                await self.get_server_public_key(),
                private_key,
                tunnel_ip.split('/')[0] + "/24",  # IP untuk sisi client
                remote_endpoint
            )
            
            self.logger.info(f"Site-to-site VPN dibuat ke {remote_endpoint}")
            
            return client_config
        except Exception as e:
            self.logger.error(f"Error membuat site-to-site VPN: {e}")
            raise
    
    async def get_server_public_key(self) -> str:
        """Mendapatkan public key server"""
        try:
            public_key_path = os.path.join(self.config_dir, f'{self.interface_name}.public')
            with open(public_key_path, 'r') as f:
                return f.read().strip()
        except Exception as e:
            self.logger.error(f"Error mendapatkan public key server: {e}")
            raise
    
    async def run(self):
        """Fungsi utama loop untuk WireGuard"""
        # Dalam implementasi nyata, ini akan memonitor status koneksi
        # Untuk versi ini, kita hanya cek apakah interface aktif
        try:
            status = await self.get_vpn_status()
            if not status.get('active', True):
                self.logger.warning("Interface WireGuard tidak aktif, mencoba restart...")
                await self._down_interface()
                await self._up_interface()
        except Exception as e:
            self.logger.error(f"Error saat memonitor WireGuard: {e}")
    
    async def stop(self):
        """Menghentikan layanan WireGuard"""
        self.logger.info("Menghentikan layanan WireGuard...")
        await self._down_interface()
        self.logger.info("Layanan WireGuard dihentikan")
    
    def get_peer_list(self) -> List[Dict]:
        """Mendapatkan daftar semua peer"""
        return [
            {
                'name': peer.name,
                'public_key': peer.public_key[:16] + "...",  # Hanya tampilkan awal key
                'allowed_ips': peer.allowed_ips,
                'endpoint': peer.endpoint,
                'description': peer.description
            }
            for peer in self.peers.values()
        ]