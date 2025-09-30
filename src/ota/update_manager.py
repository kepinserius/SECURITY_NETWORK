"""
Manajer OTA Update
Menangani pembaruan firmware secara remote
"""

import asyncio
import logging
import hashlib
import json
import os
import subprocess
import tempfile
import requests
import shutil
from typing import Dict, List, Optional
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization
from dataclasses import dataclass


@dataclass
class UpdateManifest:
    """Kelas untuk menyimpan informasi update"""
    version: str
    url: str
    checksum: str
    signature: str
    description: str
    required: bool
    size: int


class UpdateManager:
    """
    Kelas untuk mengelola pembaruan firmware OTA
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.logger = logging.getLogger('SecurityNetwork.OTA')
        self.update_server = config.get('update_server', 'https://updates.securitynetwork.io')
        self.check_interval = config.get('check_interval', 86400)  # 24 jam dalam detik
        self.signature_verification = config.get('signature_verification', True)
        self.backup_before_update = config.get('backup_before_update', True)
        
        # Lokasi file penting - gunakan konfigurasi atau default
        self.current_version_file = config.get('current_version_file', '/etc/security_network/version')
        self.firmware_dir = config.get('firmware_dir', '/opt/security_network/firmware')
        self.backup_dir = config.get('backup_dir', '/opt/security_network/backup')
        self.public_key_path = config.get('public_key_path', '/etc/security_network/public.key')
        
        # Pastikan direktori ada (buat hanya jika perlu dan bisa)
        try:
            os.makedirs(self.firmware_dir, exist_ok=True)
            os.makedirs(self.backup_dir, exist_ok=True)
        except PermissionError:
            # Jika tidak bisa membuat direktori di sistem, gunakan temp sebagai fallback
            import tempfile
            self.firmware_dir = tempfile.mkdtemp(prefix='security_network_firmware_')
            self.backup_dir = tempfile.mkdtemp(prefix='security_network_backup_')
            self.logger.warning(f"Using temporary directories due to permission issues - firmware: {self.firmware_dir}, backup: {self.backup_dir}")
        
        # Status update
        self.last_check_time = 0
        self.is_updating = False
        self.current_version = self._get_current_version()
    
    def _get_current_version(self) -> str:
        """Mendapatkan versi firmware saat ini"""
        try:
            if os.path.exists(self.current_version_file):
                with open(self.current_version_file, 'r') as f:
                    return f.read().strip()
            else:
                # Jika tidak ada file versi, asumsikan versi awal
                return "1.0.0"
        except Exception as e:
            self.logger.error(f"Error membaca versi saat ini: {e}")
            return "1.0.0"
    
    async def check_for_updates(self):
        """Memeriksa update firmware yang tersedia"""
        if self.is_updating:
            return  # Hindari cek ganda saat update berlangsung
        
        self.logger.info("Memeriksa update firmware...")
        
        try:
            # Dapatkan manifest update dari server
            manifest = await self._fetch_update_manifest()
            
            if manifest and self._is_newer_version(manifest.version):
                self.logger.info(f"Update tersedia: {self.current_version} -> {manifest.version}")
                
                # Terapkan update jika tersedia
                await self._apply_update(manifest)
            else:
                self.logger.info("Tidak ada update tersedia")
                
        except Exception as e:
            self.logger.error(f"Error saat memeriksa update: {e}")
    
    async def _fetch_update_manifest(self) -> Optional[UpdateManifest]:
        """Mengambil manifest update dari server"""
        try:
            url = f"{self.update_server}/api/v1/updates/latest"
            headers = {
                'User-Agent': f'SecurityNetwork/{self.current_version}',
                'X-Device-Version': self.current_version,
                'X-Device-ID': self._get_device_id()  # Fungsi untuk mendapatkan ID unik perangkat
            }
            
            response = requests.get(url, headers=headers, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            
            # Validasi data manifest
            if not all(key in data for key in ['version', 'url', 'checksum', 'signature']):
                raise ValueError("Manifest update tidak lengkap")
            
            return UpdateManifest(
                version=data['version'],
                url=data['url'],
                checksum=data['checksum'],
                signature=data['signature'],
                description=data.get('description', ''),
                required=data.get('required', False),
                size=data.get('size', 0)
            )
            
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error menghubungi server update: {e}")
            return None
        except Exception as e:
            self.logger.error(f"Error memproses manifest update: {e}")
            return None
    
    def _is_newer_version(self, new_version: str) -> bool:
        """Memeriksa apakah versi baru lebih tinggi dari saat ini"""
        try:
            # Sederhanakan pembandingan versi (dalam implementasi nyata mungkin gunakan library semver)
            current_parts = [int(x) for x in self.current_version.split('.')[:3]]
            new_parts = [int(x) for x in new_version.split('.')[:3]]
            
            for c, n in zip(current_parts, new_parts):
                if n > c:
                    return True
                elif n < c:
                    return False
            
            # Jika semua bagian sama, versi baru tidak lebih tinggi
            return False
        except Exception:
            # Jika parsing gagal, abaikan pembandingan dan asumsikan update tersedia
            return True
    
    def _get_device_id(self) -> str:
        """Mendapatkan ID unik perangkat"""
        try:
            # Gunakan MAC address dari interface pertama sebagai device ID
            import uuid
            mac = uuid.getnode()
            return f"device_{mac}"
        except Exception:
            return "unknown_device"
    
    async def _apply_update(self, manifest: UpdateManifest):
        """Menerapkan update firmware"""
        if self.is_updating:
            self.logger.warning("Update sedang berlangsung, lewati")
            return
        
        self.is_updating = True
        self.logger.info(f"Mengawali proses update ke versi {manifest.version}")
        
        try:
            # 1. Download firmware
            firmware_path = await self._download_firmware(manifest)
            
            # 2. Verifikasi checksum
            if not await self._verify_checksum(firmware_path, manifest.checksum):
                raise ValueError("Checksum firmware tidak cocok")
            
            # 3. Verifikasi signature jika diaktifkan
            if self.signature_verification:
                if not await self._verify_signature(firmware_path, manifest.signature):
                    raise ValueError("Verifikasi signature gagal")
            
            # 4. Backup sistem saat ini jika diaktifkan
            if self.backup_before_update:
                await self._create_backup()
            
            # 5. Install firmware baru
            await self._install_firmware(firmware_path, manifest.version)
            
            self.logger.info(f"Update berhasil diterapkan: {self.current_version} -> {manifest.version}")
            
            # Update versi saat ini
            self.current_version = manifest.version
            with open(self.current_version_file, 'w') as f:
                f.write(manifest.version)
            
        except Exception as e:
            self.logger.error(f"Error saat menerapkan update: {e}")
            
            # Coba rollback jika backup tersedia
            if self.backup_before_update:
                await self._rollback_update()
            
            raise
        finally:
            self.is_updating = False
    
    async def _download_firmware(self, manifest: UpdateManifest) -> str:
        """Mengunduh firmware ke lokal"""
        self.logger.info(f"Mengunduh firmware dari {manifest.url}")
        
        try:
            # Buat nama file sementara berdasarkan versi
            filename = f"firmware_{manifest.version}_{manifest.checksum[:8]}.img"
            filepath = os.path.join(self.firmware_dir, filename)
            
            # Jika firmware sudah ada dan checksum cocok, gunakan yang sudah ada
            if os.path.exists(filepath):
                if await self._verify_checksum(filepath, manifest.checksum):
                    self.logger.info("File firmware sudah ada, menggunakan cache")
                    return filepath
            
            # Download firmware
            response = requests.get(manifest.url, stream=True, timeout=300)  # 5 menit timeout
            response.raise_for_status()
            
            # Download dengan progress
            total_size = int(response.headers.get('content-length', 0))
            downloaded = 0
            
            with open(filepath, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        f.write(chunk)
                        downloaded += len(chunk)
                        
                        if total_size > 0:
                            progress = (downloaded / total_size) * 100
                            if progress % 10 == 0:  # Log setiap 10%
                                self.logger.info(f"Download {progress:.1f}%")
            
            self.logger.info(f"Firmware diunduh ke: {filepath}")
            return filepath
            
        except Exception as e:
            self.logger.error(f"Error mengunduh firmware: {e}")
            raise
    
    async def _verify_checksum(self, filepath: str, expected_checksum: str) -> bool:
        """Memverifikasi checksum file firmware"""
        self.logger.info("Memverifikasi checksum firmware...")
        
        try:
            hasher = hashlib.sha256()
            with open(filepath, 'rb') as f:
                # Baca file dalam chunk untuk efisiensi memori
                for chunk in iter(lambda: f.read(8192), b""):
                    hasher.update(chunk)
            
            actual_checksum = hasher.hexdigest()
            is_valid = actual_checksum.lower() == expected_checksum.lower()
            
            if is_valid:
                self.logger.info("Checksum firmware valid")
            else:
                self.logger.error(f"Checksum tidak cocok: {actual_checksum} vs {expected_checksum}")
            
            return is_valid
            
        except Exception as e:
            self.logger.error(f"Error memverifikasi checksum: {e}")
            return False
    
    async def _verify_signature(self, filepath: str, signature_b64: str) -> bool:
        """Memverifikasi signature firmware"""
        self.logger.info("Memverifikasi signature firmware...")
        
        try:
            # Baca public key
            if not os.path.exists(self.public_key_path):
                self.logger.error("Public key tidak ditemukan untuk verifikasi signature")
                return False
            
            with open(self.public_key_path, 'rb') as f:
                public_key_pem = f.read()
            
            # Load public key
            public_key = serialization.load_pem_public_key(public_key_pem)
            
            # Decode signature dari base64
            signature = bytes.fromhex(signature_b64)  # dalam implementasi nyata mungkin base64
            
            # Hitung hash dari firmware
            with open(filepath, 'rb') as f:
                firmware_data = f.read()
            firmware_hash = hashlib.sha256(firmware_data).digest()
            
            # Verifikasi signature
            try:
                public_key.verify(
                    signature,
                    firmware_hash,
                    padding.PKCS1v15(),
                    hashes.SHA256()
                )
                self.logger.info("Signature firmware valid")
                return True
            except Exception:
                self.logger.error("Signature firmware tidak valid")
                return False
                
        except Exception as e:
            self.logger.error(f"Error memverifikasi signature: {e}")
            return False
    
    async def _create_backup(self):
        """Membuat backup sistem sebelum update"""
        self.logger.info("Membuat backup sistem sebelum update...")
        
        try:
            timestamp = int(time.time())
            backup_name = f"backup_{self.current_version}_{timestamp}"
            backup_path = os.path.join(self.backup_dir, backup_name)
            
            # Dalam implementasi nyata, ini akan membuat backup dari:
            # - Konfigurasi sistem
            # - User data
            # - Database
            # - Log penting
            
            # Contoh backup konfigurasi (disesuaikan dengan kebutuhan sebenarnya)
            backup_config_dir = os.path.join(backup_path, 'config')
            os.makedirs(backup_config_dir, exist_ok=True)
            
            # Copy konfigurasi penting
            if os.path.exists('/etc/security_network/'):
                shutil.copytree('/etc/security_network/', 
                              os.path.join(backup_config_dir, 'security_network'),
                              dirs_exist_ok=True)
            
            self.logger.info(f"Backup dibuat di: {backup_path}")
            
        except Exception as e:
            self.logger.error(f"Error membuat backup: {e}")
            # Backup seharusnya opsional, bukan membatalkan update
            # karena mungkin tidak bisa backup saat sistem bermasalah
    
    async def _install_firmware(self, firmware_path: str, new_version: str):
        """Menginstal firmware baru"""
        self.logger.info(f"Menginstal firmware versi {new_version}")
        
        try:
            # Dalam implementasi nyata, ini akan:
            # 1. Mengekstrak firmware
            # 2. Mengganti file sistem
            # 3. Memperbarui bootloader jika perlu
            # 4. Menetapkan hak akses yang benar
            # 5. Melakukan pemeriksaan integritas
            
            # Untuk contoh ini, kita hanya akan mensimulasikan proses
            self.logger.info("Firmware baru berhasil diinstal")
            
            # Catat update di log
            update_log = {
                'timestamp': time.time(),
                'from_version': self.current_version,
                'to_version': new_version,
                'status': 'success',
                'firmware_path': firmware_path
            }
            
            # Simpan log update
            log_path = '/var/log/security_network/update.log'
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            with open(log_path, 'a') as f:
                f.write(json.dumps(update_log) + '\n')
                
        except Exception as e:
            self.logger.error(f"Error menginstal firmware: {e}")
            raise
    
    async def _rollback_update(self):
        """Melakukan rollback jika update gagal"""
        self.logger.info("Melakukan rollback update...")
        
        try:
            # Dalam implementasi nyata, ini akan mengembalikan sistem ke backup yang dibuat sebelum update
            # dan mungkin merestart sistem
            
            # Cari backup terbaru
            backup_dirs = [d for d in os.listdir(self.backup_dir) 
                          if d.startswith('backup_')]
            
            if backup_dirs:
                latest_backup = max(backup_dirs)
                self.logger.info(f"Backup terbaru ditemukan: {latest_backup}")
                
                # Dalam implementasi nyata, disini akan dikembalikan sistem dari backup
                # dan sistem direstart untuk menggunakan firmware sebelumnya
                
            else:
                self.logger.warning("Tidak ada backup ditemukan untuk rollback")
                
        except Exception as e:
            self.logger.error(f"Error melakukan rollback: {e}")
    
    async def manual_update(self, firmware_path: str):
        """Melakukan update manual dari file lokal"""
        if self.is_updating:
            raise Exception("Update sedang berlangsung")
        
        self.logger.info(f"Memulai update manual dari: {firmware_path}")
        
        try:
            # Hitung checksum file
            hasher = hashlib.sha256()
            with open(firmware_path, 'rb') as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    hasher.update(chunk)
            checksum = hasher.hexdigest()
            
            # Buat objek manifest fiktif
            manifest = UpdateManifest(
                version="manual_update",
                url=f"file://{firmware_path}",
                checksum=checksum,
                signature="",
                description="Manual update from local file",
                required=False,
                size=os.path.getsize(firmware_path)
            )
            
            # Terapkan update
            await self._apply_update(manifest)
            
            self.logger.info("Update manual berhasil")
            
        except Exception as e:
            self.logger.error(f"Error update manual: {e}")
            raise
    
    async def run(self):
        """Fungsi utama loop untuk pengecekan update"""
        # Ini akan dipanggil secara berkala oleh main loop
        pass  # Cek update dilakukan saat dipanggil dari main loop
    
    async def stop(self):
        """Menghentikan layanan OTA update"""
        self.logger.info("Menghentikan layanan OTA update...")
        # Tidak ada proses khusus untuk dihentikan
        self.logger.info("Layanan OTA update dihentikan")
    
    def get_status(self) -> Dict:
        """Mendapatkan status layanan OTA update"""
        return {
            'current_version': self.current_version,
            'update_server': self.update_server,
            'check_interval': self.check_interval,
            'is_updating': self.is_updating,
            'signature_verification': self.signature_verification,
            'backup_enabled': self.backup_before_update
        }
    
    def get_update_history(self) -> List[Dict]:
        """Mendapatkan riwayat update"""
        log_path = '/var/log/security_network/update.log'
        
        if not os.path.exists(log_path):
            return []
        
        try:
            history = []
            with open(log_path, 'r') as f:
                for line in f:
                    if line.strip():
                        try:
                            entry = json.loads(line)
                            history.append(entry)
                        except json.JSONDecodeError:
                            continue
            
            # Urutkan berdasarkan timestamp, terbaru dulu
            history.sort(key=lambda x: x.get('timestamp', 0), reverse=True)
            return history
            
        except Exception as e:
            self.logger.error(f"Error membaca riwayat update: {e}")
            return []


# Tambahkan ini ke bagian atas file jika belum ada
import time