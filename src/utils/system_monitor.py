"""
Modul utilitas sistem untuk Security Network
Berisi fungsi-fungsi bantuan untuk manajemen sistem
"""

import asyncio
import logging
import subprocess
import psutil
import os
from typing import Dict, List, Optional


class SystemMonitor:
    """
    Kelas untuk memonitor kesehatan sistem
    """
    
    def __init__(self):
        self.logger = logging.getLogger('SecurityNetwork.SystemMonitor')
    
    async def check_system_health(self) -> Dict:
        """Memeriksa kesehatan sistem secara menyeluruh"""
        health_report = {
            'timestamp': asyncio.get_event_loop().time(),
            'cpu': await self._check_cpu(),
            'memory': await self._check_memory(),
            'disk': await self._check_disk(),
            'network': await self._check_network(),
            'processes': await self._check_processes(),
            'services': await self._check_services(),
            'temperature': await self._check_temperature()
        }
        
        # Log peringatan jika ada masalah
        await self._log_health_warnings(health_report)
        
        return health_report
    
    async def _check_cpu(self) -> Dict:
        """Memeriksa penggunaan CPU"""
        cpu_percent = psutil.cpu_percent(interval=1)
        cpu_count = psutil.cpu_count()
        cpu_freq = psutil.cpu_freq()
        
        return {
            'usage_percent': cpu_percent,
            'count': cpu_count,
            'frequency_current': cpu_freq.current if cpu_freq else None,
            'frequency_max': cpu_freq.max if cpu_freq else None,
            'critical': cpu_percent > 90
        }
    
    async def _check_memory(self) -> Dict:
        """Memeriksa penggunaan memori"""
        memory = psutil.virtual_memory()
        
        return {
            'total': memory.total,
            'available': memory.available,
            'used': memory.used,
            'percent': memory.percent,
            'critical': memory.percent > 90
        }
    
    async def _check_disk(self) -> Dict:
        """Memeriksa penggunaan disk"""
        disk_usage = psutil.disk_usage('/')
        
        return {
            'total': disk_usage.total,
            'used': disk_usage.used,
            'free': disk_usage.free,
            'percent': disk_usage.percent,
            'critical': disk_usage.percent > 90
        }
    
    async def _check_network(self) -> Dict:
        """Memeriksa status jaringan"""
        net_io = psutil.net_io_counters()
        
        # Ambil statistik interface jaringan
        net_if_addrs = psutil.net_if_addrs()
        net_if_stats = psutil.net_if_stats()
        
        interfaces = {}
        for interface, addresses in net_if_addrs.items():
            if interface.startswith(('eth', 'wlan', 'enp', 'wlp')):
                interfaces[interface] = {
                    'addresses': [addr.address for addr in addresses if addr.family.name in ['AF_INET', 'AF_INET6']],
                    'is_up': net_if_stats[interface].isup if interface in net_if_stats else False,
                    'speed': net_if_stats[interface].speed if interface in net_if_stats else None
                }
        
        return {
            'bytes_sent': net_io.bytes_sent,
            'bytes_recv': net_io.bytes_recv,
            'interfaces': interfaces,
            'critical': False  # Dicek secara individual
        }
    
    async def _check_processes(self) -> Dict:
        """Memeriksa proses penting"""
        processes = []
        
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'status']):
            try:
                pinfo = proc.info
                # Cari proses yang berkaitan dengan security network
                if 'security' in pinfo['name'].lower() or 'network' in pinfo['name'].lower():
                    processes.append(pinfo)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        
        return {
            'count': len(processes),
            'processes': processes
        }
    
    async def _check_services(self) -> Dict:
        """Memeriksa status layanan sistem penting"""
        services = {
            'nftables': await self._check_service('nftables'),
            'suricata': await self._check_service('suricata'),
            'wireguard': await self._check_service('wg-quick@wg0'),
            'postgresql': await self._check_service('postgresql') if os.path.exists('/usr/bin/postgres') else {'running': 'not_installed'},
            'ssh': await self._check_service('ssh')
        }
        
        return services
    
    async def _check_service(self, service_name: str) -> Dict:
        """Memeriksa status layanan systemd"""
        try:
            result = subprocess.run(['systemctl', 'is-active', service_name], 
                                  capture_output=True, text=True, check=False)
            is_active = result.stdout.strip() == 'active'
            
            result2 = subprocess.run(['systemctl', 'is-enabled', service_name], 
                                   capture_output=True, text=True, check=False)
            is_enabled = result2.stdout.strip() in ['enabled', 'static']
            
            return {
                'running': is_active,
                'enabled': is_enabled,
                'critical': not is_active  # untuk layanan penting
            }
        except Exception:
            return {
                'running': False,
                'enabled': False,
                'error': 'command_failed'
            }
    
    async def _check_temperature(self) -> Dict:
        """Memeriksa suhu sistem (jika tersedia)"""
        temperatures = {}
        
        if hasattr(psutil, "sensors_temperatures"):
            temps = psutil.sensors_temperatures()
            for name, entries in temps.items():
                for entry in entries:
                    temperatures[f"{name}_{entry.label or 'temp'}"] = {
                        'current': entry.current,
                        'high': entry.high,
                        'critical': entry.critical,
                        'critical_temp_exceeded': entry.current > (entry.critical or 80)
                    }
        
        # Untuk Raspberry Pi
        try:
            if os.path.exists('/sys/class/thermal/thermal_zone0/temp'):
                with open('/sys/class/thermal/thermal_zone0/temp', 'r') as f:
                    temp = float(f.read().strip()) / 1000.0
                    temperatures['cpu_thermal'] = {
                        'current': temp,
                        'critical_temp_exceeded': temp > 80.0
                    }
        except Exception:
            pass
        
        return temperatures
    
    async def _log_health_warnings(self, health_report: Dict):
        """Mencatat peringatan kesehatan sistem"""
        if health_report['cpu']['critical']:
            self.logger.warning(f"Penggunaan CPU tinggi: {health_report['cpu']['usage_percent']}%")
        
        if health_report['memory']['critical']:
            self.logger.warning(f"Penggunaan memori tinggi: {health_report['memory']['percent']}%")
        
        if health_report['disk']['critical']:
            self.logger.warning(f"Penggunaan disk tinggi: {health_report['disk']['percent']}%")
        
        # Cek suhu kritis
        for sensor, temp_data in health_report.get('temperature', {}).items():
            if temp_data.get('critical_temp_exceeded', False):
                self.logger.warning(f"Suhu {sensor} kritis: {temp_data['current']}°C")
        
        # Cek layanan yang tidak berjalan
        for service, status in health_report.get('services', {}).items():
            if isinstance(status, dict) and status.get('critical', False):
                self.logger.warning(f"Layanan kritis tidak berjalan: {service}")
    
    async def get_system_info(self) -> Dict:
        """Mendapatkan informasi sistem secara lengkap"""
        return {
            'platform': {
                'system': psutil.LINUX if os.name == 'posix' else os.name,
                'release': os.uname().release if hasattr(os, 'uname') else 'Unknown',
                'version': os.uname().version if hasattr(os, 'uname') else 'Unknown',
                'machine': os.uname().machine if hasattr(os, 'uname') else 'Unknown',
                'node': os.uname().nodename if hasattr(os, 'uname') else 'Unknown',
            },
            'boot_time': psutil.boot_time(),
            'uptime': asyncio.get_event_loop().time() - psutil.boot_time(),
            'cpu_info': {
                'count': psutil.cpu_count(logical=False),
                'logical_count': psutil.cpu_count(logical=True),
                'brand': await self._get_cpu_brand(),
            },
            'memory_info': {
                'total': psutil.virtual_memory().total,
                'swap_total': psutil.swap_memory().total,
            },
            'disk_info': {
                'partitions': [p._asdict() for p in psutil.disk_partitions()],
            },
            'network_info': {
                'interfaces': [nic._asdict() for nic in psutil.net_if_addrs().values()],
            }
        }
    
    async def _get_cpu_brand(self) -> str:
        """Mendapatkan informasi brand CPU"""
        try:
            with open('/proc/cpuinfo', 'r') as f:
                for line in f:
                    if line.startswith('model name') or line.startswith('Processor'):
                        return line.split(':')[1].strip()
        except Exception:
            pass
        return 'Unknown'


class NetworkUtils:
    """
    Utilitas untuk operasi jaringan
    """
    
    @staticmethod
    async def check_port_open(host: str, port: int) -> bool:
        """Memeriksa apakah port terbuka"""
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)  # Timeout 3 detik
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except Exception:
            return False
    
    @staticmethod
    async def get_interface_ip(interface: str) -> Optional[str]:
        """Mendapatkan IP dari interface jaringan"""
        try:
            import psutil
            addrs = psutil.net_if_addrs()
            if interface in addrs:
                for addr in addrs[interface]:
                    if addr.family.name == 'AF_INET':
                        return addr.address
            return None
        except Exception:
            return None
    
    @staticmethod
    async def restart_network_interface(interface: str) -> bool:
        """Merestart interface jaringan"""
        try:
            subprocess.run(['sudo', 'ip', 'link', 'set', interface, 'down'], check=True)
            subprocess.run(['sudo', 'ip', 'link', 'set', interface, 'up'], check=True)
            return True
        except subprocess.CalledProcessError:
            return False


class SecurityUtils:
    """
    Utilitas untuk fungsi keamanan
    """
    
    @staticmethod
    async def generate_secure_password(length: int = 32) -> str:
        """Menghasilkan password aman"""
        import secrets
        import string
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
        password = ''.join(secrets.choice(alphabet) for _ in range(length))
        return password
    
    @staticmethod
    async def hash_password(password: str) -> str:
        """Hash password menggunakan bcrypt (jika tersedia)"""
        try:
            import bcrypt
            salt = bcrypt.gensalt()
            hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
            return hashed.decode('utf-8')
        except ImportError:
            # Fallback ke SHA-256 (kurang aman, hanya untuk demo)
            import hashlib
            return hashlib.sha256(password.encode()).hexdigest()
    
    @staticmethod
    async def validate_ip(ip: str) -> bool:
        """Validasi alamat IP"""
        try:
            import ipaddress
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    async def validate_cidr(cidr: str) -> bool:
        """Validasi notasi CIDR"""
        try:
            import ipaddress
            ipaddress.ip_network(cidr, strict=False)
            return True
        except ValueError:
            return False