"""
Manajer Monitoring berbasis Prometheus
Menangani pengumpulan dan ekspor metrik sistem
"""

import asyncio
import logging
import time
import psutil
import json
from typing import Dict, List, Any
from dataclasses import dataclass
from prometheus_client import Counter, Gauge, Histogram, start_http_server, generate_latest
import aiofiles


@dataclass
class NetworkMetrics:
    """Kelas untuk menyimpan metrik jaringan"""
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int
    errin: int
    errout: int
    dropin: int
    dropout: int


@dataclass
class SecurityMetrics:
    """Kelas untuk menyimpan metrik keamanan"""
    firewall_dropped_packets: int
    ids_alerts_count: int
    vpn_connections: int
    blocked_ips: List[str]


class PrometheusManager:
    """
    Kelas untuk mengelola ekspor metrik ke Prometheus
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.logger = logging.getLogger('SecurityNetwork.Prometheus')
        self.prometheus_enabled = config.get('prometheus_enabled', True)
        self.prometheus_port = config.get('prometheus_port', 9090)
        self.metrics_interval = config.get('metrics_interval', 30)
        self.log_retention_days = config.get('log_retention_days', 30)
        
        # Inisialisasi metrik Prometheus
        self._init_prometheus_metrics()
        
        # Penyimpanan data historis
        self.metrics_history = []
        self.max_history_points = 1000  # Maksimum titik data dalam sejarah
    
    def _init_prometheus_metrics(self):
        """Inisialisasi metrik Prometheus"""
        from prometheus_client import REGISTRY, Gauge, Counter, Histogram
        import logging
        
        # Metrik sistem
        try:
            self.cpu_usage = Gauge('security_network_cpu_percent', 'CPU usage percentage')
        except ValueError:
            # Jika metrik sudah ada di registry, gunakan yang sudah ada
            self.cpu_usage = REGISTRY._names_to_collectors['security_network_cpu_percent']
            
        try:
            self.memory_usage = Gauge('security_network_memory_percent', 'Memory usage percentage')
        except ValueError:
            self.memory_usage = REGISTRY._names_to_collectors['security_network_memory_percent']
            
        try:
            self.disk_usage = Gauge('security_network_disk_percent', 'Disk usage percentage')
        except ValueError:
            self.disk_usage = REGISTRY._names_to_collectors['security_network_disk_percent']
        
        # Metrik jaringan
        try:
            self.network_bytes_sent = Counter('security_network_network_bytes_sent_total', 'Total bytes sent')
        except ValueError:
            self.network_bytes_sent = REGISTRY._names_to_collectors['security_network_network_bytes_sent_total']
            
        try:
            self.network_bytes_recv = Counter('security_network_network_bytes_recv_total', 'Total bytes received')
        except ValueError:
            self.network_bytes_recv = REGISTRY._names_to_collectors['security_network_network_bytes_recv_total']
            
        try:
            self.network_packets_sent = Counter('security_network_network_packets_sent_total', 'Total packets sent')
        except ValueError:
            self.network_packets_sent = REGISTRY._names_to_collectors['security_network_network_packets_sent_total']
            
        try:
            self.network_packets_recv = Counter('security_network_network_packets_recv_total', 'Total packets received')
        except ValueError:
            self.network_packets_recv = REGISTRY._names_to_collectors['security_network_network_packets_recv_total']
        
        # Metrik keamanan
        try:
            self.firewall_dropped_packets = Counter('security_network_firewall_dropped_packets_total', 'Total packets dropped by firewall')
        except ValueError:
            self.firewall_dropped_packets = REGISTRY._names_to_collectors['security_network_firewall_dropped_packets_total']
            
        try:
            self.ids_alerts = Counter('security_network_ids_alerts_total', 'Total IDS alerts')
        except ValueError:
            self.ids_alerts = REGISTRY._names_to_collectors['security_network_ids_alerts_total']
            
        try:
            self.vpn_connections = Gauge('security_network_vpn_connections', 'Current VPN connections')
        except ValueError:
            self.vpn_connections = REGISTRY._names_to_collectors['security_network_vpn_connections']
        
        # Metrik firewall
        try:
            self.active_rules = Gauge('security_network_firewall_active_rules', 'Number of active firewall rules')
        except ValueError:
            self.active_rules = REGISTRY._names_to_collectors['security_network_firewall_active_rules']
        
        # Metrik waktu response
        try:
            self.request_duration = Histogram('security_network_request_duration_seconds', 'Request duration in seconds')
        except ValueError:
            self.request_duration = REGISTRY._names_to_collectors['security_network_request_duration_seconds']
    
    async def initialize(self):
        """Inisialisasi layanan monitoring"""
        self.logger.info("Menginisialisasi layanan monitoring Prometheus...")
        
        if self.prometheus_enabled:
            try:
                # Mulai server Prometheus
                start_http_server(self.prometheus_port)
                self.logger.info(f"Server Prometheus aktif di port {self.prometheus_port}")
            except Exception as e:
                self.logger.error(f"Error memulai server Prometheus: {e}")
                raise
        else:
            self.logger.info("Monitoring Prometheus dinonaktifkan")
    
    async def collect_system_metrics(self) -> Dict[str, float]:
        """Mengumpulkan metrik sistem"""
        metrics = {}
        
        # CPU usage
        metrics['cpu_percent'] = psutil.cpu_percent(interval=1)
        
        # Memory usage
        memory = psutil.virtual_memory()
        metrics['memory_percent'] = memory.percent
        
        # Disk usage
        disk = psutil.disk_usage('/')
        metrics['disk_percent'] = (disk.used / disk.total) * 100
        
        # Temperatur (jika tersedia)
        if hasattr(psutil, "sensors_temperatures"):
            temps = psutil.sensors_temperatures()
            if 'coretemp' in temps:
                metrics['cpu_temp'] = temps['coretemp'][0].current
            elif 'cpu_thermal' in temps:
                metrics['cpu_temp'] = temps['cpu_thermal'][0].current
        
        # Update metrik Prometheus
        self.cpu_usage.set(metrics['cpu_percent'])
        self.memory_usage.set(metrics['memory_percent'])
        self.disk_usage.set(metrics['disk_percent'])
        
        return metrics
    
    async def collect_network_metrics(self) -> NetworkMetrics:
        """Mengumpulkan metrik jaringan"""
        net_io = psutil.net_io_counters()
        
        metrics = NetworkMetrics(
            bytes_sent=net_io.bytes_sent,
            bytes_recv=net_io.bytes_recv,
            packets_sent=net_io.packets_sent,
            packets_recv=net_io.packets_recv,
            errin=net_io.errin,
            errout=net_io.errout,
            dropin=net_io.dropin,
            dropout=net_io.dropout
        )
        
        # Update metrik Prometheus
        self.network_bytes_sent.inc(metrics.bytes_sent)
        self.network_bytes_recv.inc(metrics.bytes_recv)
        self.network_packets_sent.inc(metrics.packets_sent)
        self.network_packets_recv.inc(metrics.packets_recv)
        
        return metrics
    
    async def collect_security_metrics(self) -> SecurityMetrics:
        """Mengumpulkan metrik keamanan (placeholder - dalam implementasi nyata akan terhubung ke komponen lain)"""
        # Dalam implementasi nyata, ini akan terhubung ke firewall, IDS, dan VPN manager
        # untuk mendapatkan data aktual
        
        # Placeholder data
        metrics = SecurityMetrics(
            firewall_dropped_packets=0,  # Akan diupdate dari firewall manager
            ids_alerts_count=0,          # Akan diupdate dari IDS manager
            vpn_connections=0,           # Akan diupdate dari VPN manager
            blocked_ips=[]               # Akan diupdate dari firewall manager
        )
        
        # Update metrik Prometheus
        self.firewall_dropped_packets.inc(metrics.firewall_dropped_packets)
        self.ids_alerts.inc(metrics.ids_alerts_count)
        self.vpn_connections.set(metrics.vpn_connections)
        
        return metrics
    
    async def get_current_metrics(self) -> Dict[str, Any]:
        """Mendapatkan semua metrik saat ini"""
        system_metrics = await self.collect_system_metrics()
        network_metrics = await self.collect_network_metrics()
        security_metrics = await self.collect_security_metrics()
        
        return {
            'timestamp': time.time(),
            'system': system_metrics,
            'network': {
                'bytes_sent': network_metrics.bytes_sent,
                'bytes_recv': network_metrics.bytes_recv,
                'packets_sent': network_metrics.packets_sent,
                'packets_recv': network_metrics.packets_recv,
                'errors_in': network_metrics.errin,
                'errors_out': network_metrics.errout,
                'dropped_in': network_metrics.dropin,
                'dropped_out': network_metrics.dropout
            },
            'security': {
                'firewall_dropped_packets': security_metrics.firewall_dropped_packets,
                'ids_alerts_count': security_metrics.ids_alerts_count,
                'vpn_connections': security_metrics.vpn_connections,
                'blocked_ips_count': len(security_metrics.blocked_ips)
            }
        }
    
    async def run(self):
        """Fungsi utama loop untuk monitoring"""
        while True:
            try:
                # Kumpulkan metrik saat ini
                current_metrics = await self.get_current_metrics()
                
                # Simpan ke riwayat
                self.metrics_history.append(current_metrics)
                
                # Batasi ukuran riwayat
                if len(self.metrics_history) > self.max_history_points:
                    self.metrics_history = self.metrics_history[-self.max_history_points:]
                
                # Log metrik penting
                cpu_usage = current_metrics['system'].get('cpu_percent', 0)
                if cpu_usage > 80:
                    self.logger.warning(f"Penggunaan CPU tinggi: {cpu_usage}%")
                
                memory_usage = current_metrics['system'].get('memory_percent', 0)
                if memory_usage > 85:
                    self.logger.warning(f"Penggunaan memori tinggi: {memory_usage}%")
                
                # Log aktivitas keamanan
                security = current_metrics['security']
                if security['ids_alerts_count'] > 0:
                    self.logger.info(f"IDS Alert terbaru: {security['ids_alerts_count']}")
                
                if security['firewall_dropped_packets'] > 0:
                    self.logger.info(f"Packets diblokir firewall: {security['firewall_dropped_packets']}")
                
                # Tunggu interval sebelum mengumpulkan lagi
                await asyncio.sleep(self.metrics_interval)
                
            except Exception as e:
                self.logger.error(f"Error dalam loop monitoring: {e}")
                await asyncio.sleep(5)  # Tunggu sejenak sebelum mencoba lagi
    
    async def get_historical_metrics(self, hours: int = 24) -> List[Dict]:
        """Mendapatkan metrik historis untuk jumlah jam tertentu"""
        cutoff_time = time.time() - (hours * 3600)  # Jam ke detik
        
        return [
            metric for metric in self.metrics_history
            if metric['timestamp'] >= cutoff_time
        ]
    
    async def get_metrics_summary(self) -> Dict:
        """Mendapatkan ringkasan metrik"""
        if not self.metrics_history:
            return {
                'error': 'Tidak ada data metrik tersedia'
            }
        
        recent_metrics = await self.get_historical_metrics(hours=1)  # Ambil 1 jam terakhir
        
        if not recent_metrics:
            return {
                'error': 'Tidak ada data metrik dalam 1 jam terakhir'
            }
        
        # Hitung rata-rata metrik
        cpu_sum = sum(m['system'].get('cpu_percent', 0) for m in recent_metrics)
        memory_sum = sum(m['system'].get('memory_percent', 0) for m in recent_metrics)
        
        return {
            'period_hours': 1,
            'data_points': len(recent_metrics),
            'avg_cpu_percent': cpu_sum / len(recent_metrics),
            'avg_memory_percent': memory_sum / len(recent_metrics),
            'peak_cpu_percent': max(m['system'].get('cpu_percent', 0) for m in recent_metrics),
            'peak_memory_percent': max(m['system'].get('memory_percent', 0) for m in recent_metrics),
            'latest_metrics': recent_metrics[-1] if recent_metrics else None
        }
    
    async def export_metrics_json(self, filepath: str) -> bool:
        """Ekspor metrik ke file JSON"""
        try:
            async with aiofiles.open(filepath, 'w') as f:
                await f.write(json.dumps(self.metrics_history, indent=2))
            
            self.logger.info(f"Metrik diekspor ke: {filepath}")
            return True
        except Exception as e:
            self.logger.error(f"Error mengekspor metrik: {e}")
            return False
    
    async def get_prometheus_metrics(self) -> str:
        """Mendapatkan metrik dalam format Prometheus"""
        try:
            return generate_latest().decode('utf-8')
        except Exception as e:
            self.logger.error(f"Error mendapatkan metrik Prometheus: {e}")
            return ""
    
    async def stop(self):
        """Menghentikan layanan monitoring"""
        self.logger.info("Menghentikan layanan monitoring...")
        # Tidak ada proses spesifik untuk dihentikan karena menggunakan library Prometheus
        self.logger.info("Layanan monitoring dihentikan")
    
    def get_status(self) -> Dict:
        """Mendapatkan status layanan monitoring"""
        return {
            'enabled': self.prometheus_enabled,
            'port': self.prometheus_port,
            'metrics_interval': self.metrics_interval,
            'history_points': len(self.metrics_history),
            'max_history_points': self.max_history_points
        }