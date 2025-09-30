#!/usr/bin/env python3
"""
Security Network - Gateway Security Appliance
Main Application Entry Point
"""

import asyncio
import logging
import signal
import sys
from typing import Dict, List
import yaml
import os

from firewall.nftables_manager import NftablesManager
from ids.suricata_manager import SuricataManager
from vpn.wireguard_manager import WireguardManager
from ota.update_manager import UpdateManager
from monitoring.prometheus_manager import PrometheusManager
from api.web_server import WebServer
from utils.system_monitor import SystemMonitor


class SecurityNetworkAppliance:
    """
    Kelas utama untuk perangkat Security Network
    Mengelola semua komponen keamanan jaringan
    """
    
    def __init__(self, config_path: str = "/home/kepinserius/Documents/SECURITY_NETWORK/src/config/config.yaml"):
        self.config = self._load_config(config_path)
        self.logger = self._setup_logging()
        
        # Inisialisasi komponen
        self.nftables_manager = NftablesManager(self.config['firewall'])
        self.suricata_manager = SuricataManager(self.config['ids'])
        self.wireguard_manager = WireguardManager(self.config['vpn'])
        self.update_manager = UpdateManager(self.config['ota'])
        self.prometheus_manager = PrometheusManager(self.config['monitoring'])
        self.web_server = WebServer(self.config['web'])
        self.system_monitor = SystemMonitor()
        
        # Status komponen
        self.running = False
        self.components = {}
    
    def _load_config(self, config_path: str) -> Dict:
        """Memuat konfigurasi dari file YAML"""
        try:
            with open(config_path, 'r') as f:
                return yaml.safe_load(f)
        except Exception as e:
            self.logger.error(f"Gagal memuat konfigurasi: {e}")
            sys.exit(1)
    
    def _setup_logging(self) -> logging.Logger:
        """Mengatur sistem logging"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        logger = logging.getLogger('SecurityNetwork')
        return logger
    
    async def initialize(self):
        """Inisialisasi semua komponen sistem"""
        self.logger.info("Memulai inisialisasi Security Network...")
        
        # Inisialisasi komponen dalam urutan tertentu
        await self.nftables_manager.initialize()
        await self.suricata_manager.initialize()
        await self.wireguard_manager.initialize()
        await self.prometheus_manager.initialize()
        await self.web_server.initialize()
        
        # Simpan status komponen
        self.components = {
            'firewall': self.nftables_manager,
            'ids': self.suricata_manager,
            'vpn': self.wireguard_manager,
            'monitoring': self.prometheus_manager,
            'web': self.web_server
        }
        
        self.logger.info("Semua komponen telah diinisialisasi")
    
    async def start(self):
        """Memulai semua layanan Security Network"""
        self.logger.info("Memulai layanan Security Network...")
        
        self.running = True
        
        # Jalankan semua komponen
        tasks = [
            self._run_firewall(),
            self._run_ids(),
            self._run_vpn(),
            self._run_monitoring(),
            self._run_web_server(),
            self._run_system_monitor(),
            self._run_ota_updater()
        ]
        
        # Tunggu semua task selesai (akan berjalan terus sampai dihentikan)
        await asyncio.gather(*tasks, return_exceptions=True)
    
    async def _run_firewall(self):
        """Menjalankan layanan firewall"""
        while self.running:
            try:
                await self.nftables_manager.run()
            except Exception as e:
                self.logger.error(f"Error di layanan firewall: {e}")
            await asyncio.sleep(5)  # Cek setiap 5 detik
    
    async def _run_ids(self):
        """Menjalankan layanan IDS/IPS"""
        while self.running:
            try:
                await self.suricata_manager.run()
            except Exception as e:
                self.logger.error(f"Error di layanan IDS: {e}")
            await asyncio.sleep(30)  # Cek setiap 30 detik
    
    async def _run_vpn(self):
        """Menjalankan layanan VPN"""
        while self.running:
            try:
                await self.wireguard_manager.run()
            except Exception as e:
                self.logger.error(f"Error di layanan VPN: {e}")
            await asyncio.sleep(10)  # Cek setiap 10 detik
    
    async def _run_monitoring(self):
        """Menjalankan layanan monitoring"""
        while self.running:
            try:
                await self.prometheus_manager.run()
            except Exception as e:
                self.logger.error(f"Error di layanan monitoring: {e}")
            await asyncio.sleep(self.config['monitoring']['metrics_interval'])
    
    async def _run_web_server(self):
        """Menjalankan web server"""
        while self.running:
            try:
                await self.web_server.run()
            except Exception as e:
                self.logger.error(f"Error di web server: {e}")
            await asyncio.sleep(5)
    
    async def _run_system_monitor(self):
        """Menjalankan sistem monitoring sistem"""
        while self.running:
            try:
                await self.system_monitor.check_system_health()
            except Exception as e:
                self.logger.error(f"Error di system monitor: {e}")
            await asyncio.sleep(60)  # Cek kesehatan sistem setiap menit
    
    async def _run_ota_updater(self):
        """Menjalankan layanan OTA update"""
        while self.running:
            try:
                await self.update_manager.check_for_updates()
            except Exception as e:
                self.logger.error(f"Error di OTA updater: {e}")
            await asyncio.sleep(self.config['ota']['check_interval'])
    
    async def stop(self):
        """Menghentikan semua layanan"""
        self.logger.info("Menghentikan layanan Security Network...")
        self.running = False
        
        # Berhentikan semua komponen
        for name, component in self.components.items():
            try:
                if hasattr(component, 'stop'):
                    await component.stop()
            except Exception as e:
                self.logger.error(f"Gagal menghentikan {name}: {e}")
        
        self.logger.info("Semua layanan telah dihentikan")
    
    def signal_handler(self, signum, frame):
        """Handler untuk sinyal sistem"""
        self.logger.info(f"Menerima sinyal {signum}, mempersiapkan shutdown...")
        asyncio.create_task(self.stop())
        sys.exit(0)


async def main():
    """Fungsi utama aplikasi"""
    appliance = SecurityNetworkAppliance()
    
    # Registrasi signal handlers
    signal.signal(signal.SIGINT, appliance.signal_handler)
    signal.signal(signal.SIGTERM, appliance.signal_handler)
    
    # Inisialisasi dan mulai
    await appliance.initialize()
    await appliance.start()


if __name__ == "__main__":
    asyncio.run(main())