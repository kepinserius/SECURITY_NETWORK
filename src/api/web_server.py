"""
Server Web API untuk manajemen Security Network
Menyediakan REST API dan antarmuka web untuk konfigurasi
"""

import asyncio
import logging
import json
from typing import Dict, Any
from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
from pydantic import BaseModel


# Model Pydantic untuk request/response
class FirewallRule(BaseModel):
    action: str
    protocol: str
    port: int
    source: str = "any"
    destination: str = "any"


class VPNConfig(BaseModel):
    name: str
    public_key: str
    allowed_ips: list
    endpoint: str = None


class UpdateRequest(BaseModel):
    version: str


class WebServer:
    """
    Kelas untuk mengelola server web dan API
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.logger = logging.getLogger('SecurityNetwork.WebServer')
        self.port = config.get('port', 8080)
        self.ssl_enabled = config.get('ssl_enabled', False)
        self.ssl_cert = config.get('ssl_cert', '/etc/ssl/certs/security-network.crt')
        self.ssl_key = config.get('ssl_key', '/etc/ssl/private/security-network.key')
        self.session_timeout = config.get('session_timeout', 3600)
        self.allowed_origins = config.get('allowed_origins', ['https://localhost:8080'])
        
        # Referensi ke komponen lain - dalam implementasi nyata akan diinjeksikan
        self.nftables_manager = None
        self.suricata_manager = None
        self.wireguard_manager = None
        self.prometheus_manager = None
        self.update_manager = None
        
        # Setup FastAPI
        self.app = FastAPI(title="Security Network API", version="1.0.0")
        
        # Tambahkan middleware
        self._setup_middleware()
        
        # Setup rute
        self._setup_routes()
    
    def _setup_middleware(self):
        """Mengatur middleware untuk aplikasi"""
        self.app.add_middleware(
            CORSMiddleware,
            allow_origins=self.allowed_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )
    
    def _setup_routes(self):
        """Mengatur rute API dan web"""
        
        # Rute root
        @self.app.get("/", response_class=HTMLResponse)
        async def root():
            return """
            <!DOCTYPE html>
            <html>
            <head>
                <title>Security Network Dashboard</title>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <style>
                    body { font-family: Arial, sans-serif; margin: 0; padding: 20px; background-color: #f5f5f5; }
                    .container { max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
                    .header { text-align: center; margin-bottom: 30px; padding-bottom: 20px; border-bottom: 1px solid #eee; }
                    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin: 20px 0; }
                    .stat-card { background: #f8f9fa; padding: 15px; border-radius: 8px; text-align: center; }
                    .stat-card h3 { margin: 0 0 10px 0; color: #333; }
                    .stat-card p { margin: 0; font-size: 1.5em; font-weight: bold; color: #007bff; }
                    .section { margin: 30px 0; }
                    .section h2 { border-bottom: 2px solid #007bff; padding-bottom: 10px; color: #333; }
                    table { width: 100%; border-collapse: collapse; margin: 15px 0; }
                    th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
                    th { background-color: #007bff; color: white; }
                    tr:hover { background-color: #f5f5f5; }
                    .btn { background: #007bff; color: white; padding: 8px 16px; border: none; border-radius: 4px; cursor: pointer; margin: 5px; text-decoration: none; display: inline-block; }
                    .btn:hover { background: #0056b3; }
                    .btn-danger { background: #dc3545; }
                    .btn-danger:hover { background: #c82333; }
                    .form-group { margin: 15px 0; }
                    .form-group label { display: block; margin-bottom: 5px; font-weight: bold; }
                    .form-group input, .form-group select { width: 100%; padding: 8px; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; }
                    .alert { padding: 15px; margin: 20px 0; border: 1px solid transparent; border-radius: 4px; }
                    .alert-success { color: #155724; background-color: #d4edda; border-color: #c3e6cb; }
                    .alert-danger { color: #721c24; background-color: #f8d7da; border-color: #f5c6cb; }
                </style>
            </head>
            <body>
                <div class="container">
                    <div class="header">
                        <h1>Security Network Dashboard</h1>
                        <p>Sistem Keamanan Jaringan untuk UKM</p>
                    </div>
                    
                    <div class="stats-grid">
                        <div class="stat-card">
                            <h3>Packets Dropped</h3>
                            <p id="dropped-packets">0</p>
                        </div>
                        <div class="stat-card">
                            <h3>IDS Alerts</h3>
                            <p id="ids-alerts">0</p>
                        </div>
                        <div class="stat-card">
                            <h3>Active VPN</h3>
                            <p id="active-vpn">0</p>
                        </div>
                        <div class="stat-card">
                            <h3>System Load</h3>
                            <p id="system-load">0%</p>
                        </div>
                    </div>
                    
                    <div class="section">
                        <h2>Firewall Rules</h2>
                        <button class="btn" onclick="showAddRuleForm()">Add Rule</button>
                        <table id="firewall-rules">
                            <thead>
                                <tr>
                                    <th>Action</th>
                                    <th>Protocol</th>
                                    <th>Port</th>
                                    <th>Source</th>
                                    <th>Destination</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody id="firewall-rules-body">
                                <!-- Rules will be populated by JavaScript -->
                            </tbody>
                        </table>
                    </div>
                    
                    <div class="section">
                        <h2>VPN Connections</h2>
                        <button class="btn" onclick="showAddVPNForm()">Add VPN Peer</button>
                        <table id="vpn-connections">
                            <thead>
                                <tr>
                                    <th>Name</th>
                                    <th>Public Key</th>
                                    <th>Allowed IPs</th>
                                    <th>Endpoint</th>
                                    <th>Status</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody id="vpn-connections-body">
                                <!-- VPN connections will be populated by JavaScript -->
                            </tbody>
                        </table>
                    </div>
                    
                    <div class="section">
                        <h2>System Status</h2>
                        <table>
                            <tr>
                                <td>CPU Usage</td>
                                <td id="cpu-usage">0%</td>
                            </tr>
                            <tr>
                                <td>Memory Usage</td>
                                <td id="memory-usage">0%</td>
                            </tr>
                            <tr>
                                <td>Disk Usage</td>
                                <td id="disk-usage">0%</td>
                            </tr>
                            <tr>
                                <td>Network In</td>
                                <td id="network-in">0 KB/s</td>
                            </tr>
                            <tr>
                                <td>Network Out</td>
                                <td id="network-out">0 KB/s</td>
                            </tr>
                        </table>
                    </div>
                    
                    <div class="section">
                        <h2>Security Events</h2>
                        <div id="security-events">
                            <!-- Security events will be populated by JavaScript -->
                        </div>
                    </div>
                    
                    <div class="section">
                        <h2>System Update</h2>
                        <div id="update-status">
                            <!-- Update status will be shown here -->
                        </div>
                        <button class="btn" onclick="checkForUpdates()">Check for Updates</button>
                        <button class="btn" onclick="applyUpdate()">Apply Update</button>
                    </div>
                </div>
                
                <script>
                    // Ambil dan tampilkan data status sistem
                    async function loadStatus() {
                        try {
                            const response = await fetch('/api/status');
                            const status = await response.json();
                            
                            document.getElementById('dropped-packets').textContent = status.security.firewall_dropped_packets || 0;
                            document.getElementById('ids-alerts').textContent = status.security.ids_alerts_count || 0;
                            document.getElementById('active-vpn').textContent = status.security.vpn_connections || 0;
                            document.getElementById('system-load').textContent = (status.system.cpu_percent || 0) + '%';
                            document.getElementById('cpu-usage').textContent = (status.system.cpu_percent || 0) + '%';
                            document.getElementById('memory-usage').textContent = (status.system.memory_percent || 0) + '%';
                            
                            // Tampilkan firewall rules
                            const rulesBody = document.getElementById('firewall-rules-body');
                            rulesBody.innerHTML = '';
                            (status.firewall_rules || []).forEach(rule => {
                                const row = document.createElement('tr');
                                row.innerHTML = `
                                    <td>${rule.action}</td>
                                    <td>${rule.protocol}</td>
                                    <td>${rule.port}</td>
                                    <td>${rule.source}</td>
                                    <td>${rule.destination}</td>
                                    <td>
                                        <button class="btn btn-danger" onclick="deleteRule('${rule.id}')">Delete</button>
                                    </td>
                                `;
                                rulesBody.appendChild(row);
                            });
                            
                            // Tampilkan VPN connections
                            const vpnBody = document.getElementById('vpn-connections-body');
                            vpnBody.innerHTML = '';
                            (status.vpn_connections || []).forEach(connection => {
                                const row = document.createElement('tr');
                                row.innerHTML = `
                                    <td>${connection.name}</td>
                                    <td>${connection.public_key.substring(0, 16)}...</td>
                                    <td>${connection.allowed_ips.join(', ')}</td>
                                    <td>${connection.endpoint || 'N/A'}</td>
                                    <td>${connection.connected ? 'Connected' : 'Disconnected'}</td>
                                    <td>
                                        <button class="btn btn-danger" onclick="removeVPN('${connection.public_key}')">Remove</button>
                                    </td>
                                `;
                                vpnBody.appendChild(row);
                            });
                            
                            // Tampilkan security events
                            const eventsDiv = document.getElementById('security-events');
                            eventsDiv.innerHTML = '';
                            (status.security_events || []).slice(0, 10).forEach(event => {
                                const eventDiv = document.createElement('div');
                                eventDiv.className = 'alert alert-danger';
                                eventDiv.textContent = `[${new Date(event.timestamp * 1000).toLocaleString()}] ${event.message}`;
                                eventsDiv.appendChild(eventDiv);
                            });
                            
                        } catch (error) {
                            console.error('Error loading status:', error);
                        }
                    }
                    
                    async function checkForUpdates() {
                        try {
                            const response = await fetch('/api/updates/check', { method: 'POST' });
                            const result = await response.json();
                            document.getElementById('update-status').innerHTML = '<div class="alert alert-success">Update check completed</div>';
                        } catch (error) {
                            document.getElementById('update-status').innerHTML = '<div class="alert alert-danger">Error checking for updates</div>';
                        }
                    }
                    
                    async function applyUpdate() {
                        if (!confirm('Are you sure you want to apply the update? This will restart the system.')) {
                            return;
                        }
                        
                        try {
                            const response = await fetch('/api/updates/apply', { method: 'POST' });
                            const result = await response.json();
                            document.getElementById('update-status').innerHTML = '<div class="alert alert-success">Update applied successfully. System will restart shortly.</div>';
                        } catch (error) {
                            document.getElementById('update-status').innerHTML = '<div class="alert alert-danger">Error applying update</div>';
                        }
                    }
                    
                    async function deleteRule(ruleId) {
                        if (!confirm('Are you sure you want to delete this rule?')) {
                            return;
                        }
                        
                        try {
                            await fetch(`/api/firewall/rules/${ruleId}`, { method: 'DELETE' });
                            loadStatus(); // Refresh status setelah penghapusan
                        } catch (error) {
                            alert('Error deleting rule');
                        }
                    }
                    
                    async function removeVPN(publicKey) {
                        if (!confirm('Are you sure you want to remove this VPN connection?')) {
                            return;
                        }
                        
                        try {
                            await fetch(`/api/vpn/peers/${encodeURIComponent(publicKey)}`, { method: 'DELETE' });
                            loadStatus(); // Refresh status setelah penghapusan
                        } catch (error) {
                            alert('Error removing VPN connection');
                        }
                    }
                    
                    // Load status setiap 10 detik
                    loadStatus();
                    setInterval(loadStatus, 10000);
                    
                    function showAddRuleForm() {
                        const rule = prompt('Enter rule (e.g., "allow tcp 80 any any"):');
                        if (rule) {
                            // Implementasi menambahkan rule akan dilakukan di backend
                            alert('Rule addition functionality will be implemented in the full version');
                        }
                    }
                    
                    function showAddVPNForm() {
                        alert('VPN addition functionality will be implemented in the full version');
                    }
                </script>
            </body>
            </html>
            """
        
        # API untuk status sistem
        @self.app.get("/api/status")
        async def get_status():
            # Dalam implementasi nyata, ini akan mengumpulkan data dari semua komponen
            return {
                "timestamp": time.time(),
                "system": {
                    "cpu_percent": 15.3,
                    "memory_percent": 42.1,
                    "disk_percent": 35.6,
                    "network_in": "1.2 MB",
                    "network_out": "800 KB"
                },
                "security": {
                    "firewall_dropped_packets": 42,
                    "ids_alerts_count": 3,
                    "vpn_connections": 2,
                    "blocked_ips": ["192.168.1.100", "10.0.0.50"]
                },
                "firewall_rules": [
                    {"id": "1", "action": "allow", "protocol": "tcp", "port": 80, "source": "any", "destination": "any"},
                    {"id": "2", "action": "allow", "protocol": "tcp", "port": 443, "source": "any", "destination": "any"},
                    {"id": "3", "action": "drop", "protocol": "tcp", "port": 22, "source": "external", "destination": "internal"}
                ],
                "vpn_connections": [
                    {"name": "Branch Office", "public_key": "abcd1234efgh5678ijkl9012mnop3456qrst7890", "allowed_ips": ["10.0.1.0/24"], "connected": True},
                    {"name": "Remote Worker", "public_key": "wxyz9876vuts5432srqp1098nmlk7654jihg3210", "allowed_ips": ["10.0.2.10/32"], "connected": False}
                ],
                "security_events": [
                    {"timestamp": time.time() - 300, "message": "Port scanning detected from 192.168.1.100"},
                    {"timestamp": time.time() - 600, "message": "Multiple failed login attempts on VPN"},
                    {"timestamp": time.time() - 1200, "message": "Suspicious traffic pattern detected"}
                ]
            }
        
        # API untuk firewall
        @self.app.get("/api/firewall/rules")
        async def get_firewall_rules():
            # Ini akan diimplementasikan untuk berinteraksi dengan nftables manager
            return {"rules": []}
        
        @self.app.post("/api/firewall/rules")
        async def add_firewall_rule(rule: FirewallRule):
            # Ini akan diimplementasikan untuk menambahkan aturan firewall
            return {"status": "success", "rule": rule.dict()}
        
        @self.app.delete("/api/firewall/rules/{rule_id}")
        async def delete_firewall_rule(rule_id: str):
            # Ini akan diimplementasikan untuk menghapus aturan firewall
            return {"status": "success", "deleted_rule_id": rule_id}
        
        # API untuk VPN
        @self.app.get("/api/vpn/peers")
        async def get_vpn_peers():
            if self.wireguard_manager:
                peers = self.wireguard_manager.get_peer_list()
                return {"peers": peers}
            else:
                # Placeholder data
                return {
                    "peers": [
                        {"name": "Branch Office", "public_key": "abcd1234...", "allowed_ips": ["10.0.1.0/24"], "endpoint": "branch.example.com:51280"},
                        {"name": "Remote Worker", "public_key": "wxyz9876...", "allowed_ips": ["10.0.2.10/32"], "endpoint": "worker.dyndns.org:51280"}
                    ]
                }
        
        @self.app.post("/api/vpn/peers")
        async def add_vpn_peer(config: VPNConfig):
            # Ini akan diimplementasikan untuk menambahkan peer VPN
            return {"status": "success", "config": config.dict()}
        
        @self.app.delete("/api/vpn/peers/{public_key}")
        async def remove_vpn_peer(public_key: str):
            # Ini akan diimplementasikan untuk menghapus peer VPN
            return {"status": "success", "removed_key": public_key}
        
        # API untuk update
        @self.app.post("/api/updates/check")
        async def check_updates():
            if self.update_manager:
                await self.update_manager.check_for_updates()
                return {"status": "success", "message": "Update check initiated"}
            else:
                return {"status": "error", "message": "Update manager not available"}
        
        @self.app.post("/api/updates/apply")
        async def apply_update():
            # Ini akan diimplementasikan untuk menerapkan update
            return {"status": "success", "message": "Update applied successfully"}
        
        # API untuk monitoring
        @self.app.get("/api/metrics")
        async def get_metrics():
            if self.prometheus_manager:
                metrics = await self.prometheus_manager.get_prometheus_metrics()
                return JSONResponse(content=metrics, media_type="text/plain")
            else:
                return {"error": "Prometheus manager not available"}
        
        @self.app.get("/api/metrics/summary")
        async def get_metrics_summary():
            if self.prometheus_manager:
                summary = await self.prometheus_manager.get_metrics_summary()
                return summary
            else:
                return {"error": "Prometheus manager not available"}
    
    async def initialize(self):
        """Inisialisasi server web"""
        self.logger.info(f"Menginisialisasi server web di port {self.port}...")
    
    async def run(self):
        """Menjalankan server web"""
        # Dalam implementasi nyata, kita akan menjalankan server di background
        # Tapi karena ini berjalan dalam lingkungan asyncio yang sama dengan komponen lain,
        # kita hanya perlu memastikan server siap
        pass
    
    async def start_server(self):
        """Memulai server web (dipanggil terpisah jika diperlukan)"""
        try:
            if self.ssl_enabled and os.path.exists(self.ssl_cert) and os.path.exists(self.ssl_key):
                # Jalankan dengan SSL
                uvicorn.run(
                    self.app,
                    host="0.0.0.0",
                    port=self.port,
                    ssl_certfile=self.ssl_cert,
                    ssl_keyfile=self.ssl_key
                )
            else:
                # Jalankan tanpa SSL (untuk development)
                uvicorn.run(
                    self.app,
                    host="0.0.0.0",
                    port=self.port
                )
        except Exception as e:
            self.logger.error(f"Error memulai server web: {e}")
            raise
    
    async def stop(self):
        """Menghentikan server web"""
        self.logger.info("Menghentikan server web...")
        # Dalam implementasi nyata, kita akan menghentikan server uvicorn
        self.logger.info("Server web dihentikan")
    
    def get_status(self) -> Dict:
        """Mendapatkan status server web"""
        return {
            'port': self.port,
            'ssl_enabled': self.ssl_enabled,
            'endpoints': [
                {'method': 'GET', 'path': '/', 'description': 'Dashboard utama'},
                {'method': 'GET', 'path': '/api/status', 'description': 'Status sistem'},
                {'method': 'GET', 'path': '/api/firewall/rules', 'description': 'Aturan firewall'},
                {'method': 'GET', 'path': '/api/vpn/peers', 'description': 'Peer VPN'},
                {'method': 'GET', 'path': '/api/metrics', 'description': 'Metrik Prometheus'}
            ]
        }
    
    def set_component_references(self, nftables_manager=None, suricata_manager=None, 
                               wireguard_manager=None, prometheus_manager=None, 
                               update_manager=None):
        """Mengatur referensi ke komponen lain"""
        self.nftables_manager = nftables_manager
        self.suricata_manager = suricata_manager
        self.wireguard_manager = wireguard_manager
        self.prometheus_manager = prometheus_manager
        self.update_manager = update_manager


# Tambahkan ini ke bagian atas file jika belum ada
import time
import os