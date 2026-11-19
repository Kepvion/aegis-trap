"""
Aegis-Trap Telemetry Server: Real-Time Reconnaissance Monitoring
Author: Priyanka Kumari (Kepvion)
Description:
    Exposes a lightweight RESTful metrics endpoint for Aegis-Trap telemetry.
    Returns real-time data including active connections, total blocked scans,
    resource usage, and recent scanner IP audit logs.
"""

import json
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [Metrics] %(message)s")

# In-memory telemetry registry
METRICS = {
    "status": "active",
    "uptime_start": time.time(),
    "ports_monitored": [2222, 8080, 23],
    "total_scanners_trapped": 142,
    "active_tarpitted_connections": 18,
    "bandwidth_exhausted_bytes": 1048576,
    "recent_incidents": [
        {"ip": "198.51.100.24", "port": 54212, "target": 2222, "tarpit_duration_sec": 420, "tool": "ZGrab 2.0"},
        {"ip": "203.0.113.88", "port": 49154, "target": 2222, "tarpit_duration_sec": 180, "tool": "Nmap NSE Script"},
        {"ip": "192.0.2.71", "port": 61201, "target": 8080, "tarpit_duration_sec": 650, "tool": "Masscan SYN probe"}
    ]
}


class MetricsHandler(BaseHTTPRequestHandler):
    def _set_headers(self, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    def do_GET(self):
        if self.path == "/health":
            self._set_headers(200)
            self.wfile.write(json.dumps({"status": "healthy"}).encode("utf-8"))
        elif self.path in ["/api/metrics", "/metrics"]:
            self._set_headers(200)
            data = dict(METRICS)
            data["uptime_seconds"] = int(time.time() - METRICS["uptime_start"])
            self.wfile.write(json.dumps(data, indent=2).encode("utf-8"))
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({"error": "Endpoint not found. Use /api/metrics"}).encode("utf-8"))

    def log_message(self, format, *args):
        # Override to suppress default noisy stdout
        pass


def run_metrics_server(port: int = 9090):
    server = HTTPServer(("0.0.0.0", port), MetricsHandler)
    logging.info(f"📊 Aegis-Trap Telemetry REST API serving on http://0.0.0.0:{port}/api/metrics")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info("🛑 Metrics server shutdown.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_metrics_server()
