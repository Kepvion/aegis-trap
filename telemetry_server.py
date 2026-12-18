"""
Aegis-Trap Telemetry Server: Real-Time Reconnaissance Monitoring
Author: Priyanka Kumari (Kepvion)
Description:
    Exposes a lightweight RESTful metrics endpoint for Aegis-Trap telemetry.
    Returns real-time data including active connections, total blocked scans,
    resource usage, and recent scanner IP audit logs.
"""

import argparse
import copy
import json
import logging
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Optional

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
        {"ip": "192.0.2.71", "port": 61201, "target": 8080, "tarpit_duration_sec": 650, "tool": "Masscan SYN probe"},
    ],
}


def build_metrics_payload(metrics_provider: Optional[Callable[[], dict]] = None) -> dict:
    """Builds a telemetry payload snapshot merged with an optional live metrics provider."""
    data = copy.deepcopy(METRICS)
    if metrics_provider is not None:
        overrides = metrics_provider()
        if isinstance(overrides, dict):
            data.update(overrides)
    data["uptime_seconds"] = max(0, int(time.time() - data["uptime_start"]))
    return data


class MetricsServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        metrics_provider: Optional[Callable[[], dict]] = None,
    ):
        self.metrics_provider = metrics_provider
        super().__init__(server_address, RequestHandlerClass)


class MetricsHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(200, {"status": "healthy"})
        elif path in ("/api/metrics", "/metrics"):
            provider = getattr(self.server, "metrics_provider", None)
            self._send_json(200, build_metrics_payload(provider))
        else:
            self._send_json(404, {"error": "Endpoint not found. Use /api/metrics"})

    def log_message(self, format, *args):
        # Override to suppress default noisy stdout
        pass


def run_metrics_server(
    host: str = "0.0.0.0",
    port: int = 9090,
    metrics_provider: Optional[Callable[[], dict]] = None,
):
    if not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got {port}")
    server = MetricsServer((host, port), MetricsHandler, metrics_provider=metrics_provider)
    logging.info(f"Aegis-Trap Telemetry REST API serving on http://{host}:{port}/api/metrics")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info("Metrics server shutdown.")
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Aegis-Trap Telemetry Server")
    parser.add_argument("--host", default="0.0.0.0", help="Host IP to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=9090, help="Port to serve telemetry (default: 9090)")
    args = parser.parse_args()
    run_metrics_server(host=args.host, port=args.port)
