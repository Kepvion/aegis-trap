import json
import socket
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from aegis_async import AsyncAegisTarpit
from aegis_trap import AegisTarpit
from telemetry_server import MetricsHandler


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class AegisTrapTests(unittest.TestCase):
    def test_tarpit_argument_validation(self):
        with self.assertRaises(ValueError):
            AegisTarpit(port=0)
        with self.assertRaises(ValueError):
            AegisTarpit(port=70000)
        with self.assertRaises(ValueError):
            AegisTarpit(delay=0)

        with self.assertRaises(ValueError):
            AsyncAegisTarpit(port=0)
        with self.assertRaises(ValueError):
            AsyncAegisTarpit(delay=-1)
        with self.assertRaises(ValueError):
            AsyncAegisTarpit(max_connections=0)

    def test_tarpit_accepts_and_stops_cleanly(self):
        port = _free_port()
        trap = AegisTarpit(host="127.0.0.1", port=port, delay=0.05, banner="OK\n")
        thread = threading.Thread(target=trap.start, daemon=True)
        thread.start()

        # Wait briefly until socket is listening
        connected = False
        for _ in range(25):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1.0) as client:
                    chunk = client.recv(4)
                    self.assertTrue(len(chunk) >= 0)
                    connected = True
                    break
            except OSError:
                threading.Event().wait(0.05)

        trap.stop()
        thread.join(timeout=2.5)
        self.assertTrue(connected)
        self.assertFalse(trap.is_running)

    def test_telemetry_server_endpoints_and_headers(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), MetricsHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2.0) as res:
                self.assertEqual(res.status, 200)
                self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(json.loads(res.read().decode("utf-8"))["status"], "healthy")

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/metrics", timeout=2.0) as res:
                self.assertEqual(res.status, 200)
                payload = json.loads(res.read().decode("utf-8"))
                self.assertIn("uptime_seconds", payload)
                self.assertEqual(payload["status"], "active")

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/missing", timeout=2.0)
            self.assertEqual(ctx.exception.code, 404)
            ctx.exception.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
