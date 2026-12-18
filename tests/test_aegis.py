import asyncio
import json
import socket
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from aegis_async import AsyncAegisTarpit
from aegis_trap import AegisTarpit
from telemetry_server import MetricsHandler, MetricsServer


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
            AegisTarpit(max_connections=0)
        with self.assertRaises(ValueError):
            AegisTarpit(max_connections=-5)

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

    def test_tarpit_enforces_max_connections(self):
        port = _free_port()
        trap = AegisTarpit(
            host="127.0.0.1",
            port=port,
            delay=0.2,
            banner="HI\n",
            max_connections=1,
        )
        thread = threading.Thread(target=trap.start, daemon=True)
        thread.start()

        client1 = None
        try:
            for _ in range(30):
                try:
                    client1 = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                    break
                except OSError:
                    threading.Event().wait(0.05)

            self.assertIsNotNone(client1)
            for _ in range(20):
                if trap.active_connections == 1:
                    break
                threading.Event().wait(0.05)
            self.assertEqual(trap.active_connections, 1)

            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as client2:
                extra = client2.recv(16)
                self.assertEqual(extra, b"")
            self.assertEqual(trap.active_connections, 1)
        finally:
            if client1 is not None:
                client1.close()
            trap.stop()
            thread.join(timeout=2.5)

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

    def test_metrics_server_supports_live_metrics_provider(self):
        state = {"active": 3, "total": 19}
        server = MetricsServer(
            ("127.0.0.1", 0),
            MetricsHandler,
            metrics_provider=lambda: {
                "active_tarpitted_connections": state["active"],
                "total_scanners_trapped": state["total"],
            },
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=2.0) as res:
                self.assertEqual(res.status, 200)
                payload = json.loads(res.read().decode("utf-8"))
                self.assertEqual(payload["active_tarpitted_connections"], 3)
                self.assertEqual(payload["total_scanners_trapped"], 19)
                self.assertGreaterEqual(payload["uptime_seconds"], 0)

            state["active"] = 5
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/metrics", timeout=2.0) as res:
                payload = json.loads(res.read().decode("utf-8"))
                self.assertEqual(payload["active_tarpitted_connections"], 5)
        finally:
            server.shutdown()
            server.server_close()


class AsyncAegisTrapTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_tarpit_banner_trickle_and_max_connections(self):
        tarpit = AsyncAegisTarpit(
            host="127.0.0.1",
            port=2222,
            delay=0.05,
            banner="HI\n",
            max_connections=1,
        )
        tarpit.server = await asyncio.start_server(tarpit.handle_client, tarpit.host, 0)
        port = tarpit.server.sockets[0].getsockname()[1]

        try:
            reader1, writer1 = await asyncio.open_connection("127.0.0.1", port)
            first_byte = await asyncio.wait_for(reader1.readexactly(1), timeout=2.0)
            self.assertEqual(first_byte, b"H")
            self.assertEqual(tarpit.total_trapped_count, 1)
            self.assertEqual(len(tarpit.active_connections), 1)

            # Second connection exceeds max_connections=1 and should be closed promptly
            reader2, writer2 = await asyncio.open_connection("127.0.0.1", port)
            extra = await asyncio.wait_for(reader2.read(16), timeout=2.0)
            self.assertEqual(extra, b"")
            writer2.close()
            await writer2.wait_closed()
            self.assertEqual(tarpit.total_trapped_count, 1)

            writer1.close()
            await writer1.wait_closed()
            await asyncio.sleep(0.05)
        finally:
            await tarpit.stop()


if __name__ == "__main__":
    unittest.main()
