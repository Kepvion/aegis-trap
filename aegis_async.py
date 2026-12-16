"""
Aegis-Trap Async: High-Throughput Event-Driven Network Tarpit
Author: Priyanka Kumari (Kepvion)
Description:
    An asynchronous, non-blocking network tarpit powered by Python's asyncio event loop.
    Capable of sustaining 10,000+ concurrent scanner connections with minimal CPU/RAM footprint.
    Traps reconnaissance scanners (Nmap, Masscan, Shodan) in an asynchronous slow-drip
    transmission loop, exhausting scanner client threads and connection pools.
"""

import argparse
import asyncio
import logging
import time
from typing import Any, Dict

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [AsyncTarpit] %(message)s",
)
logger = logging.getLogger("AegisTrapAsync")


class AsyncAegisTarpit:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 2222,
        delay: float = 6.0,
        banner: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
        max_connections: int = 20000,
    ):
        if not (1 <= port <= 65535):
            raise ValueError(f"Port must be between 1 and 65535, got {port}")
        if delay <= 0:
            raise ValueError(f"Delay must be greater than 0, got {delay}")
        if max_connections <= 0:
            raise ValueError(f"max_connections must be greater than 0, got {max_connections}")

        self.host = host
        self.port = port
        self.delay = delay
        self.banner = banner
        self.max_connections = max_connections
        self.active_connections: Dict[str, Dict[str, Any]] = {}
        self.total_trapped_count = 0
        self.server: asyncio.Server | None = None

    async def _close_writer(self, writer: asyncio.StreamWriter):
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Asynchronously handles a trapped connection using non-blocking byte drips."""
        peer = writer.get_extra_info("peername")
        if not peer:
            await self._close_writer(writer)
            return

        client_ip, client_port = peer[0], peer[1]
        conn_key = f"{client_ip}:{client_port}"

        if len(self.active_connections) >= self.max_connections:
            logger.warning(f"Max connection limit ({self.max_connections}) reached. Refusing {conn_key}")
            await self._close_writer(writer)
            return

        connect_time = time.monotonic()
        last_logged_at = connect_time
        self.active_connections[conn_key] = {
            "ip": client_ip,
            "port": client_port,
            "connected_at": connect_time,
            "bytes_sent": 0,
        }
        self.total_trapped_count += 1

        logger.warning(
            f"[TRAP TRIGGERED] Scanner connected: {conn_key} | "
            f"Active Trapped: {len(self.active_connections)} | "
            f"Total Lifetime: {self.total_trapped_count}"
        )

        try:
            # 1. Trickle decoy banner sequentially (1 byte every 500ms)
            for byte in self.banner.encode("utf-8"):
                writer.write(bytes([byte]))
                await writer.drain()
                self.active_connections[conn_key]["bytes_sent"] += 1
                await asyncio.sleep(0.5)

            # 2. Infinite slow-drip tarpit loop (1 byte every `delay` seconds)
            while True:
                await asyncio.sleep(self.delay)
                writer.write(b"\x00")
                await writer.drain()
                self.active_connections[conn_key]["bytes_sent"] += 1

                now = time.monotonic()
                if now - last_logged_at >= 30.0:
                    elapsed = int(now - connect_time)
                    last_logged_at = now
                    logger.info(
                        f"Tarpit holding {conn_key} active for {elapsed}s | "
                        f"Trapped bytes: {self.active_connections[conn_key]['bytes_sent']}"
                    )

        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError, OSError):
            logger.info(f"Scanner disconnected: {conn_key}")
        except Exception as e:
            logger.error(f"Exception on {conn_key}: {e}")
        finally:
            self.active_connections.pop(conn_key, None)
            await self._close_writer(writer)
            logger.info(f"Released {conn_key}. Remaining active trapped: {len(self.active_connections)}")

    async def stop(self):
        """Gracefully stops the async TCP server listener."""
        if self.server:
            self.server.close()
            try:
                await self.server.wait_closed()
            except Exception:
                pass
            self.server = None

    async def run(self):
        """Starts the asynchronous TCP server listener."""
        self.server = await asyncio.start_server(
            self.handle_client,
            self.host,
            self.port,
            reuse_address=True,
        )
        addrs = ", ".join(str(sock.getsockname()) for sock in self.server.sockets)
        logger.info(f"Aegis-Trap Async active and listening on {addrs} (Tarpit delay: {self.delay}s)...")

        try:
            async with self.server:
                await self.server.serve_forever()
        except asyncio.CancelledError:
            pass
        finally:
            await self.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Aegis-Trap Async: High-Throughput Event-Driven Network Tarpit")
    parser.add_argument("--host", default="0.0.0.0", help="Host IP to bind listener (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=2222, help="Port to trap (default: 2222)")
    parser.add_argument("--delay", type=float, default=6.0, help="Seconds between sent bytes (default: 6.0)")
    parser.add_argument(
        "--max-connections",
        type=int,
        default=20000,
        help="Maximum simultaneous trapped connections (default: 20000)",
    )
    args = parser.parse_args()

    tarpit = AsyncAegisTarpit(
        host=args.host,
        port=args.port,
        delay=args.delay,
        max_connections=args.max_connections,
    )
    try:
        asyncio.run(tarpit.run())
    except KeyboardInterrupt:
        logger.info("Aegis-Trap Async shutdown requested.")
