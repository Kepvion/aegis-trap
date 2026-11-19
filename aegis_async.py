"""
Aegis-Trap Async: High-Throughput Event-Driven Network Tarpit
Author: Priyanka Kumari (Kepvion)
Description:
    An asynchronous, non-blocking network tarpit powered by Python's asyncio event loop.
    Capable of sustaining 10,000+ concurrent scanner connections with minimal CPU/RAM footprint.
    Traps reconnaissance scanners (Nmap, Masscan, Shodan) in an asynchronous slow-drip 
    transmission loop, exhausting scanner client threads and connection pools.
"""

import asyncio
import logging
import argparse
import time
from typing import Dict, Any

# Structured logging configuration
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [AsyncTarpit] %(message)s"
)
logger = logging.getLogger("AegisTrapAsync")


class AsyncAegisTarpit:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 2222,
        delay: float = 6.0,
        banner: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
        max_connections: int = 20000
    ):
        self.host = host
        self.port = port
        self.delay = delay
        self.banner = banner
        self.max_connections = max_connections
        self.active_connections: Dict[str, Dict[str, Any]] = {}
        self.total_trapped_count = 0
        self.server: asyncio.Server | None = None

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Asynchronously handles a trapped connection using non-blocking byte drips."""
        peer = writer.get_extra_info("peername")
        if not peer:
            writer.close()
            await writer.wait_closed()
            return

        client_ip, client_port = peer[0], peer[1]
        conn_key = f"{client_ip}:{client_port}"

        if len(self.active_connections) >= self.max_connections:
            logger.warning(f"Max connection limit ({self.max_connections}) reached. Refusing {conn_key}")
            writer.close()
            await writer.wait_closed()
            return

        connect_time = time.time()
        self.active_connections[conn_key] = {
            "ip": client_ip,
            "port": client_port,
            "connected_at": connect_time,
            "bytes_sent": 0
        }
        self.total_trapped_count += 1

        logger.warning(
            f"🚨 [TRAP TRIGGERED] Scanner connected: {conn_key} | "
            f"Active Trapped: {len(self.active_connections)} | "
            f"Total Lifetime: {self.total_trapped_count}"
        )

        try:
            # 1. Trickle decoy banner sequentially (1 byte every 500ms)
            for char in self.banner:
                writer.write(char.encode("utf-8"))
                await writer.drain()
                self.active_connections[conn_key]["bytes_sent"] += 1
                await asyncio.sleep(0.5)

            # 2. Infinite slow-drip tarpit loop (1 byte every `delay` seconds)
            while True:
                await asyncio.sleep(self.delay)
                writer.write(b"\x00")
                await writer.drain()
                self.active_connections[conn_key]["bytes_sent"] += 1

                elapsed = int(time.time() - connect_time)
                if elapsed > 0 and elapsed % 30 == 0:
                    logger.info(f"⏳ Tarpit holding {conn_key} active for {elapsed}s | Trapped bytes: {self.active_connections[conn_key]['bytes_sent']}")

        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            logger.info(f"🔌 Scanner disconnected: {conn_key}")
        except Exception as e:
            logger.error(f"⚠️ Exception on {conn_key}: {e}")
        finally:
            self.active_connections.pop(conn_key, None)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            logger.info(f"Released {conn_key}. Remaining active trapped: {len(self.active_connections)}")

    async def run(self):
        """Starts the asynchronous TCP server listener."""
        self.server = await asyncio.start_server(
            self.handle_client,
            self.host,
            self.port,
            reuse_address=True
        )
        addrs = ", ".join(str(sock.getsockname()) for sock in self.server.sockets)
        logger.info(f"🛡️ Aegis-Trap Async active and listening on {addrs} (Tarpit delay: {self.delay}s)...")

        async with self.server:
            await self.server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Aegis-Trap Async: High-Throughput Event-Driven Network Tarpit")
    parser.add_argument("--host", default="0.0.0.0", help="Host IP to bind listener (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=2222, help="Port to trap (default: 2222)")
    parser.add_argument("--delay", type=float, default=6.0, help="Seconds between sent bytes (default: 6.0)")
    args = parser.parse_args()

    tarpit = AsyncAegisTarpit(host=args.host, port=args.port, delay=args.delay)
    try:
        asyncio.run(tarpit.run())
    except KeyboardInterrupt:
        logger.info("🛑 Aegis-Trap Async shutdown requested.")
