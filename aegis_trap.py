"""
Aegis-Trap: Lightweight Concurrency-Based Network Tarpit & Scanner Slowdown
Author: Priyanka Kumari (Kepvion)
Description:
    A high-concurrency low-overhead TCP socket honeypot designed to detect
    and stall automated reconnaissance scanners (e.g., Shodan, Nmap, ZGrab, Masscan).
    When an unauthorized client connects, the tarpit holds the TCP socket open
    and drips minimal data at delayed intervals, exhausting the attacker's connection pool.
"""

import argparse
import logging
import socket
import threading

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s",
    handlers=[logging.StreamHandler()],
)


class AegisTarpit:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 2222,
        delay: float = 8.0,
        banner: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
        max_connections: int = 500,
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
        self.is_running = False
        self.server_socket = None
        self.active_connections = 0
        self.lock = threading.Lock()
        self._stop_event = threading.Event()

    def _try_reserve_slot(self) -> int:
        """Atomically reserves an active connection slot, returning new count or 0 if full."""
        with self.lock:
            if self.active_connections >= self.max_connections:
                return 0
            self.active_connections += 1
            return self.active_connections

    def handle_client(
        self,
        client_sock: socket.socket,
        client_addr: tuple,
        _slot_reserved: bool = False,
    ):
        """
        Handles an incoming connection by logging the metadata and trapping the client
        in a slow-drip delay loop to exhaust scanner connection slots.
        """
        ip, port = client_addr
        if _slot_reserved:
            with self.lock:
                current_active = self.active_connections
        else:
            current_active = self._try_reserve_slot()
            if current_active == 0:
                logging.warning(
                    f"Max connection limit ({self.max_connections}) reached; closing {ip}:{port}"
                )
                try:
                    client_sock.close()
                except OSError:
                    pass
                return

        logging.warning(
            f"[TRAP TRIGGERED] Scanner detected from {ip}:{port} | Active Trapped: {current_active}"
        )

        try:
            client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)

            # Send initial decoy banner slowly (1 byte at a time)
            for byte in self.banner.encode("utf-8"):
                if self._stop_event.wait(timeout=1.0):
                    return
                client_sock.sendall(bytes([byte]))

            # Enter endless slow-response tarpit loop
            counter = 0
            while not self._stop_event.wait(timeout=self.delay):
                client_sock.sendall(b"\x00")
                counter += 1
                if counter % 5 == 0:
                    logging.info(
                        f"Tarpit holding {ip}:{port} open for {counter * self.delay:.1f}s"
                    )

        except (socket.error, BrokenPipeError, ConnectionResetError, OSError):
            logging.info(f"Connection closed by attacker: {ip}:{port}")
        except Exception as e:
            logging.error(f"Error handling client {ip}:{port}: {e}")
        finally:
            try:
                client_sock.close()
            except OSError:
                pass
            with self.lock:
                self.active_connections -= 1
                remaining = self.active_connections
            logging.info(f"Released connection from {ip}:{port}. Remaining active: {remaining}")

    def start(self):
        """Starts the multi-threaded tarpit listener."""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.settimeout(1.0)
        self._stop_event.clear()

        try:
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(128)
            self.is_running = True
            logging.info(
                f"Aegis-Trap active and listening on {self.host}:{self.port} (Tarpit delay: {self.delay}s)..."
            )

            while self.is_running:
                try:
                    client_sock, client_addr = self.server_socket.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                if not self._try_reserve_slot():
                    logging.warning(
                        f"Max connection limit ({self.max_connections}) reached; dropping {client_addr[0]}:{client_addr[1]}"
                    )
                    try:
                        client_sock.close()
                    except OSError:
                        pass
                    continue

                thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_sock, client_addr, True),
                    name=f"Trap-{client_addr[0]}:{client_addr[1]}",
                    daemon=True,
                )
                try:
                    thread.start()
                except RuntimeError:
                    with self.lock:
                        self.active_connections -= 1
                    try:
                        client_sock.close()
                    except OSError:
                        pass

        except KeyboardInterrupt:
            logging.info("Stopping Aegis-Trap listener...")
        finally:
            self.stop()

    def stop(self):
        """Cleans up sockets on shutdown."""
        self.is_running = False
        self._stop_event.set()
        if self.server_socket:
            try:
                self.server_socket.close()
            except OSError:
                pass
            self.server_socket = None
        logging.info("Aegis-Trap shutdown complete.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Aegis-Trap: Concurrency-Based Network Tarpit")
    parser.add_argument("--host", default="0.0.0.0", help="Host IP to bind listener (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=2222, help="Port to trap (default: 2222)")
    parser.add_argument("--delay", type=float, default=5.0, help="Seconds between sent bytes (default: 5.0)")
    parser.add_argument(
        "--max-connections",
        type=int,
        default=500,
        help="Maximum concurrent trapped client sockets (default: 500)",
    )
    args = parser.parse_args()

    tarpit = AegisTarpit(
        host=args.host,
        port=args.port,
        delay=args.delay,
        max_connections=args.max_connections,
    )
    tarpit.start()
