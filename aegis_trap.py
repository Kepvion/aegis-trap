"""
Aegis-Trap: Lightweight Concurrency-Based Network Tarpit & Scanner Slowdown
Author: Priyanka Kumari (Kepvion)
Description:
    A high-concurrency low-overhead TCP socket honeypot designed to detect 
    and stall automated reconnaissance scanners (e.g., Shodan, Nmap, ZGrab, Masscan).
    When an unauthorized client connects, the tarpit holds the TCP socket open 
    and drips minimal data at delayed intervals, exhausting the attacker's connection pool.
"""

import socket
import threading
import time
import logging
import argparse
from datetime import datetime

# Setup structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("aegis_tarpit.log", encoding="utf-8")
    ]
)

class AegisTarpit:
    def __init__(self, host: str = "0.0.0.0", port: int = 2222, delay: float = 8.0, banner: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"):
        self.host = host
        self.port = port
        self.delay = delay
        self.banner = banner
        self.is_running = False
        self.server_socket = None
        self.active_connections = 0
        self.lock = threading.Lock()

    def handle_client(self, client_sock: socket.socket, client_addr: tuple):
        """
        Handles an incoming connection by logging the metadata and trapping the client
        in an asynchronous slow-drip delay loop to exhaust scanner connection slots.
        """
        ip, port = client_addr
        with self.lock:
            self.active_connections += 1
            current_active = self.active_connections

        logging.warning(f"🚨 [TRAP TRIGGERED] Scanner detected from {ip}:{port} | Active Trapped: {current_active}")

        try:
            # Set keepalive and initial timeout
            client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            
            # Send initial decoy banner slowly (1 byte at a time)
            for byte in self.banner:
                client_sock.send(byte.encode("utf-8"))
                time.sleep(1.0)

            # Enter endless slow-response tarpit loop
            # Drips 1 fake byte every `self.delay` seconds until the client terminates
            counter = 0
            while self.is_running:
                time.sleep(self.delay)
                # Drip a single byte of random garbage or newline to keep TCP socket active
                client_sock.send(b"\x00")
                counter += 1
                if counter % 5 == 0:
                    logging.info(f"⏳ Tarpit holding {ip}:{port} open for {counter * self.delay:.1f}s")

        except (socket.error, BrokenPipeError, ConnectionResetError):
            logging.info(f"🔌 Connection closed by attacker: {ip}:{port}")
        except Exception as e:
            logging.error(f"⚠️ Error handling client {ip}:{port}: {e}")
        finally:
            client_sock.close()
            with self.lock:
                self.active_connections -= 1
            logging.info(f"Released connection from {ip}:{port}. Remaining active: {self.active_connections}")

    def start(self):
        """Starts the multi-threaded tarpit listener."""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(128)
            self.is_running = True
            logging.info(f"🛡️ Aegis-Trap active and listening on {self.host}:{self.port} (Tarpit delay: {self.delay}s)...")

            while self.is_running:
                client_sock, client_addr = self.server_socket.accept()
                thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_sock, client_addr),
                    name=f"Trap-{client_addr[0]}:{client_addr[1]}",
                    daemon=True
                )
                thread.start()

        except KeyboardInterrupt:
            logging.info("🛑 Stopping Aegis-Trap listener...")
        finally:
            self.stop()

    def stop(self):
        """Cleans up sockets on shutdown."""
        self.is_running = False
        if self.server_socket:
            self.server_socket.close()
        logging.info("Aegis-Trap shutdown complete.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Aegis-Trap: Concurrency-Based Network Tarpit")
    parser.add_argument("--host", default="0.0.0.0", help="Host IP to bind listener (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=2222, help="Port to trap (default: 2222)")
    parser.add_argument("--delay", type=float, default=5.0, help="Seconds between sent bytes (default: 5.0)")
    args = parser.parse_args()

    tarpit = AegisTarpit(host=args.host, port=args.port, delay=args.delay)
    tarpit.start()
