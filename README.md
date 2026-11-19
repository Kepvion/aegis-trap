# 🪤 Aegis-Trap — High-Concurrency Network Tarpit & Scanner Slowdown

A lightweight, concurrency-based TCP socket honeypot and network tarpit built with **Python 3**. 

`Aegis-Trap` mitigates automated reconnaissance scans (such as Masscan, Nmap, Shodan, and ZGrab) by intercepting connections on common decoy ports (e.g. SSH, HTTP, Telnet), logging attacker IP telemetry, and trapping scanner threads in an asynchronous slow-drip response loop—effectively exhausting the scanner's thread pool and connection budget.

---

## ⚡ Architecture & Concurrency Models

`Aegis-Trap` provides two swappable backend concurrency models:

1. **AsyncIO Event-Loop Engine (`aegis_async.py`)**:
   - Built on Python's native `asyncio.start_server` non-blocking socket loop.
   - Capable of sustaining **10,000+ simultaneous trapped scanner sessions** on minimal RAM (<50MB).
2. **Multi-Threaded Engine (`aegis_trap.py`)**:
   - Independent daemon worker thread per client with thread-safe locking and connection tracking.
3. **Telemetry REST API (`telemetry_server.py`)**:
   - Exposes real-time JSON metrics (`/api/metrics`) on trapped scanner sessions, active connection durations, and port hit statistics.

---

## 🎯 How It Works

1. **Reconnaissance Interception**: Binds to decoy ports (default `2222` or customized via CLI flags).
2. **Banner Simulation**: Emulates an authentic decoy service banner (e.g. OpenSSH 8.9p1) by trickling bytes sequentially to prevent early scanner drop-off.
3. **Connection Tarpitting**: Employs an endless delayed transmission loop (1 byte every $N$ seconds), forcing automated scanning bots to maintain state, hold open socket descriptors, and burn bandwidth.
4. **Telemetry & Audit Logging**: Captures attacker IPs, source ports, timestamps, and active connection counts to both stdout and a persistent `aegis_tarpit.log`.

---

## 🚀 Quick Start

### 1. High-Throughput Async Engine (Recommended)
```bash
# Starts the event-driven asyncio tarpit (binds port 2222, 6s delay)
python aegis_async.py --port 2222 --delay 6.0
```

### 2. Multi-Threaded Engine
```bash
# Starts the thread-pool tarpit listener
python aegis_trap.py --port 2222 --delay 5.0
```

### 3. Telemetry & Metrics REST API
```bash
# Serves live metrics at http://localhost:9090/api/metrics
python telemetry_server.py
```

### 4. Docker Deployment
```bash
docker build -t aegis-trap .
docker run -d -p 2222:2222 -p 9090:9090 --name aegis aegis-trap
```

---

## 🧪 Testing the Trap (Client Simulation)

In a separate terminal or remote host, simulate an incoming connection via `nc` (netcat):

```bash
nc -vn 127.0.0.1 2222
```

Notice the scanner client is trapped waiting on slow-trickled bytes, maintaining an open socket descriptor indefinitely.

---

## 📄 License
MIT License. Built for defensive security research and network infrastructure resilience.
