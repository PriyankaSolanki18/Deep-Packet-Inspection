# 🚀 DPI Engine - Deep Packet Inspection System

This document explains everything about this project — from basic networking concepts to the complete code architecture. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

---

# 📚 Table of Contents

* What is DPI?
* Networking Background
* Project Overview
* File Structure
* Packet Flow (Single-threaded)
* Packet Flow (Multi-threaded)
* Components Deep Dive
* SNI Extraction
* Blocking Logic
* Build & Run
* Output Explanation

---

# 🧠 1. What is DPI?

Deep Packet Inspection (DPI) examines the contents of network packets, not just headers.

### 🔍 Real-world Uses

* ISPs → throttle/block apps
* Enterprises → restrict sites
* Security → detect threats

### ⚙️ What this project does

```
User Traffic (PCAP) → DPI Engine → Filtered Output
                         ↓
              Detects apps + applies rules + generates report
```

---

# 🌐 2. Networking Background

## OSI Layers (simplified)

```
Application  → HTTP, TLS
Transport    → TCP / UDP
Network      → IP
Data Link    → MAC
```

## Packet Structure

```
Ethernet → IP → TCP/UDP → Payload
```

---

# 🔑 Five-Tuple (Flow Identifier)

| Field            | Example       |
| ---------------- | ------------- |
| Source IP        | 192.168.1.100 |
| Destination IP   | 172.217.x.x   |
| Source Port      | 54321         |
| Destination Port | 443           |
| Protocol         | TCP           |

👉 Used to identify a connection uniquely

---

# 🔐 What is SNI?

In HTTPS handshake, domain name is visible:

```
Client Hello → contains SNI (e.g., www.youtube.com)
```

👉 This is how DPI detects applications

---

# 🏗️ 3. Project Overview

```
PCAP → Parser → Classifier → Rules → Output PCAP
```

---

# 📁 4. File Structure

```
com.dpi
├── core        # Engine, LoadBalancer, FastPath
├── model       # Packet, Flow, FiveTuple
├── parser      # PCAP Reader & Parser
├── inspector   # SNI & HTTP extraction
├── rules       # Blocking logic
└── util        # Utilities
```

---

# 🚶 5. Packet Flow (Single-threaded)

1. Read packet from PCAP
2. Parse headers
3. Create FiveTuple
4. Identify flow
5. Extract SNI
6. Apply rules
7. Forward or drop

---

# ⚡ 6. Packet Flow (Multi-threaded)

```
Reader → LoadBalancer → FastPath Threads → Output Writer
```

### Why?

* Parallel processing
* Faster performance
* Same flow handled by same thread

---

# 🔍 7. Components Deep Dive

## 📦 PcapReader

Reads `.pcap` file and extracts raw packets

## 🧠 PacketParser

Parses:

* Ethernet
* IP
* TCP/UDP

## 🌐 SNIExtractor

Extracts domain from TLS handshake

## 📊 Flow (FiveTuple)

Tracks connection state

## 🚫 RuleManager

Applies blocking logic

---

# 🔐 8. SNI Extraction

Extracts domain from TLS Client Hello:

```
TLS → Extensions → SNI → domain name
```

Example:

```
www.youtube.com → YOUTUBE
```

---

# 🚫 9. Blocking Logic

### Rules supported:

* Block IP
* Block App
* Block Domain

### Flow-based blocking:

```
Detect SNI → mark flow blocked → drop all future packets
```

---

# 🛠️ 10. Build & Run

## Using Maven

```bash
mvn clean package
```

---

## ▶️ Run (Simple)

```bash
java -jar target/dpi-engine-2.0.0.jar test_dpi.pcap output.pcap
```

---

## 🚫 With Blocking

```bash
java -jar target/dpi-engine-2.0.0.jar test_dpi.pcap output.pcap \
--block-app YouTube \
--block-domain facebook
```

---

## ⚡ Multi-threaded

```bash
java -cp target/dpi-engine-2.0.0.jar com.dpi.MainMultiThreaded \
test_dpi.pcap output.pcap --lbs 4 --fps 4
```

---

# 📊 11. Output Example

```
Total Packets: 17424
Forwarded: 17424
Dropped: 0

Application Breakdown:
HTTPS 95%
DNS 1%
Unknown 3%
```

---

# 📌 Output Meaning

| Field         | Meaning                |
| ------------- | ---------------------- |
| Total Packets | Read from input        |
| Forwarded     | Allowed packets        |
| Dropped       | Blocked packets        |
| App Breakdown | Traffic classification |

---

# 🚀 12. Future Improvements

* Live packet capture
* GUI dashboard
* ML-based classification
* QUIC/HTTP3 support

---

# 🎯 Summary

This project demonstrates:

* Packet parsing
* Flow tracking
* DPI using SNI
* Multi-threaded processing
* Rule-based filtering

---

# 👨‍💻 Author

Priyanka Solanki

---

# ⭐ If you like this project, give it a star!
