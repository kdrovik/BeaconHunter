# BeaconHunter — C2 Communication Emulator & Statistical Detector

[Disclaimer](#disclaimer) | [Architecture](#architecture) | [Detection Heuristics](#detection-heuristics)

**BeaconHunter** is a dual-component security research framework designed to study and detect the behavioral patterns of Command & Control (C2) beaconing mechanisms. The system comprises a standalone C++ C2 traffic emulator (**Beacon**) and a .NET-based passive statistical network traffic detector (**Hunter**).

---

## Table of Specifications

| Component | Technology | Description |
| :--- | :--- | :--- |
| **Beacon Module** | C++ (MSVC), WinHTTP | Standalone executable that emulates malware check-ins. Uses HTTP for exfiltration. |
| **Hunter Module** | C# (.NET Core), SharpPcap, PacketDotNet | Packet-sniffing console application for monitoring outbound network interfaces. |
| **Networking** | TCP/IP, HTTP | Traffic simulation and packet inspection targeting common C2 ports (80/443). |
| **Analysis** | Statistical Computing | Implements timing jitter analysis and information entropy calculation for anomaly detection. |

---

## Getting Started

### Prerequisites

*   **Microsoft Visual Studio**: Required for compiling the C++ Beacon module.
*   **.NET SDK**: Required for the C# Hunter module.
*   **Npcap**: **Essential** for packet capture. Download from [npcap.com](https://npcap.com/). 
    > [!IMPORTANT]
    > Use the "Install Npcap in WinPcap API-compatible Mode" option during setup.
*   **Python**: To host the mock C2 endpoint.

### Installation & Build

1.  **Build the Beacon (C++)**:
    ```powershell
    cd Beacon
    .\build.bat
    ```
2.  **Restore Hunter (C#)**:
    ```powershell
    cd Hunter
    dotnet build
    ```

---

## Usage Guide

### 1. Start Mock C2 Server
```powershell
python -m http.server 8080
```

### 2. Launch Hunter (Elevated)
Run as **Administrator**:
```powershell
cd Hunter
dotnet run
```

### 3. Execute Beacon
```powershell
cd Beacon
.\main.exe 2000
```

---

<a name="architecture"></a>
## The Art of Beaconing

In the context of post-exploitation, a "beacon" is a regular heartbeat connection from compromised infrastructure to an adversary's Command & Control (C2) server. To evade traditional Intrusion Detection Systems (IDS), modern adversaries employ **Jitter**. 

Jitter introduces randomized time variations (e.g., ±20%) between each check-in. Instead of communicating at fixed, highly predictable intervals, a jittered beacon will randomly fluctuate its sleep timers. This technique effectively mimics the variability of legitimate human-driven network traffic, bypassing predictive models of basic firewalls which look for exact periodicity.

---

## Architectural Flow

The following diagram illustrates the lifecycle of the Beacon's data obfuscation and the Hunter's corresponding detection heuristics.

```mermaid
sequenceDiagram
    participant B as Beacon (C++)
    participant N as Network Interface
    participant H as Hunter (C#)

    B->>B: Generate High-Entropy Data
    note right of B: Embedded in HTTP Headers<br/>e.g., Cookie: session_id=...
    B->>N: WinHttpSendRequest (GET)
    N-->>H: PacketCapture Event
    H->>H: Packet Dissection (SharpPcap)
    
    rect rgb(50, 50, 50)
        H->>H: Phase 1: Timing Analysis
        note over H: Compare Δt between SYNs<br/>Measure Standard Deviation
    end
    
    rect rgb(60, 60, 60)
        H->>H: Phase 2: Content Analysis
        note over H: Extract HTTP Headers<br/>Calculate Shannon Entropy
    end
    
    H-->>N: Flag Anomaly on Threshold Breach
    B->>B: Sleep (Base Interval ± Jitter%)
```

---

<a name="detection-heuristics"></a>
## Detection Heuristics

The **Hunter** module employs a dual-pronged approach to identifying C2 activity without relying on static Signatures or traditional Indicators of Compromise (IoCs).

### 1. Frequency Analysis for Connection Timing Intervals
Instead of relying on rigid thresholds, Hunter passively tracks the timestamps of outgoing `SYN` packets to specific destination IPs. It calculates the delta (`Δt`) between consecutive connection attempts and maintains a rolling Standard Deviation (`σ`). If the standard deviation remains within a mathematical bound proportional to the median interval—indicative of an algorithmically generated jitter profile rather than true human randomness—the connection is flagged as a statistical timing anomaly.

### 2. Packet Entropy Calculation
To evade deep packet inspection (DPI) looking for malicious bodies, beacons often obfuscate or encrypt payload data, tucking it within standard HTTP headers like `Cookie` and `User-Agent`. 

Hunter computes the **Shannon Entropy** ($H$) of the ASCII content within these headers. Natural language strings or standardized browser identifiers generally yield an entropy well below 4.0. Consistently high entropy values (≥ 4.5) in these specific HTTP fields represent a strong heuristic for encrypted, compressed, or algorithmically randomized tracking data, prompting Hunter to isolate the connection.

---

<a name="disclaimer"></a>
> [!WARNING]
> **Disclaimer**<br>
> The code and concepts presented in this repository—specifically the C++ Beacon emulator—are intended solely for **defensive security testing, academic research, and educational purposes**. They are designed to simulate threat actor techniques in controlled environments to build better detection engineering systems. Misuse of this software is strictly prohibited.
