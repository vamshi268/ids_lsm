# MYIDS

Kernel-Level Behavioral Intrusion Detection System (IDS) built using the Linux Security Module (LSM) framework.

MYIDS performs **behavior-based intrusion detection** inside the Linux kernel by monitoring process execution and sensitive file access. Instead of relying on predefined attack signatures, it builds per-process behavioral profiles, correlates security events, and generates explainable risk-based alerts.

---

## Features

- Linux Security Module (LSM) based monitoring
- Process execution monitoring (`execve`)
- Sensitive credential file monitoring
- Per-process behavioral profiling
- Risk-based alert generation
- Event correlation for suspicious activity
- Lightweight kernel-space implementation

---

## Architecture

```text
               +------------------+
               |    LSM Hooks     |
               +---------+--------+
                         |
                         v
               +------------------+
               |  Event Engine    |
               +---------+--------+
                         |
                         v
               +------------------+
               | Profile Manager  |
               +---------+--------+
                         |
                         v
               +------------------+
               |   Risk Engine    |
               +---------+--------+
                         |
                         v
               +------------------+
               |  Alert Engine    |
               +------------------+
```

---

## LSM Hooks Used

| Hook | Purpose |
|------|---------|
| `bprm_check_security()` | Monitor process execution |
| `file_open()` | Detect access to `/etc/shadow` and `/etc/sudoers` |
| `ptrace_access_check()` | Implemented (currently disabled for testing) |

---

## Detection Pipeline

```text
Process Activity
        │
        ▼
LSM Hook Triggered
        │
        ▼
Event Created
        │
        ▼
Profile Updated
        │
        ▼
Risk Evaluation
        │
        ▼
Alert Generated (if threshold exceeded)
```

---

## Detection Capabilities

- Suspicious execution from temporary directories (`/tmp`, `/var/tmp`, `/dev/shm`)
- Monitoring of sensitive credential files
- Per-process behavioral profiling
- Risk score calculation with automatic decay
- Event correlation for multi-stage attack detection
- Explainable alerts with classification and reasons

---

## Demo

### Suspicious Execution Detection

Detects execution of binaries from temporary directories and generates a behavioral alert.

![Suspicious Execution](docs/screenshots/sus_exec.png)

---

### Credential Reconnaissance Detection

Correlates suspicious execution with sensitive credential file access to generate a high-risk alert.

![Credential Reconnaissance](docs/screenshots/cred_recon.png)

## Example Detection

### Suspicious Execution

```bash
chmod +x /tmp/test.sh
/tmp/test.sh
```

↓

```text
Risk Increased
Classification: Suspicious Execution
```

---

### Credential Access

```bash
sudo cat /etc/shadow
```

↓

```text
Risk Increased
Reason: Accessed credential file
```

---

### Multi-Stage Detection

```text
Execute from /tmp
        ↓
Access /etc/shadow
        ↓
Credential Reconnaissance Alert
```

---

## Build

Compile the Linux kernel with MYIDS enabled:

```bash
make -j$(nproc)
```

---

## Monitor Alerts

```bash
dmesg | grep MYIDS
```

---

## Future Improvements

- Enable ptrace correlation
- Additional LSM hooks
- Network activity monitoring
- eBPF integration
- Machine learning based risk scoring
- MITRE ATT&CK mapping

---

## Technologies Used

- C
- Linux Kernel Development
- Linux Security Modules (LSM)
- Systems Programming
- Operating Systems
- Behavioral Intrusion Detection

---

## Author

**Vamshi**

B.Tech in Artificial Intelligence

National Institute of Technology Karnataka (NITK), Surathkal