# Project Runtime Preview

**Note:** This project relies on **eBPF (Extended Berkeley Packet Filter)**, which is a technology specific to the **Linux Kernel**. It **will not run** directly on Windows. You must use **WSL2 (Windows Subsystem for Linux)** or a **Linux Virtual Machine**.

## 1. Execution
When you run the unified command on a Linux system:
```bash
sudo ./unified-monitor.py --start --pid 1234 --syspect
```

## 2. Terminal Output
You will see the following output indicating the integrated system is active:

```text
[UnifiedMonitor] Starting syspect daemon...
[UnifiedMonitor] Syspect running (PID 8821)
[UnifiedMonitor] Starting anomaly detection: sudo python3 ./main.py --prometheus --syspect --pid 1234
[UnifiedMonitor] Services started successfully. Press Ctrl+C to stop.

Prometheus metrics exposed on port 8000
monitoring process 1234 (target_app) ...
learning from process 1234... [Syspect Source]
```

## 3. Anomaly Detection
When an anomaly occurs (e.g., unexpected shell execution), the system prints alerts:

```text
error = 15.2301 - max = 10.0000 - top 3:
  execve = 0.9822   <--- Suspicious Process Spawn
  connect = 0.4511  <--- Unexpected Network Connection
  openat = 0.1200
```

## 4. Syspect Daemon status
In the background, `syspect` logs its activity (via systemd or stdout):
```text
INFO syspect::bpf > Attached raw_syscalls:sys_enter
INFO syspect::server > Metrics server listening on 0.0.0.0:9091
```

## 5. Visual Dashboard (Grafana)
By navigating to `http://localhost:3000` (after setting up Docker), you will see:

- **Anomaly Score Graph**: A line chart showing the `anomaly_detection_error` metric.
- **Alert Threshold**: A red line at `10.0` indicating the danger zone.
- **Top Violations**: A bar chart of specific syscalls (like `execve`, `accept`, `write`) causing the alarms.
