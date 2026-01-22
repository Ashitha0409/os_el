# eBPF Process Anomaly Detection & System Monitoring Integration

This project combines two powerful eBPF-based monitoring systems:

1. **Process Anomaly Detection** - ML-powered behavioral anomaly detection using autoencoders
2. **Syspect** - Comprehensive system monitoring with Prometheus integration

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Integrated eBPF Monitor                  │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────────────────┐      ┌────────────────────────┐  │
│  │  Anomaly Detection   │      │  System Monitoring     │  │
│  │  (Python + ML)       │      │  (Rust + Prometheus)   │  │
│  ├──────────────────────┤      ├────────────────────────┤  │
│  │ • Syscall Tracing    │      │ • Process Events       │  │
│  │ • Autoencoder Model  │      │ • Network Events       │  │
│  │ • Learning Mode      │      │ • File System Events   │  │
│  │ • Detection Mode     │      │ • Metrics Export       │  │
│  └──────────────────────┘      └────────────────────────┘  │
│           │                              │                  │
│           └──────────────┬───────────────┘                  │
│                          │                                  │
│                   eBPF Kernel Hooks                         │
└─────────────────────────────────────────────────────────────┘
                          │
                    Prometheus + Grafana
```

## Features

### 1. Process Anomaly Detection (Python)
- **Learning Phase**: Capture normal behavior patterns from target processes
- **Training Phase**: Train autoencoder models on captured data
- **Detection Phase**: Real-time anomaly detection with configurable thresholds
- **Syscall Analysis**: Identifies anomalous system calls

### 2. System-Wide Monitoring (Rust/Syspect)
- **Kernel Events**: Comprehensive eBPF probes for system events
- **Prometheus Export**: Metrics exposed for monitoring and alerting
- **Docker Support**: Pre-configured Grafana & Prometheus dashboards
- **Systemd Integration**: Run as system service

## Installation

### Prerequisites
```bash
# Python dependencies for anomaly detection
sudo pip3 install -r requirements.txt

# Rust toolchain for syspect
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# eBPF dependencies
# On Debian/Ubuntu:
sudo apt-get install -y bpftool libbpf-dev clang llvm
```

### Build Syspect
```bash
cd syspect
cargo build --release
sudo cargo install --path .
```

## Usage

### Mode 1: Standalone Anomaly Detection

#### Step 1: Learn Normal Behavior
```bash
sudo ./main.py --pid 1234 --data activity.csv --learn
```

#### Step 2: Train Model
```bash
./main.py --data activity.csv --model model.h5 --train
```

#### Step 3: Detect Anomalies
```bash
sudo ./main.py --pid 1234 --model model.h5 --max-error 10.0 --run
```

### Mode 2: System-Wide Monitoring

#### Install and Start Syspect
```bash
cd syspect
sudo syspect install
sudo syspect start
```

#### View Metrics
```bash
curl http://localhost:9091/metrics
```

#### Docker Compose (with Grafana & Prometheus)
```bash
cd syspect
docker compose up -d
# Access Grafana at http://localhost:3000
```

### Mode 3: Integrated Monitoring (Recommended)

Use the unified wrapper script:
```bash
# Start both systems together
sudo ./unified-monitor.py --start

# Monitor specific process with ML + export metrics
sudo ./unified-monitor.py --pid 1234 --model model.h5 --prometheus

# View combined dashboard
# Navigate to http://localhost:9091/metrics
```

## Configuration

### Anomaly Detection Config
Edit `config/anomaly-detection.conf`:
```toml
[detection]
polling_interval_ms = 100
error_threshold = 10.0
top_anomalies = 3

[model]
epochs = 200
batch_size = 16
```

### Syspect Config
Edit `syspect/config/syspect.conf`:
```toml
[server]
addr = "0.0.0.0:9091"

[events]
process = true
network = true
filesystem = true
```

## Use Cases

### 1. Security Monitoring
- Detect compromised processes through behavioral analysis
- Monitor system-wide events for suspicious activity
- Alert on anomalies via Prometheus

### 2. Performance Analysis
- Track process behavior over time
- Identify performance degradation patterns
- Correlate with system-wide metrics

### 3. Compliance & Auditing
- Log all system calls from target processes
- Export metrics for compliance dashboards
- Historical analysis of process behavior

## Project Structure

```
ebpf-process-anomaly-detection-main/
├── main.py                 # Anomaly detection main script
├── lib/                    # Python libraries
│   ├── ebpf.py            # eBPF probe implementation
│   ├── ml.py              # Autoencoder ML model
│   └── platform.py        # Syscall mappings
├── syspect/               # System monitoring daemon
│   ├── src/               # Rust source code
│   ├── bpf/               # eBPF C programs
│   ├── config/            # Configuration files
│   └── compose.yaml       # Docker compose setup
├── unified-monitor.py     # Integrated wrapper
├── config/                # Unified config
└── dashboards/            # Grafana dashboards
```

## Advanced Features

### Anomaly Metrics Export
The integrated system exports anomaly detection metrics:
- `anomaly_detection_error`: Current autoencoder error
- `anomaly_detection_threshold`: Configured threshold
- `anomaly_detection_alerts_total`: Total anomalies detected
- `anomaly_syscall_error{syscall="name"}`: Per-syscall anomaly scores

### Custom Dashboards
Pre-built Grafana dashboards available in `dashboards/`:
- `system-overview.json` - System-wide monitoring
- `anomaly-detection.json` - ML-powered anomaly alerts
- `process-analysis.json` - Per-process detailed view

## Troubleshooting

### eBPF Permissions
```bash
# Enable unprivileged eBPF (optional)
sudo sysctl kernel.unprivileged_bpf_disabled=0

# Or run with CAP_BPF capability
sudo setcap cap_bpf,cap_perfmon,cap_net_admin=eip ./syspect
```

### Model Training Issues
- Ensure sufficient training data (>1000 samples)
- Adjust error threshold based on training output
- Use longer learning periods for complex processes

## License

- **Anomaly Detection**: GPL-3.0 (Original by @evilsocket)
- **Syspect**: MIT AND GPL-3.0
- **Integration Code**: GPL-3.0

## Contributing

Contributions welcome! Areas of interest:
- Additional eBPF probes
- Enhanced ML models (LSTM, transformers)
- More Grafana dashboards
- Performance optimizations

## References

- [Original Blog Post](https://www.evilsocket.net/2022/08/15/Process-behaviour-anomaly-detection-using-eBPF-and-unsupervised-learning-Autoencoders/)
- [Syspect Repository](https://github.com/loshz/syspect)
- [eBPF Documentation](https://ebpf.io/)
- [Prometheus Best Practices](https://prometheus.io/docs/practices/)
