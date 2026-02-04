# AI-Based Agentic AI Honeypot System

An advanced cybersecurity honeypot system powered by artificial intelligence agents that autonomously detect, analyze, and respond to cyber threats in real-time.

## Features

### 🤖 AI Agent System
- **Threat Detection Agent**: Uses machine learning to analyze attack patterns and predict threat levels
- **Response Agent**: Autonomously responds to detected threats with appropriate countermeasures
- **Learning Agent**: Continuously improves detection models through ongoing training

### 🕷️ Honeypot Services
- **SSH Honeypot**: Simulates SSH servers to capture brute force attacks
- **HTTP Honeypot**: Mimics web servers to detect web-based attacks (SQL injection, XSS, etc.)
- **FTP Honeypot**: Emulates FTP servers to log unauthorized access attempts

### 📊 Network Monitoring
- **Real-time Packet Analysis**: Captures and analyzes network traffic using Scapy
- **Advanced Feature Extraction**: Extracts behavioral, temporal, and statistical features
- **Anomaly Detection**: Identifies suspicious network patterns

### 🎛️ Monitoring & Alerting
- **Web Dashboard**: Comprehensive monitoring interface with real-time statistics
- **Alert System**: Configurable notifications via email and logging
- **Threat Intelligence**: Learns and adapts to new attack patterns

## Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Honeypot      │    │   Network       │    │   AI Agents     │
│   Services      │◄──►│   Monitor       │◄──►│   System        │
│                 │    │                 │    │                 │
│ • SSH Server    │    │ • Packet Capture│    │ • Threat Agent  │
│ • HTTP Server   │    │ • Feature Ext.  │    │ • Response Agent│
│ • FTP Server    │    │ • Analysis      │    │ • Learning Agent│
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                       │                       │
         └───────────────────────┼───────────────────────┘
                                 ▼
                    ┌─────────────────┐
                    │   Dashboard     │
                    │   & Alerting    │
                    │                 │
                    │ • Web UI        │
                    │ • REST API      │
                    │ • Notifications │
                    └─────────────────┘
```

## Installation

### Prerequisites
- Python 3.8+
- pip package manager
- Network interface access (for packet capture)
- SQLite (default) or PostgreSQL/MySQL

### Quick Start

1. **Clone and setup**:
```bash
git clone <repository-url>
cd ai-honeypot-system
pip install -r requirements.txt
```

2. **Configure environment** (optional):
```bash
cp .env.example .env
# Edit .env with your settings
```

3. **Run the system**:
```bash
python -m app.main
```

The system will start all honeypot services and AI agents automatically.

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `HOST` | `0.0.0.0` | Server bind address |
| `PORT` | `8000` | API server port |
| `SSH_PORT` | `2222` | SSH honeypot port |
| `HTTP_PORT` | `8080` | HTTP honeypot port |
| `FTP_PORT` | `2121` | FTP honeypot port |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `DATABASE_URL` | `sqlite:///./honeypot.db` | Database connection |

### AI Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `THREAT_MODEL_PATH` | `models/threat_detector.pkl` | ML model path |
| `ANOMALY_THRESHOLD` | `0.8` | Anomaly detection threshold |
| `LEARNING_RATE` | `0.001` | Model learning rate |

## Usage

### Web Dashboard

Access the monitoring dashboard at `http://localhost:8000`

**Available endpoints**:
- `GET /api/v1/dashboard/stats` - System statistics
- `GET /api/v1/attack-logs` - Attack logs
- `GET /api/v1/alerts` - Active alerts
- `GET /api/v1/threat-patterns` - Learned patterns

### API Examples

**Get dashboard statistics**:
```bash
curl http://localhost:8000/api/v1/dashboard/stats
```

**Get recent attacks**:
```bash
curl "http://localhost:8000/api/v1/attack-logs?limit=50"
```

**Acknowledge alert**:
```bash
curl -X POST http://localhost:8000/api/v1/alerts/{alert_id}/acknowledge
```

## AI Agent Details

### Threat Detection Agent
- **Algorithm**: Random Forest Classifier
- **Features**: Network patterns, temporal analysis, behavioral indicators
- **Training**: Continuous learning from attack data
- **Accuracy**: Adaptive based on available data

### Response Agent
- **Capabilities**: IP blocking, service isolation, alert generation
- **Platforms**: Linux (iptables), Windows (firewall)
- **Risk Assessment**: Automatic risk evaluation for responses

### Learning Agent
- **Function**: Model retraining and pattern discovery
- **Interval**: Configurable learning cycles
- **Adaptation**: Learns from false positives/negatives

## Security Considerations

### ⚠️ Important Warnings

1. **Network Safety**: This system captures network traffic. Ensure proper isolation.
2. **Legal Compliance**: Only deploy on networks you own or have permission to monitor.
3. **Resource Usage**: AI processing can be CPU-intensive.
4. **Data Privacy**: Attack logs may contain sensitive information.

### Best Practices

- Deploy in isolated network segments
- Use dedicated hardware for production
- Regularly backup learned models and data
- Monitor system resource usage
- Keep dependencies updated

## Development

### Project Structure
```
ai-honeypot-system/
├── app/
│   ├── main.py              # FastAPI application
│   ├── config.py            # Configuration management
│   ├── models.py            # Database models
│   ├── logging_config.py    # Logging setup
│   ├── agents/              # AI agents
│   │   ├── threat_agent.py
│   │   ├── response_agent.py
│   │   └── learning_agent.py
│   ├── honeypots/          # Honeypot services
│   │   ├── ssh_honeypot.py
│   │   ├── http_honeypot.py
│   │   └── ftp_honeypot.py
│   ├── network_monitor.py   # Network monitoring
│   ├── packet_analyzer.py   # Packet analysis
│   ├── dashboard.py         # Dashboard API
│   └── alert_system.py      # Alert management
├── requirements.txt         # Python dependencies
├── README.md               # This file
└── TODO.md                 # Development roadmap
```

### Testing

Run the test suite:
```bash
pytest
```

Run with coverage:
```bash
pytest --cov=app --cov-report=html
```

### Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Disclaimer

This software is for educational and research purposes in cybersecurity. Users are responsible for complying with applicable laws and regulations. The authors are not responsible for misuse or illegal deployment of this system.

## Support

- **Issues**: GitHub Issues
- **Documentation**: This README and inline code documentation
- **Community**: Cybersecurity forums and research communities

---

**Built with**: FastAPI, Scikit-learn, TensorFlow, Scapy, SQLAlchemy
