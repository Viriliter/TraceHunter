# Trace Hunter - A Ransomware Detection Tool

Trace Hunter is a real-time ransomware detection and monitoring system that uses Event Tracing for Windows (ETW) to 
detect suspicious file system operations, process activities, registry modifications, and network behaviors indicative 
of ransomware attacks.

## Features

* **Real-time Monitoring**: File system, process, registry, network, and I/O monitoring
* **Advanced Detection Engine**: Rule-based detection with scoring system
* **Process Whitelisting**: Hash-based and signature verification for trusted processes
* **Automated Response**: Configurable actions (alert, isolate, terminate, quarantine)
* **Web Dashboard**: Real-time Angular frontend with live monitoring and alerts
* **Event Architecture**: Asynchronous event-driven system with Redis

## Requirements

* **Python**: 3.10 and above
* **Node.js**: 14.x or higher (for frontend)
* **Redis**: 5.0 or higher (message broker)
* **Operating System**: Windows
* **Administrator Privileges**: Required for ETW provider access

## Dependencies

### Backend (Python)
* Flask - Web framework
* Flask-SocketIO - WebSocket support
* Redis - Message broker
* Watchdog - File system monitoring
* psutil - System monitoring
* pywintrace - ETW (Event Tracing for Windows) support
* PyYAML - Configuration management

### Frontend (Angular)
* Angular 20.x
* Socket.io-client - Real-time communication
* Chart.js - Data visualization
* Angular Material - UI components

### Testing
* pytest - Testing framework
* pytest-cov - Coverage reporting
* pytest-html - HTML test reports
* pytest-xdist - Parallel test execution

## Installation

### 1. Clone the Repository
```bash
git clone https://github.com/Viriliter/RansomwareDetector.git
cd RansomwareDetector
```

### 2. Set Up Python Environment

#### Option A: Automated Installation (Recommended)
```cmd
scripts\install_all.bat
```
This will:
- Install Python dependencies
- Install Node.js dependencies for frontend
- Set up Redis (instructions provided)

#### Option B: Manual Installation

**Install Python dependencies:**
```cmd
pip install -r requirements.txt
```

**Install frontend dependencies:**
```cmd
cd frontend
npm install
cd ..
```

### 3. Set Up Redis

Redis is required as a message broker for the application.

**Option 1: Using Docker**
```cmd
docker run -d -p 6379:6379 redis
```

**Option 2: Using WSL**
```cmd
wsl redis-server
```

**Option 3: Windows Native**
Download and install Redis for Windows from [Microsoft Archive](https://github.com/microsoftarchive/redis/releases) or use [Memurai](https://www.memurai.com/).

### 4. Configure the Application

Edit `config.yaml` to customize:
- Network ports (backend: 4100, frontend: 4200, redis: 6379)
- Logging levels and output
- Enable/disable specific monitors
- Detection rules and thresholds

**Example configuration:**
```yaml
network:
  backend:
    host: 0.0.0.0
    port: 4100
  redis:
    host: localhost
    port: 6379
  frontend:
    host: localhost
    port: 4200

tasks:
  FilesystemMonitor:
    enabled: true
    priority: high
  ProcessMonitor:
    enabled: true
    priority: high
```

## Running the Application

### Option 1: Start All Servers (Recommended)
```cmd
scripts\start_servers.bat
```
This will:
- Check if Redis is running
- Start the backend server (Flask)
- Start the frontend server (Angular)

### Option 2: Start Backend Only
```cmd
python run.py
```

**With Administrator Privileges (Required for ETW):**
```cmd
.venv\Scripts\activate
python run.py
```

Or right-click Command Prompt → "Run as Administrator":
```cmd
python run.py
```

### Option 3: Start Frontend Only
```cmd
cd frontend
npm start
```

### Accessing the Application

1. **Backend API**: http://localhost:4100
2. **Frontend Dashboard**: http://localhost:4200
3. **Alternative**: https://127.0.0.1:5000 (if using default SSL)

**Note**: If using HTTPS with self-signed certificate:
- Click **Advanced** in your browser
- Click **Proceed to 127.0.0.1 (unsafe)**

## Testing

The project includes comprehensive unit and integration tests with coverage reporting.

### Run All Tests
```cmd
tools\testing\run_tests.bat
```
This will:
- Execute all unit and integration tests
- Generate coverage reports (HTML, XML, Terminal)
- Create JUnit XML reports for CI/CD
- Open coverage report in browser

### Run Specific Test Suites

**Unit Tests Only:**
```cmd
pytest tests/unit
```

**Integration Tests Only:**
```cmd
pytest tests/integration
```

**Run Tests by Category:**
```cmd
pytest -m core          # Core functionality tests
pytest -m monitor       # Monitor module tests
pytest -m controller    # Controller tests
pytest -m smoke         # Quick smoke tests
```

**Run Tests in Parallel (Faster):**
```cmd
pytest -n auto
```

### Test Coverage

View coverage reports:
- **HTML Report**: `reports/coverage/html/index.html`
- **Terminal**: Displayed after test execution
- **XML Report**: `reports/coverage/coverage.xml` (for CI/CD)

### Test Structure
```
tests/
├── unit/              # Unit tests
│   ├── core/         # Core module tests
│   ├── controller/   # Controller tests
│   ├── monitors/     # Monitor tests
│   └── utils/        # Utility tests
└── integration/       # Integration tests
```

For detailed testing information, see [TESTING_GUIDE.md](TESTING_GUIDE.md)

## Project Structure

```
RansomwareDetector/
├── backend/           # Python backend
│   ├── controller/   # Business logic controllers
│   ├── core/         # Core system components
│   ├── executor/     # Automated response actions
│   ├── monitors/     # System monitors (ETW, filesystem, etc.)
│   └── utils/        # Utilities and helpers
├── frontend/         # Angular frontend
│   └── src/         # Frontend source code
├── configs/          # Configuration files
├── scripts/          # Installation and startup scripts
├── tests/           # Test suite
├── logs/            # Application logs
├── quarantine/      # Quarantined files
├── reports/         # Test and coverage reports
└── config.yaml      # Main configuration file
```

## Configuration Files

- **config.yaml**: Main application configuration
- **pytest.ini**: Test framework configuration
- **frontend/proxy.conf.json**: Frontend proxy settings

## Documentation

- [docs/OVERVIEW.md](docs/OVERVIEW.md) - System overview

## Troubleshooting

### Redis Connection Issues
```cmd
# Check if Redis is running
netstat -an | findstr ":6379"

# If not running, start Redis
docker run -d -p 6379:6379 redis
```

### Permission Errors
- Run Command Prompt as Administrator for ETW access
- Ensure Python has necessary permissions

### Port Conflicts
- Check if ports 4100, 4200, or 6379 are in use
- Modify ports in `config.yaml` if needed

### Import Errors
```cmd
# Reinstall dependencies
pip install -r requirements.txt --force-reinstall
```

## Development

### Running in Development Mode

**Backend with auto-reload:**
```cmd
set FLASK_ENV=development
python run.py
```

**Frontend with auto-reload:**
```cmd
cd frontend
npm run watch
```

### Running Tests During Development
```cmd
pytest --lf           # Run last failed tests
pytest --ff           # Run failures first
pytest -k test_name   # Run specific test
pytest -v -s          # Verbose with print statements
```

## Contributing

N/A

## License

See [LICENSE](LICENSE) file for details.

## Security

This tool is designed for security research and system monitoring. Use responsibly and in accordance with applicable laws and regulations.

## Support

For issues, questions, or contributions, please open an issue on GitHub.

## Screenshots
