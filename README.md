[![Python CI](https://github.com/elliottkennedy52-ux/dvwa-auto-scanner/actions/workflows/python-ci.yml/badge.svg)](https://github.com/elliottkennedy52-ux/dvwa-auto-scanner/actions/workflows/python-ci.yml)

# DVWA Automated Lab Security Scanner

A Python CLI wrapper that orchestrates runtime scanning (`nmap`, `nikto`, `sqlmap`) alongside shift-left DevSecOps checks (`trivy` container CVE scanning and `gitleaks` secrets detection) for authorized local security testing and remediation validation against Damn Vulnerable Web Application (DVWA) lab environments.

## Prerequisites
- Python 3.9+
- `nmap`
- `nikto` (or containerized Nikto)
- `sqlmap`
- `trivy` and `gitleaks` (local CLI binaries or containerized via `podman`)

## Usage

### Basic Reconnaissance (Nmap + Nikto)
```bash
python3 scanner.py -t 127.0.0.1 -p 4280
```

### Authenticated Assessment (Including SQLMap)
```bash
python3 scanner.py -t 127.0.0.1 -p 4280 -c "PHPSESSID=your_session_id; security=low" --sqlmap-path ~/.local/bin/sqlmap
```

### Full Runtime + Shift-Left DevSecOps Audit (Trivy + Gitleaks)
```bash
python3 scanner.py -t 127.0.0.1 -p 4280 \
  --image ghcr.io/digininja/dvwa:latest \
  --source-dir /path/to/extracted/dvwa_src
```

## Legal & Authorization Notice
This tool is built strictly for authorized local lab environments and educational security testing. Never run automated scanners against systems without explicit written permission.
