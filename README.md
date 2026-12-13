# PHISHGUARD

### UT CYBERLABS | WEBSITE SECURITY INTELLIGENCE

PHISHGUARD is a Python-based website security intelligence and assessment laboratory designed to inspect publicly accessible websites and provide structured security assessment results.

## Overview

PHISHGUARD combines multiple website security inspection modules with a web-based dashboard to present security intelligence and assessment findings.

## Features

- Public website URL validation
- DNS record inspection
- SSL/TLS certificate inspection
- HTTP security header analysis
- IP intelligence
- Hybrid security risk assessment
- Security assessment dashboard
- Automated test suite

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application |
| Flask | Web framework |
| Requests | HTTP operations |
| dnspython | DNS inspection |
| tldextract | Domain extraction |
| urllib3 | HTTP utilities |
| Rich | Terminal output |
| HTML, CSS, JavaScript | Dashboard interface |
| Pytest | Automated testing |

## Project Structure

```text
PHISHGUARD/
├── app.py
├── main.py
├── requirements.txt
├── README.md
├── core/
├── dashboard/
│   └── api.py
├── modules/
│   ├── dns_inspector.py
│   ├── http_headers.py
│   ├── ip_intel.py
│   ├── risk_engine.py
│   ├── ssl_inspector.py
│   └── url_scanner.py
├── tests/
└── web/
    ├── templates/
    └── static/
```

## Requirements

- Python 3.10 or newer
- pip
- Git
- Internet connection

## Installation

### 1. Clone Repository

```bash
git clone https://github.com/ujjwal-hackerscolony/PHISHGUARD.git

cd PHISHGUARD
```

### 2. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 3. Start PHISHGUARD

```bash
python app.py
```

### 4. Open Dashboard

Open your browser and visit:

```text
http://127.0.0.1:5000
```

## Android Termux Installation

PHISHGUARD can also be set up in an Android Termux environment.

Install the required packages:

```bash
pkg update && pkg upgrade -y
pkg install python git -y
```

Clone the repository:

```bash
git clone https://github.com/ujjwal-hackerscolony/PHISHGUARD.git

cd PHISHGUARD
```

Install Python dependencies:

```bash
python -m pip install -r requirements.txt
```

Start the application:

```bash
python app.py
```

Open the local dashboard:

```text
http://127.0.0.1:5000
```

## Health Check

PHISHGUARD provides a health endpoint:

```text
http://127.0.0.1:5000/health
```

It returns application status information.

## Testing

Run the automated test suite:

```bash
python -m pytest -q
```

Run Python compilation checks:

```bash
python -m compileall -q app.py main.py core dashboard modules tests
```

## Security Scope

PHISHGUARD is intended for defensive website security assessment.

- Assess only websites you own or have explicit permission to test.
- The application is designed to inspect publicly accessible targets.
- Assessment results should be treated as security indicators, not absolute conclusions.

## Limitations

- Security assessments depend on target availability and network conditions.
- Some DNS, SSL/TLS and HTTP inspection results may be incomplete.
- A successful assessment does not guarantee that a website is completely secure.

## Organization

**UT CYBERLABS**

Project: PHISHGUARD

Category: Website Security Intelligence

## Disclaimer

PHISHGUARD is an educational and defensive website security assessment project.

It is not a guarantee of complete website security. All findings should be independently verified.

Use this software responsibly and only within authorized security testing boundaries.
