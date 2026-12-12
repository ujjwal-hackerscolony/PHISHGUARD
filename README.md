# PHISHGUARD

### UT CYBERLABS | WEBSITE SECURITY INTELLIGENCE

PHISHGUARD is a Python-based website security
intelligence and assessment laboratory.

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

- Python
- Flask
- Requests
- dnspython
- tldextract
- urllib3
- Rich
- HTML, CSS, JavaScript

## Installation

### Requirements

- Python 3.10 or newer
- pip
- Internet connection

### Setup

Clone the repository:

    git clone YOUR_REPOSITORY_URL
    cd PHISHGUARD

Install dependencies:

    python -m pip install -r requirements.txt

## Run

Start the dashboard:

    python app.py

Open in your browser:

    http://127.0.0.1:5000

## Testing

Run automated tests:

    python -m pytest -q

Compile check:

    python -m compileall -q app.py main.py core dashboard modules tests

## Security Scope

PHISHGUARD is intended for defensive website
security assessment.

Only scan public websites that you own or
have explicit permission to assess.

## Project

Developed under:

**UT CYBERLABS**

Project: PHISHGUARD

Category: Website Security Intelligence

## Disclaimer

PHISHGUARD is an assessment tool, not a guarantee
that a website is completely secure.

Security findings should be independently verified.
