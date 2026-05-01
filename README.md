## Aegis-Guard-EDR (Guard Sentinel)
Aegis-Guard-EDR is a modular, host-based endpoint detection and response (EDR) agent for Linux. It combines real-time filesystem monitoring, process execution tracking, and YARA-based threat detection with automated response capabilities.
Designed for cybersecurity learning, SOC simulation, and malware analysis environments.

## Core Capabilities
Real-Time File Monitoring
Detects newly created, modified, and renamed files
Handles real-world download behavior such as temporary files (.part) being renamed to final files
Scans files only after they are stable and fully written
Works with browser downloads and general filesystem activity
YARA-Based Detection Engine
Signature-based malware detection using YARA rules
## Scans:
Newly created or downloaded files
Executed binaries
Script-based payloads (Python, Bash, etc.)
Easily extensible with custom or third-party rule sets
Process Execution Monitoring
Tracks live process execution using /proc
## Captures:
Executable path
Full command-line arguments
Detects both direct binary execution and script execution through interpreters
Automated Response (Active Defense)
## Process termination:
Kills malicious processes upon detection
Supports full process group termination, including parent shells and child processes
## File neutralization:
Automatically deletes detected malicious files
Prevents execution of malicious downloads
Context-Aware Detection
Supports detection of script-based attacks, not only binaries
Handles temporary files created during downloads
Improves detection reliability by analyzing execution context
Modular Architecture
## Separation of components:
Detection engine (YARA)
Execution monitoring
File monitoring handler
Response module
Designed for easy extension and modification
Detection Pipeline
## File monitoring:
File created or downloaded
→ File stabilization check
→ YARA scan
→ If malicious:
→ Alert generated
→ File deleted
## Process monitoring:
Process executed
→ Command-line and binary analysis
→ YARA scan
→ If malicious:
→ Alert generated
→ Process group terminated
## Logging
Logs every little detail and activities happening in the system even the non-malicious activities
Helps is event reconstruction during investigations

## Use Cases
Malware detection laboratory environments
SOC and SIEM simulation projects
Endpoint monitoring demonstrations
YARA rule development and validation
Academic cybersecurity projects

## Requirements
Python 3.10 or higher
Linux operating system (tested on Kali, Parrot, Ubuntu)
YARA installed

## Installation
pip install -r requirements.txt

## Usage
python agent.py

## YARA Rule Integration
Aegis-Guard-EDR is rule-driven and highly flexible.
You can:

Add custom .yar or .yara rule files
Integrate public YARA repositories
Expand detection capabilities without modifying the core system

## Limitations:
Uses polling (/proc) for process monitoring instead of kernel-level hooks
Detection latency depends on system load and scan interval
Signature-based detection (no behavioral or machine learning analysis)
Immediate response actions may require tuning in production environments