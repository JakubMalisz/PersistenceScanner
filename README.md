# Linux Persistence Scanner

[![Language: Go](https://img.shields.io/badge/Language-Go-00ADD8.svg)](https://go.dev/)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-FCC624.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Vectors](https://img.shields.io/badge/Persistence%20Vectors-5%20Modules-0078D4?style=flat-square)
![Signatures](https://img.shields.io/badge/Detection%20Rules-34%20Signatures-2EA44F?style=flat-square)

## TL;DR

Modular, Go-based Blue Team utility designed to hunt for backdoors, rootkits, and persistence mechanisms across Linux environments. 

Instead of relying on easily bypassed basic string matching, it uses a centralized, dynamic JSON Threat Intelligence feed and a Regular Expression engine. This allows it to effectively catch common attacker obfuscation techniques, such as hidden memory execution, absolute path overrides, and whitespace manipulation.

* **Core Tech:** Go (Golang)
* **Key Advantage:** Plug-and-play architecture allowing seamless integration of new detection modules.

## Overview

The scanner utilizes a decoupled, rule-driven architecture. Detection logic is completely separated from the core scanning engine by fetching external rules from a remote JSON feed (`rules.json`) and enforcing validation using robust regular expressions (Regex). This design ensures that the tool can rapidly adapt to new threats without requiring recompilation of the core engine.

## Architecture & Data Flow

The project is structured around modular Go design patterns, emphasizing a clear Separation of Concerns. The core engine does not hardcode analysis logic; instead, it relies on pluggable modules that implement a universal `Analyzer` interface.

The flowchart below illustrates the data flow within the application, from startup to alert generation:

```mermaid
%%{init: {'flowchart': {'padding': 20}}}%%
graph TD
    A["User CLI:<br/>./pscanner"] -->|Module Selection| B("main.go:<br/>Orchestrator")

    subgraph "Threat Intelligence"
    B -->|1. Fetches rules.json| C["internal/feed"]
    C -->|HTTP Request| D[("Remote GitHub<br/>Repository")]
    D -->|Returns JSON file| C
    C -->|Passes rule structures| B
    end

    B -->|2. Initializes chosen module| E{"Selected Analyzer<br/>(Cron, PAM, etc.)"}

    subgraph "Concurrent Engine (Goroutines & Channels)"
    E -->|3. Passes target paths| F["internal/scanner"]
    F -->|Scans system files| G["Linux Directories<br/>(e.g., /etc/cron.d,<br/>/etc/pam.d)"]
    G -->|Streams data<br/>asynchronously| F
    F -->|Passes 'FileData'<br/>via Go Channel| E
    end

    subgraph "Analysis and Detection"
    E -->|4. Parsing & Regex Match| H{"Match found?"}
    H -->|Yes| I["Generate<br/>core.Alert<br/>structure"]
    H -->|No| J["Skip file"]
    end

    I -->|5. Returns alerts| B
    B -->|6. Displays summary| K["User Screen"]
```

## Core Components

### 1. Central Orchestration & CLI (`main.go`)

* **Interactive Interface**: Provides a clean command-line interface allowing the security analyst to select specific attack vectors for scanning.
* **Module Registry**: Acts as the central hub that registers available `Analyzer` implementations and routes the execution flow based on user input.
* **Process Coordination**: Synchronizes the workflow between fetching the rules, initializing the concurrent directory scanner, and delegating the payload analysis to the selected module.

### 2. Concurrent Directory Scanner (`scanner/`)

* Built using Go routines and channels (`chan core.FileData`).
* Efficiently traverses deep directory structures, streaming file paths and their raw contents asynchronously to minimize memory footprints and execution overhead.

### 3. Threat Intelligence Feed (`internal/feed`)

* **Dynamic Updates**: Fetches the central `rules.json` upon startup, ensuring the scanner is always armed with the latest Threat Intelligence.
* **Decoupled Rules**: Separates rule definitions from the codebase, parsing and mapping them into standardized Go structures for the analysis modules to consume.

### 4. Pattern Matching (Module Level)

* **Regex-Powered Detection**: Analysis modules do not rely on basic substring matching. They evaluate configurations and scripts against pre-compiled regular expressions (`regexp.MatchString`) provided by the JSON feed.
* **Bypass Mitigation**: The combination of data normalization during the parsing phase (e.g., using `strings.Fields`) and robust Regex patterns successfully thwarts obfuscation techniques like multiple spaces, tabs, and absolute binary path overrides (e.g., detecting `/usr/bin/nc` exactly like `nc`).

## Built-in Analysis Modules

The scanner is an open platform designed to easily integrate new attack vectors. The current release comes pre-packaged with baseline analyzers targeting common Linux backdoor locations:

* **Cron Persistence (`cron`)**: Analyzes system crontabs, user spools, and periodic execution directories (`cron.daily`, etc.) for unauthorized background tasks, `@reboot` directives, and environment variable injections (e.g., `LD_PRELOAD`).
* **Pluggable Authentication Modules (`pam`)**: Inspects `/etc/pam.d/` configurations to detect authentication bypass backdoors (e.g., `auth sufficient pam_permit.so`) and malicious external command hooks.
* **Systemd Services (`systemd`)**: Scans service unit files across the system for embedded reverse shells, interactive interpreters, and unauthorized payload executions in directives.
* **MOTD Files (`motd`)**: Monitors dynamic Message of the Day scripts for unauthorized command execution and hidden network activity triggered upon user login.
* **Udev Device Manager (`udev`)**:  Analyzes device rules to detect unauthorized executions triggered by hardware events and environment variable (`ENV`) evasion attempts.

## Design Scope

This tool is a hands-on educational security project created to explore Linux persistence internals by building a lightweight CLI utility in Go.

* **Configuration Analysis:** The scanner performs line-by-line pattern matching directly on configuration files and startup scripts (with basic whitespace normalization and line-continuation handling) to surface clear persistence indicators.
* **Boundaries:** The tool analyzes configuration text only. It does not recursively follow external file paths or inspect compiled binaries.
* **No Offline Mode:** Because the scanner fetches its ruleset from GitHub on startup, it requires an active internet connection and cannot run on network-isolated machines.
* **Targeted Vector Coverage:** The scanner focuses on a selected set of system mechanisms rather than attempting exhaustive coverage of all Linux persistence vectors.
  
## ⚠️ Disclaimer

While current modules effectively detect standard persistence techniques and common obfuscation patterns, they may not cover every advanced obfuscation method.

**Note on False Positives (FPs):** Because the tool relies on regex-based analysis of system configurations, False Positives (FPs) may occasionally occur. Highly customized administrative scripts or legitimate system updates might use structures that overlap with `LOW` and `MEDIUM` severity threat signatures. Analysts are always advised to manually verify the context of flagged alerts.

## Installation & Execution

1. **Clone the Repository**:
   ```bash
   git clone https://github.com/JakubMalisz/PersistenceScanner.git
   cd PersistenceScanner
   ```

2. **Build the Binary**:
   ```bash
   go build -o pscanner main.go
   ```

3. **Execution**:
   The scanner requires administrative privileges to read restricted system files and configuration directories:
   ```bash
   sudo ./pscanner
   ```

## Alert Structure

When a threat is identified, the engine constructs a standardized `core.Alert` structure, regardless of which module triggered it:

* **FilePath**: Absolute path to the compromised configuration file or script.
* **Pattern**: The specific IoC that triggered the match.
* **Description**: Explanation of the threat vector.
* **Severity**: Risk classification (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
* **ExtraInfo**: Module-specific contextual metadata (e.g., Cron schedules, target users).

## Testing & Proof of Concept (PoC)

To verify the detection capabilities of each module against various persistence and evasion vectors, refer to the [TESTING.md](TESTING.md) document.

## Acknowledgments & Sources
The detection scope and signature database were designed based on public infosec research, threat taxonomies, and recognized open-source projects:

* **MITRE ATT&CK® Framework** - threat taxonomy used to define the scanner's detection scope across Linux persistence
  
* **GTFOBins** - patterns for abusing native Unix/Linux binaries.

* **PentestMonkey** - classic interactive shell vectors (Reverse Shell Cheatsheet).

* **PayloadsAllTheThings (SwisskyRepo)** - defense evasion techniques and one-liners.
