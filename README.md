# Shadow AI Detection Tools

This repository contains MDM-deployable scripts for detecting "Shadow AI" (unauthorized or unmanaged AI software, models, and agents) within your organization.

## Features

- **Installed LLM Apps**: Scans common application directories and `PATH` for local LLM runners (Ollama, LM Studio, etc.), frontier AI desktop clients (Claude, ChatGPT), and AI-native IDEs (Cursor, Windsurf).
- **Running AI Agents**: Uses heuristic-based process scanning for active AI agents (Aider, Goose, Cline, etc.) and LLM servers.
- **MCP Server Fingerprinting**: Scans local ports and probes for Model Context Protocol (MCP) server endpoints via JSON-RPC initialization and SSE (Server-Sent Events) detection.
- **IDE Extensions**: Scans VS Code, Cursor, and Windsurf extension directories for AI-related plugins (GitHub Copilot, Continue.dev, Sourcegraph Cody, Amazon Q, Gemini Code Assist, etc.).
- **Filesystem Artifacts**: Detects local LLM model weights (GGUF, safetensors), configuration files, and AI tool state directories.
- **Shell History**: Probes shell history (`.zsh_history`, PowerShell history) for recent usage of AI-related CLI commands.
- **Network Scanning**: Identifies active TCP/UDP connections to known AI service domains (Anthropic, OpenAI, Google Gemini, OpenRouter, etc.).
- **Docker Detection**: Identifies AI-related Docker containers and images.

## Detection Logic

The detection logic is synthesized from several key research projects:
- **AgentSonar**: Heuristics for process-to-domain classification and known agent tracking.
- **MCP-Scanner**: MCP protocol fingerprinting and endpoint probing.
- **openclaw-detect**: MDM-friendly structure and exit-code contracts for automated compliance monitoring.

## Scripts

### 1. `detect-shadow-ai.sh` (macOS / Linux)

A bash script designed for macOS and Linux environments.

- **Exit Codes**:
  - `0`: Clean (No Shadow AI findings).
  - `1`: Findings Detected (Non-compliant).
  - `2`: Script Error.
- **Deployment**: Can be deployed via Jamf, Kandji, Addigy, or any other MDM that supports shell scripts. Should be run as root to scan all user home directories.
- **Configuration**: Tweak collection via environment variables:
  - `SHADOW_AI_REPORT=json`: Output findings in machine-readable JSON format.
  - `SHADOW_AI_NETWORK=false`: Disable port and network connection scanning.
  - `SHADOW_AI_EXT=false`: Disable IDE extension scanning.

### 2. `detect-shadow-ai.ps1` (Windows)

A PowerShell script designed for Windows environments.

- **Exit Codes**: Works similarly to the shell script with `0` for clean and `1` for findings.
- **Deployment**: Designed for Microsoft Intune (Remediations or Compliance) or other Windows MDMs.
- **Configuration**: Uses same environment variables as the bash counterpart.

## Recommended MDM Integration

For optimal monitoring, we recommend:
1. Running the script on a recurring basis (e.g., daily).
2. Routing JSON output to your SIEM via MDM logs.
3. Enabling all modules for comprehensive point-in-time visibility.

---
*Disclaimer: These tools provide point-in-time snapshots and heuristic detection. For real-time monitoring and advanced EDR integration, please consult with your security provider.*
