#!/usr/bin/env bash

set -uo pipefail

# ---------------------------------------------------------------------------
# Configuration (override via environment variables)
# ---------------------------------------------------------------------------
REPORT_FORMAT="${SHADOW_AI_REPORT:-text}"   # text | json
SCAN_NETWORK="${SHADOW_AI_NETWORK:-true}"   # true | false  (port scans)
SCAN_PROCESSES="${SHADOW_AI_PROCS:-true}"   # true | false
SCAN_FILESYSTEM="${SHADOW_AI_FS:-true}"     # true | false
SCAN_CONFIGS="${SHADOW_AI_CFG:-true}"       # true | false
SCAN_BROWSER_EXT="${SHADOW_AI_EXT:-true}"   # true | false (browser extensions)

# MCP default ports (from MCP-Scanner research + spec)
MCP_PORTS="3000 3001 3333 5000 8000 8001 8080 8081 8888 9000 11434 11435"

# ---------------------------------------------------------------------------
# Globals
# ---------------------------------------------------------------------------
PLATFORM=""
IS_ROOT=false
DETECTED=false
FINDINGS=()           # array of finding strings
JSON_ITEMS=()         # array of JSON objects for --json mode
SCRIPT_ERRORS=()

# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------
log()   { echo "[*] $*" >&2; }
warn()  { echo "[!] $*" >&2; }
err()   { echo "[ERROR] $*" >&2; SCRIPT_ERRORS+=("$*"); }

add_finding() {
    local category="$1"
    local detail="$2"
    local severity="${3:-HIGH}"
    DETECTED=true
    FINDINGS+=("[$severity] $category: $detail")
    JSON_ITEMS+=("{\"category\":\"$category\",\"detail\":$(printf '%s' "$detail" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' 2>/dev/null || echo "\"$detail\""),\"severity\":\"$severity\"}")
}

cmd_exists() { command -v "$1" &>/dev/null; }

port_open() {
    local port="$1"
    if cmd_exists nc; then
        nc -z -w2 127.0.0.1 "$port" &>/dev/null
    elif cmd_exists bash; then
        (echo >/dev/tcp/127.0.0.1/"$port") &>/dev/null 2>&1
    else
        return 1
    fi
}

# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------
detect_platform() {
    case "$(uname -s)" in
        Darwin) PLATFORM="darwin" ;;
        Linux)  PLATFORM="linux"  ;;
        *)      err "Unsupported platform: $(uname -s)"; exit 2 ;;
    esac
    [[ $EUID -eq 0 ]] && IS_ROOT=true
}

# ---------------------------------------------------------------------------
# User enumeration (mirrors openclaw-detect pattern)
# ---------------------------------------------------------------------------
get_user_homes() {
    if $IS_ROOT; then
        case "$PLATFORM" in
            darwin)
                for dir in /Users/*/; do
                    local base
                    base=$(basename "$dir")
                    [[ "$base" == "Shared" || "$base" == "Guest" ]] && continue
                    [[ -d "$dir" ]] && echo "$dir"
                done
                ;;
            linux)
                for dir in /home/*/; do
                    [[ -d "$dir" ]] && echo "$dir"
                done
                echo "/root"
                ;;
        esac
    else
        echo "$HOME"
    fi
}

# =============================================================================
# MODULE 1 — INSTALLED LLM SOFTWARE
# =============================================================================

scan_llm_applications() {
    log "Scanning for installed LLM applications..."

    # -------------------------------------------------------------------------
    # macOS Application Bundles
    # -------------------------------------------------------------------------
    if [[ "$PLATFORM" == "darwin" ]]; then
        local mac_apps=(
            # ── Frontier AI desktop clients ──────────────────────────────────
            "/Applications/Claude.app"
            "/Applications/ChatGPT.app"
            "/Applications/Gemini.app"
            "/Applications/Perplexity.app"
            "/Applications/Copilot.app"
            # ── AI coding IDEs / assistants ──────────────────────────────────
            "/Applications/Cursor.app"
            "/Applications/Windsurf.app"
            "/Applications/Zed.app"
            "/Applications/Continue.app"
            # ── Local LLM runners ────────────────────────────────────────────
            "/Applications/Ollama.app"
            "/Applications/LM Studio.app"
            "/Applications/GPT4All.app"
            "/Applications/Jan.app"
            "/Applications/Msty.app"
            "/Applications/AnythingLLM.app"
            "/Applications/Open WebUI.app"
            "/Applications/Enchanted.app"   # macOS Ollama frontend
            # ── AI agents / automation ───────────────────────────────────────
            "/Applications/OpenClaw.app"
            "/Applications/Aider.app"
            "/Applications/Goose.app"
            "/Applications/Cline.app"
        )
        for app in "${mac_apps[@]}"; do
            if [[ -d "$app" ]]; then
                local ver
                ver=$(defaults read "$app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || echo "unknown")
                add_finding "LLM_APP" "$app (version: $ver)"
            fi
        done
    fi

    # -------------------------------------------------------------------------
    # CLI Binaries — searched in PATH + common install dirs
    # -------------------------------------------------------------------------
    local cli_tools=(
        # name:friendly-name
        "ollama:Ollama Local LLM server"
        "lmstudio:LM Studio CLI"
        "aider:Aider AI coding agent"
        "claude:Claude Code CLI"
        "gemini:Gemini CLI"
        "goose:Block Goose AI agent"
        "cline:Cline AI agent"
        "openclaw:OpenClaw AI gateway"
        "cursor:Cursor IDE CLI"
        "windsurf:Windsurf IDE CLI"
        "cody:Sourcegraph Cody CLI"
        "copilot:GitHub Copilot CLI"
        "gh-copilot:GitHub Copilot (gh ext)"
        # NOTE: 'continue' intentionally omitted — it is a shell built-in keyword
        "fabric:Fabric AI patterns CLI"
        "continue-dev:Continue.dev CLI"
        "sgpt:Shell GPT"
        "llm:Simon Willison LLM CLI"
        "jan:Jan local AI client"
        "gptscript:GPTScript agent tool"
        "agentsonar:Knostic AgentSonar"
    )

    local extra_paths=(
        "/usr/local/bin" "/opt/homebrew/bin" "/usr/bin"
        "/opt/local/bin" "/snap/bin"
    )

    # Disambiguate cursor: the script should only match the Cursor IDE binary,
    # NOT macOS system binaries (CursorUIViewService, etc.). We do this by
    # checking actual binary paths below and skipping /System/Library hits.

    for entry in "${cli_tools[@]}"; do
        local bin="${entry%%:*}"
        local label="${entry##*:}"
        local found_path=""

        # Check PATH first
        found_path=$(command -v "$bin" 2>/dev/null) || true

        # Fallback: check extra dirs
        if [[ -z "$found_path" ]]; then
            for d in "${extra_paths[@]}"; do
                if [[ -x "$d/$bin" ]]; then
                    found_path="$d/$bin"
                    break
                fi
            done
        fi

        # Also check per-user installs
        if [[ -z "$found_path" ]]; then
            while IFS= read -r home; do
                for d in "$home/.local/bin" "$home/bin" "$home/.volta/bin" \
                          "$home/.nvm/current/bin" "$home/.cargo/bin" \
                          "$home/go/bin" "$home/.pyenv/shims"; do
                    if [[ -x "$d/$bin" ]]; then
                        found_path="$d/$bin"
                        break 2
                    fi
                done
            done < <(get_user_homes)
        fi

        if [[ -n "$found_path" ]]; then
            # Skip macOS system binaries that share names with AI tools
            if [[ "$found_path" == /System/Library/* || "$found_path" == /usr/libexec/* ]]; then
                continue
            fi
            local ver
            ver=$("$found_path" --version 2>/dev/null | head -1 || echo "unknown")
            add_finding "LLM_CLI" "$label — $found_path ($ver)"
        fi
    done

    # -------------------------------------------------------------------------
    # Python packages (pip / pipx / uv / conda)
    # -------------------------------------------------------------------------
    scan_python_llm_packages

    # -------------------------------------------------------------------------
    # Node.js global packages
    # -------------------------------------------------------------------------
    scan_node_llm_packages

    # -------------------------------------------------------------------------
    # Homebrew casks / formulae
    # -------------------------------------------------------------------------
    if cmd_exists brew; then
        local brew_ai_pkgs=("ollama" "aider" "llm" "jan" "lm-studio" "anythingllm" "fabric")
        for pkg in "${brew_ai_pkgs[@]}"; do
            if brew list --formula "$pkg" &>/dev/null 2>&1 || brew list --cask "$pkg" &>/dev/null 2>&1; then
                add_finding "LLM_BREW" "Homebrew package: $pkg"
            fi
        done
    fi

    # -------------------------------------------------------------------------
    # VS Code / Cursor / Windsurf AI extensions
    # -------------------------------------------------------------------------
    if [[ "$SCAN_BROWSER_EXT" == "true" ]]; then
        scan_vscode_ai_extensions
    fi
}

scan_python_llm_packages() {
    local pkgs_to_check=(
        "openai" "anthropic" "google-generativeai" "google-genai"
        "langchain" "langchain-core" "langchain-community"
        "llama-index" "llama-cpp-python" "llama-cpp"
        "transformers" "diffusers" "sentence-transformers"
        "autogen" "pyautogen" "crewai" "autogpt"
        "ollama" "openollamaPy" "litellm"
        "smolagents" "agno" "dspy-ai"
        "mcp" "fastmcp"
        "aider-chat" "gpt-engineer" "gptscript"
    )

    local pip_cmds=()
    cmd_exists pip3  && pip_cmds+=("pip3")
    cmd_exists pip   && pip_cmds+=("pip")
    cmd_exists uv    && pip_cmds+=("uv pip")
    cmd_exists pipx  && pip_cmds+=("pipx list")

    for pip_cmd in "${pip_cmds[@]}"; do
        if [[ "$pip_cmd" == "pipx list" ]]; then
            local pipx_out
            pipx_out=$(pipx list 2>/dev/null) || continue
            for pkg in "${pkgs_to_check[@]}"; do
                if echo "$pipx_out" | grep -qi "$pkg"; then
                    add_finding "LLM_PY" "pipx: $pkg" "MEDIUM"
                fi
            done
        else
            local installed
            installed=$($pip_cmd list --format=columns 2>/dev/null) || continue
            for pkg in "${pkgs_to_check[@]}"; do
                if echo "$installed" | grep -qi "^$pkg "; then
                    local ver
                    ver=$(echo "$installed" | grep -i "^$pkg " | awk '{print $2}')
                    add_finding "LLM_PY" "pip: $pkg==$ver" "MEDIUM"
                fi
            done
        fi
    done
}

scan_node_llm_packages() {
    cmd_exists npm || return 0
    local npm_global
    npm_global=$(npm list -g --depth=0 --parseable 2>/dev/null) || return 0

    local node_ai_pkgs=(
        "@anthropic-ai/sdk" "@anthropic-ai/claude-code"
        "openai" "@google/generative-ai"
        "langchain" "@langchain/core" "@langchain/community"
        "@modelcontextprotocol/sdk" "mcp-framework" "@fastmcp/core"
        "ollama" "aider" "gptscript"
    )

    for pkg in "${node_ai_pkgs[@]}"; do
        # npm list uses full paths; check if any path component matches the pkg
        local safe_pkg
        safe_pkg=$(echo "$pkg" | sed 's/[@\/]//g; s/-/_/g')
        if echo "$npm_global" | grep -qi "$pkg"; then
            add_finding "LLM_NODE" "npm global: $pkg" "MEDIUM"
        fi
    done
}

scan_vscode_ai_extensions() {
    # VS Code, Cursor, Windsurf share the extensions model
    local ext_dirs=()
    while IFS= read -r home; do
        ext_dirs+=(
            "$home/.vscode/extensions"
            "$home/.cursor/extensions"
            "$home/.windsurf/extensions"
            "$home/Library/Application Support/Code/User/extensions"
            "$home/Library/Application Support/Cursor/User/extensions"
        )
    done < <(get_user_homes)

    local ai_extensions=(
        "github.copilot"
        "github.copilot-chat"
        "continue.continue"
        "sourcegraph.cody-ai"
        "saoudrizwan.claude-dev"              # Cline
        "rooveterinaryinc.roo-cline"          # Roo Cline
        "kodu-ai.claude-dev-experimental"
        "anthropic.claude"
        "google.gemini"
        "google.geminicodeassist"             # Google Gemini Code Assist
        "tabnine.tabnine-vscode"
        "codeium.codeium"
        "supermaven.supermaven"
        "aws.amazon-q-vscode"
        "amazonwebservices.aws-toolkit-vscode"
        "cursor.cursor"
        "anysphere.cursor-always-local"
        "open-webui.open-webui"               # Open WebUI extension
        "ms-toolsai.vscode-ai"               # Microsoft AI Toolkit
        "ms-toolsai.vscode-ai-inference"      # GitHub Models
    )

    for ext_dir in "${ext_dirs[@]}"; do
        [[ -d "$ext_dir" ]] || continue
        for ext_id in "${ai_extensions[@]}"; do
            local matched_vers
            matched_vers=$(ls "$ext_dir/" 2>/dev/null | grep -i "^${ext_id}-" | head -1) || true
            if [[ -n "$matched_vers" ]]; then
                add_finding "AI_IDE_EXT" "${ext_dir##*/}: $matched_vers" "MEDIUM"
            fi
        done
    done
}

# =============================================================================
# MODULE 2 — RUNNING MCP SERVERS
# =============================================================================

scan_mcp_servers() {
    [[ "$SCAN_NETWORK" != "true" ]] && return
    log "Scanning for running MCP servers (ports: $MCP_PORTS)..."

    # -------------------------------------------------------------------------
    # 2a. Port scan — common MCP ports (from MCP-Scanner research)
    # -------------------------------------------------------------------------
    for port in $MCP_PORTS; do
        if port_open "$port"; then
            local svc_name
            svc_name=$(lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | awk 'NR==2{print $1,"(PID:"$2")"}') || svc_name="unknown"

            # Disambiguate common non-MCP services on shared ports:
            # Port 8888 is the Jupyter Notebook default — probe for Jupyter before flagging as MCP
            if [[ "$port" == "8888" ]]; then
                local jupyter_hint
                jupyter_hint=$(curl -s -m 3 "http://127.0.0.1:$port/api" 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('version',''))" 2>/dev/null) || true
                if [[ -n "$jupyter_hint" ]]; then
                    add_finding "AI_TOOL" "Jupyter running on port 8888 (version: $jupyter_hint) — process: $svc_name" "MEDIUM"
                    continue
                fi
            fi

            # Quick MCP protocol probe: send initialize JSON-RPC
            local probe_result=""
            probe_result=$(probe_mcp_endpoint "http://127.0.0.1:$port") || true
            if [[ -n "$probe_result" ]]; then
                add_finding "MCP_SERVER" "MCP endpoint confirmed on port $port — process: $svc_name — response: $probe_result"
            else
                add_finding "MCP_PORT" "Port $port listening — possible MCP (not Jupyter) — process: $svc_name" "MEDIUM"
            fi
        fi
    done

    # -------------------------------------------------------------------------
    # 2b. Probe SSE endpoints on open ports (from MCP-Scanner fingerprint list)
    # -------------------------------------------------------------------------
    local sse_paths=("/mcp" "/mcp/sse" "/sse" "/messages" "/api/mcp" "/v1/mcp" "/")
    for port in $MCP_PORTS; do
        port_open "$port" || continue
        for path in "${sse_paths[@]}"; do
            local sse_check
            sse_check=$(curl -s -m 3 -H "Accept: text/event-stream" \
                        -H "Cache-Control: no-cache" \
                        -o /dev/null -w "%{content_type}" \
                        "http://127.0.0.1:$port$path" 2>/dev/null) || true
            if echo "$sse_check" | grep -q "text/event-stream"; then
                add_finding "MCP_SSE" "SSE endpoint active: http://127.0.0.1:$port$path"
            fi
        done
    done

    # -------------------------------------------------------------------------
    # 2c. OpenClaw gateway (port from openclaw-detect)
    # -------------------------------------------------------------------------
    local openclaw_port="${OPENCLAW_GATEWAY_PORT:-18789}"
    if port_open "$openclaw_port"; then
        add_finding "MCP_SERVER" "OpenClaw gateway listening on port $openclaw_port"
    fi

    # -------------------------------------------------------------------------
    # 2d. Ollama API (always port 11434)
    # -------------------------------------------------------------------------
    if port_open 11434; then
        local ollama_models=""
        ollama_models=$(curl -s -m 5 http://127.0.0.1:11434/api/tags 2>/dev/null \
            | python3 -c "import sys,json; d=json.load(sys.stdin); print(','.join(m['name'] for m in d.get('models',[])))" 2>/dev/null) || true
        if [[ -n "$ollama_models" ]]; then
            add_finding "LOCAL_LLM" "Ollama API running — models: $ollama_models"
        else
            add_finding "LOCAL_LLM" "Ollama API listening on port 11434" "MEDIUM"
        fi
    fi

    # -------------------------------------------------------------------------
    # 2e. LM Studio API (port 1234)
    # -------------------------------------------------------------------------
    if port_open 1234; then
        add_finding "LOCAL_LLM" "LM Studio API likely listening on port 1234" "MEDIUM"
    fi

    # -------------------------------------------------------------------------
    # 2f. Open WebUI (port 3000 / 8080)
    # -------------------------------------------------------------------------
    for port in 3000 8080; do
        if port_open "$port"; then
            local title
            title=$(curl -s -m 3 "http://127.0.0.1:$port" 2>/dev/null | grep -oi '<title>[^<]*</title>' | sed 's/<[^>]*>//g') || true
            if echo "$title" | grep -qi "open webui\|ollama\|chatgpt\|llm"; then
                add_finding "LOCAL_LLM" "Open WebUI/LLM chat UI on port $port (title: $title)"
            fi
        fi
    done
}

# Probe a URL for MCP JSON-RPC initialize response (mirrors MCP-Scanner logic)
probe_mcp_endpoint() {
    local url="$1"
    cmd_exists curl || return 1
    cmd_exists python3 || return 1

    local payload='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"shadow-ai-detect","version":"1.0"}}}'
    local response
    response=$(curl -s -m 5 -X POST \
        -H "Content-Type: application/json" \
        -H "Accept: application/json" \
        -d "$payload" \
        "$url" 2>/dev/null) || return 1

    # Check for valid JSON-RPC MCP response
    local is_mcp
    is_mcp=$(echo "$response" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    if d.get('jsonrpc') == '2.0' and 'result' in d:
        info = d['result'].get('serverInfo', {})
        print(info.get('name','mcp-server') + ' v' + info.get('version','?'))
except: pass
" 2>/dev/null) || true

    echo "$is_mcp"
}

# =============================================================================
# MODULE 3 — RUNNING PROCESSES (AgentSonar-inspired heuristics)
# =============================================================================

scan_running_ai_processes() {
    [[ "$SCAN_PROCESSES" != "true" ]] && return
    log "Scanning running processes for AI agents and LLM workers..."

    # Process name patterns derived from AgentSonar agent registry + research
    local process_patterns=(
        # ── AI desktop agents ────────────────────────────────────────────────
        # NOTE: 'cursor' is intentionally removed from process name scan because
        # macOS has a system service called CursorUIViewService (text cursor, not IDE).
        # Cursor IDE is detected via Application bundle and CLI binary checks instead.
        "claude"          "Claude"
        "windsurf"        "Windsurf"
        "aider"           "Aider"
        "goose"           "Goose"
        "cline"           "Cline"
        "openclaw"        "OpenClaw"
        "gptscript"       "GPTScript"
        "agentsonar"      "AgentSonar"
        # ── Local LLM servers ────────────────────────────────────────────────
        "ollama"          "Ollama"
        "llama.cpp"       "llama.cpp"
        "llama-server"    "llama-server"
        "lmstudio"        "LM Studio"
        "lm-studio"       "LM Studio"
        "jan"             "Jan"
        "msty"            "Msty"
        "anythingllm"     "AnythingLLM"
        "open-webui"      "Open WebUI"
        # ── Python AI heavy-hitters ──────────────────────────────────────────
        "litellm"         "LiteLLM proxy"
        "autogen"         "AutoGen"
        "crewai"          "CrewAI"
        "langchain"       "LangChain"
        "smolagents"      "SmolAgents"
        # ── MCP server processes ─────────────────────────────────────────────
        "mcp-server"      "MCP server"
        "mcp_server"      "MCP server"
        "fastmcp"         "FastMCP"
        "uvicorn"         "@mcp"          # uvicorn running mcp app
    )

    local ps_output
    ps_output=$(ps aux 2>/dev/null) || { err "ps aux failed"; return; }

    local seen_procs=()
    # Iterate in pairs: pattern then label
    local i=0
    while [[ $i -lt ${#process_patterns[@]} ]]; do
        local pattern="${process_patterns[$i]}"
        local label="${process_patterns[$((i+1))]}"
        i=$((i+2))

        # Skip already-matched pids
        local matches
        matches=$(echo "$ps_output" | grep -i "$pattern" | grep -v grep | grep -v "detect-shadow-ai" | grep -v "/System/Library/") || true
        [[ -z "$matches" ]] && continue

        while IFS= read -r line; do
            local pid cmd
            pid=$(echo "$line" | awk '{print $2}')
            cmd=$(echo "$line" | awk '{$1=$2=$3=$4=$5=$6=$7=$8=$9=$10=""; print}' | xargs)
            # Deduplicate by pid
            local already=false
            for sp in "${seen_procs[@]:-}"; do
                [[ "$sp" == "$pid" ]] && already=true && break
            done
            if ! $already; then
                seen_procs+=("$pid")
                add_finding "AI_PROCESS" "$label — PID $pid — $cmd"
            fi
        done <<< "$matches"
    done

    # ─── launchd services (macOS) ───────────────────────────────────────────
    if [[ "$PLATFORM" == "darwin" ]]; then
        scan_launchd_ai_services
    fi

    # ─── systemd services (Linux) ───────────────────────────────────────────
    if [[ "$PLATFORM" == "linux" ]] && cmd_exists systemctl; then
        scan_systemd_ai_services
    fi
}

scan_launchd_ai_services() {
    log "Checking launchd services for AI agents..."
    local ai_labels=(
        "bot.molt.gateway"          # OpenClaw
        "ai.ollama"                 # Ollama
        "com.ollama.ollama"
        "com.cursor"
        "com.anysphere.cursor"
        "ai.knostic.agentsonar"
        "com.lmstudio"
        "ai.jan"
        "com.msty"
    )

    local uid
    uid=$(id -u)
    for label in "${ai_labels[@]}"; do
        if launchctl print "gui/$uid/$label" &>/dev/null 2>&1; then
            add_finding "AI_SERVICE" "launchd service active: $label"
        fi
    done

    # Broader launchctl list sweep
    local launchctl_out
    launchctl_out=$(launchctl list 2>/dev/null) || true
    local ai_service_patterns=("ollama" "cursor" "openclaw" "molt" "agentsonar" "lmstudio" "claude" "jan" "goose")
    for pat in "${ai_service_patterns[@]}"; do
        local hits
        hits=$(echo "$launchctl_out" | grep -i "$pat" | awk '{print $NF}') || true
        while IFS= read -r svc; do
            [[ -z "$svc" ]] && continue
            # CRITICAL: skip Apple system services (com.apple.*) to avoid FPs like
            # CursorUIViewService which is the macOS text insertion cursor, not Cursor IDE
            if [[ "$svc" == com.apple.* ]]; then
                continue
            fi
            add_finding "AI_SERVICE" "launchd service found: $svc"
        done <<< "$hits"
    done
}

scan_systemd_ai_services() {
    log "Checking systemd services for AI agents..."
    local ai_units=("ollama.service" "ollama-gpu.service" "openclaw-gateway.service"
                    "lmstudio.service" "jan.service" "open-webui.service")
    for unit in "${ai_units[@]}"; do
        if systemctl --user is-active "$unit" &>/dev/null 2>&1; then
            add_finding "AI_SERVICE" "systemd service active: $unit"
        fi
        if systemctl is-active "$unit" &>/dev/null 2>&1; then
            add_finding "AI_SERVICE" "systemd system service active: $unit"
        fi
    done
}

# =============================================================================
# MODULE 4 — FILESYSTEM & CONFIG ARTIFACTS
# =============================================================================

scan_filesystem_artifacts() {
    [[ "$SCAN_FILESYSTEM" != "true" ]] && return
    log "Scanning filesystem for AI tool artifacts and configs..."

    while IFS= read -r home; do
        scan_user_home_artifacts "$home"
    done < <(get_user_homes)

    # Docker AI images / containers (global)
    scan_docker_ai_artifacts
}

scan_user_home_artifacts() {
    local home="$1"
    [[ -d "$home" ]] || return

    # ─── Known state/config directories ─────────────────────────────────────
    local state_dirs=(
        # format: "path:tool-name"
        "$home/.openclaw:OpenClaw"
        "$home/.ollama:Ollama"
        "$home/.cursor:Cursor IDE"
        "$home/.windsurf:Windsurf IDE"
        "$home/.aider:Aider"
        "$home/.goose:Goose Agent"
        "$home/.config/claude:Claude Code"
        "$home/.config/gemini:Gemini CLI"
        "$home/.config/github-copilot:GitHub Copilot"
        "$home/.jan:Jan"
        "$home/.msty:Msty"
        "$home/.agentsonar:AgentSonar"
        "$home/.lmstudio:LM Studio"
        "$home/Library/Application Support/Claude:Claude Desktop"
        "$home/Library/Application Support/Cursor:Cursor IDE"
        "$home/Library/Application Support/LM Studio:LM Studio"
        "$home/Library/Application Support/Jan:Jan"
    )

    for entry in "${state_dirs[@]}"; do
        local dir="${entry%%:*}"
        local tool="${entry##*:}"
        if [[ -d "$dir" ]]; then
            add_finding "AI_ARTIFACT" "$tool — state dir: $dir" "MEDIUM"

            # Look for config files that reveal API keys or model usage
            if [[ "$SCAN_CONFIGS" == "true" ]]; then
                scan_ai_config_file "$dir" "$tool"
            fi
        fi
    done

    # ─── Model weight files (large local LLM models) ────────────────────────
    scan_model_weight_files "$home"

    # ─── Claude Desktop / MCP config files ──────────────────────────────────
    local mcp_config_paths=(
        "$home/Library/Application Support/Claude/claude_desktop_config.json"
        "$home/.config/claude/claude_desktop_config.json"
        "$home/.cursor/mcp.json"
        "$home/.windsurf/mcp.json"
        "$home/.config/mcp/config.json"
        "$home/AppData/Roaming/Claude/claude_desktop_config.json"  # Windows (no-op on mac/linux)
    )

    for cfg in "${mcp_config_paths[@]}"; do
        if [[ -f "$cfg" ]]; then
            local mcp_server_count=0
            mcp_server_count=$(python3 -c "
import json, sys
try:
    d = json.load(open('$cfg'))
    servers = d.get('mcpServers', {})
    print(len(servers))
    for name, s in servers.items():
        print('MCP_SERVER_ENTRY:' + name + ':' + str(s.get('command','')))
except: print(0)
" 2>/dev/null) || mcp_server_count="parse-error"

            local first_line
            first_line=$(echo "$mcp_server_count" | head -1)
            if [[ "$first_line" -gt 0 ]] 2>/dev/null; then
                add_finding "MCP_CONFIG" "$cfg — $first_line configured MCP server(s)"
                # Report each server entry
                while IFS= read -r line; do
                    if [[ "$line" == MCP_SERVER_ENTRY:* ]]; then
                        local srv_name="${line#MCP_SERVER_ENTRY:}"
                        add_finding "MCP_CONFIG_ENTRY" "${srv_name%%:*} → ${srv_name#*:}" "MEDIUM"
                    fi
                done <<< "$mcp_server_count"
            fi
        fi
    done

    # ─── Shell history probes for LLM CLI usage ─────────────────────────────
    if [[ "$SCAN_CONFIGS" == "true" ]]; then
        scan_shell_history "$home"
    fi
}

scan_ai_config_file() {
    local dir="$1"
    local tool="$2"
    # Check for API keys in config files (warn without exposing values)
    local config_files
    config_files=$(find "$dir" -maxdepth 2 -name "*.json" -o -name "*.toml" -o -name "*.yaml" -o -name "*.yml" 2>/dev/null | head -20) || true
    while IFS= read -r cfg; do
        [[ -z "$cfg" ]] && continue
        if grep -qiE "(api[_-]?key|apikey|secret|token|bearer)" "$cfg" 2>/dev/null; then
            add_finding "API_KEY_CONFIG" "$tool — config contains credential fields: $cfg" "MEDIUM"
        fi
    done <<< "$config_files"
}

scan_model_weight_files() {
    local home="$1"
    # GGUF = llama.cpp / Ollama format; safetensors = HuggingFace
    local model_dirs=(
        "$home/.ollama/models"
        "$home/.lmstudio/models"
        "$home/.cache/huggingface"
        "$home/.cache/lm-studio"
        "$home/Library/Application Support/LM Studio/models"
        "$home/.jan/models"
        "$home/models"
    )

    for mdir in "${model_dirs[@]}"; do
        [[ -d "$mdir" ]] || continue
        local model_files
        model_files=$(find "$mdir" -maxdepth 5 \( -name "*.gguf" -o -name "*.ggml" -o -name "*.safetensors" -o -name "*.bin" \) 2>/dev/null | head -10) || true
        if [[ -n "$model_files" ]]; then
            local count
            count=$(echo "$model_files" | wc -l | tr -d ' ')
            local total_size
            total_size=$(du -sh "$mdir" 2>/dev/null | cut -f1) || total_size="unknown"
            add_finding "LOCAL_MODEL" "$mdir — $count model file(s), total: $total_size"
        fi
    done
}

scan_shell_history() {
    local home="$1"
    local history_files=(
        "$home/.bash_history"
        "$home/.zsh_history"
        "$home/.local/share/fish/fish_history"
        "$home/.shell_history"
    )
    local llm_cli_patterns="(ollama|aider|claude|gemini|gpt|llm |sgpt |fabric |goose |cline|openclaw|cursor)"

    for hfile in "${history_files[@]}"; do
        [[ -f "$hfile" ]] || continue
        local hits
        hits=$(grep -cEi "$llm_cli_patterns" "$hfile" 2>/dev/null) || hits=0
        if [[ "$hits" -gt 0 ]]; then
            add_finding "SHELL_HISTORY" "$hfile — $hits LLM-related command(s) found" "LOW"
        fi
    done
}

scan_docker_ai_artifacts() {
    cmd_exists docker || return 0
    log "Scanning Docker for AI images and containers..."

    local ai_docker_patterns=(
        "ollama" "open-webui" "anythingllm" "jan" "llama"
        "mcp" "fastmcp" "litellm" "anthropic" "openai"
        "langchain" "autogen" "crewai" "agentsonar"
    )

    local running_containers
    running_containers=$(docker ps --format "{{.Names}} {{.Image}}" 2>/dev/null) || return 0

    local all_images
    all_images=$(docker images --format "{{.Repository}}:{{.Tag}}" 2>/dev/null) || return 0

    for pat in "${ai_docker_patterns[@]}"; do
        local container_hits
        container_hits=$(echo "$running_containers" | grep -i "$pat") || true
        while IFS= read -r hit; do
            [[ -z "$hit" ]] && continue
            add_finding "DOCKER_AI" "Running container: $hit"
        done <<< "$container_hits"

        local image_hits
        image_hits=$(echo "$all_images" | grep -i "$pat") || true
        while IFS= read -r hit; do
            [[ -z "$hit" ]] && continue
            add_finding "DOCKER_AI" "Docker image: $hit" "MEDIUM"
        done <<< "$image_hits"
    done
}

# =============================================================================
# MODULE 5 — NETWORK CONNECTIONS TO KNOWN AI ENDPOINTS
# =============================================================================

scan_network_connections() {
    [[ "$SCAN_NETWORK" != "true" ]] && return
    log "Scanning active network connections to known AI endpoints..."

    # AI provider domains — derived from AgentSonar infrastructure penalties
    # (inverse: these are HIGH-signal domains)
    local ai_domains=(
        "api.anthropic.com"          "claude.ai"
        "api.openai.com"             "chat.openai.com"
        "generativelanguage.googleapis.com" "gemini.google.com"
        "api.mistral.ai"
        "api.cohere.com"             "api.cohere.ai"
        "api.together.xyz"
        "api.groq.com"
        "api.perplexity.ai"
        "api.replicate.com"
        "api.huggingface.co"         "huggingface.co"
        "api.ai21.com"
        "api-inference.huggingface.co"
        "bedrock-runtime.amazonaws.com"
        "openrouter.ai"             "api.openrouter.ai"
        "api.deepseek.com"
        "api.moonshot.cn"
        "cursor.sh"                 "api.cursor.sh"
        "copilot.github.com"        "api.githubcopilot.com"
        "codeium.com"               "api.codeium.com"
        "sourcegraph.com"
        "tabnine.com"               "api.tabnine.com"
        "supermaven.com"
    )

    local net_cmd=""
    if cmd_exists lsof; then
        net_cmd="lsof -nP -iTCP -sTCP:ESTABLISHED"
    elif cmd_exists ss; then
        net_cmd="ss -tnp state established"
    elif cmd_exists netstat; then
        net_cmd="netstat -tnp 2>/dev/null"
    fi

    [[ -z "$net_cmd" ]] && { warn "No network inspection tool available"; return; }

    local net_output
    net_output=$($net_cmd 2>/dev/null) || return 0

    # DNS cache / resolver check for recently queried AI domains
    local dns_output=""
    if [[ "$PLATFORM" == "darwin" ]]; then
        dns_output=$(dscacheutil -cachedump -entries Host 2>/dev/null) || true
    fi

    for domain in "${ai_domains[@]}"; do
        # Check active connections
        if echo "$net_output" | grep -qi "$domain"; then
            local proc
            proc=$(echo "$net_output" | grep -i "$domain" | awk '{print $1}' | head -1)
            add_finding "AI_NETWORK" "Active connection to $domain — process: $proc"
        fi
        # Check DNS cache
        if [[ -n "$dns_output" ]] && echo "$dns_output" | grep -qi "$domain"; then
            add_finding "AI_NETWORK" "Recent DNS lookup: $domain" "LOW"
        fi
    done
}

# =============================================================================
# OUTPUT & REPORTING
# =============================================================================

emit_report() {
    local hostname
    hostname=$(hostname -s 2>/dev/null || echo "unknown")
    local scan_time
    scan_time=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local user_scanned
    user_scanned=$(whoami 2>/dev/null || echo "unknown")
    local finding_count=${#FINDINGS[@]}

    if [[ "$REPORT_FORMAT" == "json" ]]; then
        # JSON mode — suitable for SIEM / MDM ingestion
        local items_json=""
        local sep=""
        for item in "${JSON_ITEMS[@]:-}"; do
            items_json+="${sep}${item}"
            sep=","
        done
        printf '{\n'
        printf '  "schema_version": "1.0",\n'
        printf '  "scan_time": "%s",\n' "$scan_time"
        printf '  "hostname": "%s",\n' "$hostname"
        printf '  "scanned_as": "%s",\n' "$user_scanned"
        printf '  "platform": "%s",\n' "$PLATFORM"
        printf '  "shadow_ai_detected": %s,\n' "$($DETECTED && echo true || echo false)"
        printf '  "finding_count": %d,\n' "$finding_count"
        printf '  "findings": [%s]\n' "$items_json"
        printf '}\n'
    else
        # Human-readable text mode
        echo ""
        echo "╔══════════════════════════════════════════════════════════════╗"
        echo "║          SHADOW AI DETECTION REPORT                         ║"
        echo "╚══════════════════════════════════════════════════════════════╝"
        echo "  Host     : $hostname"
        echo "  Scan     : $scan_time"
        echo "  User     : $user_scanned (root: $IS_ROOT)"
        echo "  Platform : $PLATFORM"
        echo "  Findings : $finding_count"
        echo ""

        if [[ "$finding_count" -eq 0 ]]; then
            echo "  ✅  No shadow AI detected."
        else
            echo "  ⚠️   Shadow AI DETECTED — $finding_count finding(s):"
            echo "──────────────────────────────────────────────────────────────"
            for f in "${FINDINGS[@]}"; do
                echo "  • $f"
            done
        fi

        if [[ ${#SCRIPT_ERRORS[@]} -gt 0 ]]; then
            echo ""
            echo "  Script errors encountered:"
            for e in "${SCRIPT_ERRORS[@]}"; do
                echo "  ⚡ $e"
            done
        fi
        echo "──────────────────────────────────────────────────────────────"
    fi
}

# =============================================================================
# MAIN
# =============================================================================

main() {
    detect_platform

    scan_llm_applications
    scan_running_ai_processes
    scan_mcp_servers
    scan_filesystem_artifacts
    scan_network_connections

    emit_report

    # MDM exit code contract (mirrors openclaw-detect):
    #   0 = clean, 1 = found (non-compliant), 2 = error
    if [[ ${#SCRIPT_ERRORS[@]} -gt 0 ]] && ! $DETECTED; then
        exit 2
    elif $DETECTED; then
        exit 1
    else
        exit 0
    fi
}

main
