<#
.SYNOPSIS
detect-shadow-ai.ps1 — Shadow AI Detection Script for MDM Deployment (Windows)

.DESCRIPTION
Detects: installed LLM software, running MCP servers, AI agents & IDEs
Synthesized from AgentSonar, MCP-Scanner, and openclaw-detect projects.

Exit Codes (MDM-compatible):
  0 = Nothing detected (clean)
  1 = Shadow AI detected (non-compliant)
  2 = Script error
#>

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
$ReportFormat = if ($env:SHADOW_AI_REPORT) { $env:SHADOW_AI_REPORT } else { "text" }
$ScanNetwork = if ($env:SHADOW_AI_NETWORK) { $env:SHADOW_AI_NETWORK -eq 'true' } else { $true }
$ScanProcesses = if ($env:SHADOW_AI_PROCS) { $env:SHADOW_AI_PROCS -eq 'true' } else { $true }
$ScanFilesystem = if ($env:SHADOW_AI_FS) { $env:SHADOW_AI_FS -eq 'true' } else { $true }
$ScanConfigs = if ($env:SHADOW_AI_CFG) { $env:SHADOW_AI_CFG -eq 'true' } else { $true }
$ScanBrowserExt = if ($env:SHADOW_AI_EXT) { $env:SHADOW_AI_EXT -eq 'true' } else { $true }

$McpPorts = @(3000, 3001, 3333, 5000, 8000, 8001, 8080, 8081, 8888, 9000, 11434, 11435)

# ---------------------------------------------------------------------------
# Globals
# ---------------------------------------------------------------------------
$Script:Detected = $false
$Script:FindingsText = [System.Collections.ArrayList]::new()
$Script:FindingsJson = [System.Collections.ArrayList]::new()
$Script:ScriptErrors = [System.Collections.ArrayList]::new()

# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------

function Add-Finding {
    param(
        [string]$Category,
        [string]$Detail,
        [string]$Severity = "HIGH"
    )
    $Script:Detected = $true
    [void]$Script:FindingsText.Add("[$Severity] $($Category): $Detail")
    
    $obj = [PSCustomObject]@{
        category = $Category
        detail = $Detail
        severity = $Severity
    }
    [void]$Script:FindingsJson.Add($obj)
}

function Write-Log { param([string]$Message) Write-Output "[*] $Message" }
function Write-Err { param([string]$Message) [void]$Script:ScriptErrors.Add($Message) }

function Get-UserHomes {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or 
       ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Get-ChildItem "C:\Users" -Directory | Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') } | ForEach-Object { $_.FullName }
    } else {
        $env:USERPROFILE
    }
}

function Test-Port {
    param([int]$Port)
    try {
        $connection = Test-NetConnection -ComputerName 127.0.0.1 -Port $Port -WarningAction SilentlyContinue -InformationAction SilentlyContinue
        return $connection.TcpTestSucceeded
    } catch { return $false }
}

# =============================================================================
# MODULE 1 — INSTALLED LLM SOFTWARE
# =============================================================================

function Scan-LLMApplications {
    Write-Log "Scanning for installed LLM applications..."

    # 1a. Common Windows App Directories & Known Executables
    $winApps = @(
        "Claude.exe", "ChatGPT.exe", "Gemini.exe",
        "Ollama Setup.exe", "LM Studio.exe", "GPT4All.exe", "Jan.exe",
        "Cursor.exe", "Windsurf.exe", "OpenClaw.exe", "Aider.exe"
    )

    $appDirs = @($env:ProgramFiles, ${env:ProgramFiles(x86)})
    foreach ($uHome in Get-UserHomes) {
        $appDirs += Join-Path $uHome "AppData\Local\Programs"
        $appDirs += Join-Path $uHome "AppData\Local"
    }

    foreach ($dir in $appDirs | Select-Object -Unique) {
        if (-not (Test-Path $dir)) { continue }
        foreach ($app in $winApps) {
            $path = Join-Path $dir "$($app.Split('.')[0])\$app"
            if (Test-Path $path) {
                $ver = (Get-ItemProperty -Path $path -ErrorAction SilentlyContinue).VersionInfo.FileVersion
                if (-not $ver) { $ver = "unknown" }
                Add-Finding "LLM_APP" "$path (version: $ver)"
            }
        }
    }

    # 1b. CLI Binaries
    $cliTools = [ordered]@{
        "ollama"="Ollama Local LLM server"; "lmstudio"="LM Studio CLI"; "aider"="Aider AI coding agent";
        "claude"="Claude Code CLI"; "gemini"="Gemini CLI"; "goose"="Block Goose AI agent";
        "cline"="Cline AI agent"; "openclaw"="OpenClaw AI gateway"; "cursor"="Cursor IDE CLI";
        "windsurf"="Windsurf IDE CLI"; "cody"="Sourcegraph Cody CLI"; "copilot"="GitHub Copilot CLI";
        "gh-copilot"="GitHub Copilot (gh ext)"; "fabric"="Fabric AI patterns CLI"; "continue-dev"="Continue.dev CLI";
        "sgpt"="Shell GPT"; "llm"="Simon Willison LLM CLI"; "jan"="Jan local AI client";
        "gptscript"="GPTScript agent tool"; "agentsonar"="Knostic AgentSonar"
    }

    foreach ($bin in $cliTools.Keys) {
        $label = $cliTools[$bin]
        $foundPath = $null
        try {
            $cmd = Get-Command $bin -ErrorAction SilentlyContinue
            if ($cmd -and $cmd.Source) { $foundPath = $cmd.Source }
        } catch {}

        if (-not $foundPath) {
            foreach ($uHome in Get-UserHomes) {
                $possiblePaths = @(
                    (Join-Path $uHome "AppData\Roaming\npm\$bin.cmd"),
                    (Join-Path $uHome "AppData\Local\pnpm\$bin.cmd"),
                    (Join-Path $uHome ".volta\bin\$bin.exe"),
                    (Join-Path $uHome "scoop\shims\$bin.exe"),
                    (Join-Path $uHome ".cargo\bin\$bin.exe"),
                    (Join-Path $uHome "go\bin\$bin.exe")
                )
                foreach ($p in $possiblePaths) {
                    if (Test-Path $p) { $foundPath = $p; break }
                }
                if ($foundPath) { break }
            }
        }

        if ($foundPath) {
            $ver = "unknown"
            try { $ver = & $foundPath --version 2>$null | Select-Object -First 1 } catch {}
            if (-not $ver) { $ver = "unknown" }
            Add-Finding "LLM_CLI" "$label - $foundPath ($ver)"
        }
    }

    # 1c. Python Packages
    $pythonPkgs = @("openai", "anthropic", "google-generativeai", "langchain", "llama-index", "ollama", "litellm", "mcp", "fastmcp", "autogen", "crewai", "gptscript")
    try {
        $pipCmd = Get-Command "pip" -ErrorAction SilentlyContinue
        if ($pipCmd) {
            $pipList = & $pipCmd list 2>$null
            foreach ($pkg in $pythonPkgs) {
                if ($pipList -match "(?m)^$pkg\s+") {
                    Add-Finding "LLM_PY" "pip: $pkg" "MEDIUM"
                }
            }
        }
    } catch {}

    # 1d. Node Packages
    try {
        $npmCmd = Get-Command "npm" -ErrorAction SilentlyContinue
        if ($npmCmd) {
            $npmList = & $npmCmd list -g --depth=0 2>$null
            $nodePkgs = @("@anthropic-ai/sdk", "@anthropic-ai/claude-code", "openai", "@google/generative-ai", "langchain", "@modelcontextprotocol/sdk", "mcp-framework", "ollama", "aider")
            foreach ($pkg in $nodePkgs) {
                if ($npmList -match [regex]::Escape($pkg)) {
                    Add-Finding "LLM_NODE" "npm global: $pkg" "MEDIUM"
                }
            }
        }
    } catch {}

    # 1e. Extensions
    if ($ScanBrowserExt) {
        $aiExtensions = @("github.copilot", "github.copilot-chat", "continue.continue", "sourcegraph.cody-ai", "saoudrizwan.claude-dev", "rooveterinaryinc.roo-cline", "kodu-ai.claude-dev-experimental", "anthropic.claude", "google.gemini", "google.geminicodeassist", "tabnine.tabnine-vscode", "codeium.codeium", "supermaven.supermaven", "aws.amazon-q-vscode", "amazonwebservices.aws-toolkit-vscode", "cursor.cursor", "anysphere.cursor-always-local", "open-webui.open-webui", "ms-toolsai.vscode-ai", "ms-toolsai.vscode-ai-inference")
        foreach ($uHome in Get-UserHomes) {
            $extDirs = @((Join-Path $uHome ".vscode\extensions"), (Join-Path $uHome ".cursor\extensions"), (Join-Path $uHome ".windsurf\extensions"))
            foreach ($dir in $extDirs | Where-Object { Test-Path $_ }) {
                foreach ($extId in $aiExtensions) {
                    $matchedDirs = Get-ChildItem -Path $dir -Filter "$extId-*" -Directory -ErrorAction SilentlyContinue
                    if ($matchedDirs) {
                        $dirname = Split-Path $dir -Leaf
                        Add-Finding "AI_IDE_EXT" "$dirname`: $($matchedDirs[0].Name)" "MEDIUM"
                    }
                }
            }
        }
    }
}

# =============================================================================
# MODULE 2 — RUNNING MCP SERVERS
# =============================================================================

function Probe-McpEndpoint {
    param([string]$Url)
    try {
        $payloadObj = @{
            jsonrpc = "2.0"
            id = 1
            method = "initialize"
            params = @{
                protocolVersion = "2024-11-05"
                capabilities = @{}
                clientInfo = @{ name = "shadow-ai-detect"; version = "1.0" }
            }
        }
        $payload = $payloadObj | ConvertTo-Json -Depth 5 -Compress
        $response = Invoke-RestMethod -Uri $Url -Method Post -Body $payload -ContentType "application/json" -TimeoutSec 3 -ErrorAction SilentlyContinue
        if ($response -and $response.jsonrpc -eq '2.0' -and $response.result) {
            $name = if ($response.result.serverInfo.name) { $response.result.serverInfo.name } else { "mcp-server" }
            $ver = if ($response.result.serverInfo.version) { $response.result.serverInfo.version } else { "?" }
            return "$name v$ver"
        }
    } catch {}
    return $null
}

function Scan-McpServers {
    if (-not $ScanNetwork) { return }
    Write-Log "Scanning for running MCP servers..."

    foreach ($port in $McpPorts) {
        if (Test-Port $port) {
            $processName = "unknown"
            try {
                $conns = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
                if ($conns) {
                    $pidNum = $conns[0].OwningProcess
                    $proc = Get-Process -Id $pidNum -ErrorAction SilentlyContinue
                    if ($proc) { $processName = "$($proc.ProcessName) (PID:$pidNum)" }
                }
            } catch {}

            # Jupyter Check
            if ($port -eq 8888) {
                try {
                    $jupyterInfo = Invoke-RestMethod -Uri "http://127.0.0.1:8888/api" -TimeoutSec 2 -ErrorAction SilentlyContinue
                    if ($jupyterInfo -and $jupyterInfo.version) {
                        Add-Finding "AI_TOOL" "Jupyter running on port 8888 (version: $($jupyterInfo.version)) - process: $processName" "MEDIUM"
                        continue
                    }
                } catch {}
            }

            $probeResult = Probe-McpEndpoint "http://127.0.0.1:$port"
            if ($probeResult) {
                Add-Finding "MCP_SERVER" "MCP endpoint confirmed on port $port - process: $processName - response: $probeResult"
            } else {
                Add-Finding "MCP_PORT" "Port $port listening - possible MCP (not Jupyter) - process: $processName" "MEDIUM"
            }
        }
    }

    $ssePaths = @("/mcp", "/mcp/sse", "/sse", "/messages", "/api/mcp", "/v1/mcp", "/")
    foreach ($port in $McpPorts) {
        if (-not (Test-Port $port)) { continue }
        foreach ($path in $ssePaths) {
            try {
                $req = [System.Net.WebRequest]::Create("http://127.0.0.1:$port$path")
                $req.Method = "GET"
                $req.Headers["Cache-Control"] = "no-cache"
                $req.Accept = "text/event-stream"
                $req.Timeout = 3000
                $res = $req.GetResponse()
                if ($res.ContentType -match "text/event-stream") {
                    Add-Finding "MCP_SSE" "SSE endpoint active: http://127.0.0.1:$port$path"
                }
                $res.Close()
            } catch {}
        }
    }

    # Custom Port checks
    $openclawPort = if ($env:OPENCLAW_GATEWAY_PORT) { $env:OPENCLAW_GATEWAY_PORT } else { 18789 }
    if (Test-Port $openclawPort) { Add-Finding "MCP_SERVER" "OpenClaw gateway listening on port $openclawPort" }

    if (Test-Port 11434) {
        try {
            $ollamaData = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 3 -ErrorAction SilentlyContinue
            if ($ollamaData -and $ollamaData.models) {
                $models = ($ollamaData.models | ForEach-Object { $_.name }) -join ','
                Add-Finding "LOCAL_LLM" "Ollama API running - models: $models"
            } else {
                Add-Finding "LOCAL_LLM" "Ollama API listening on port 11434" "MEDIUM"
            }
        } catch {
            Add-Finding "LOCAL_LLM" "Ollama API listening on port 11434" "MEDIUM"
        }
    }

    if (Test-Port 1234) { Add-Finding "LOCAL_LLM" "LM Studio API likely listening on port 1234" "MEDIUM" }

    foreach ($port in @(3000, 8080)) {
        if (Test-Port $port) {
            try {
                $html = Invoke-WebRequest -Uri "http://127.0.0.1:$port" -TimeoutSec 3 -UseBasicParsing -ErrorAction SilentlyContinue
                if ($html.Content -match '(?i)<title>.*(?:open webui|ollama|chatgpt|llm).*</title>') {
                    Add-Finding "LOCAL_LLM" "Open WebUI/LLM chat UI on port $port"
                }
            } catch {}
        }
    }
}

# =============================================================================
# MODULE 3 — RUNNING PROCESSES AND SERVICES
# =============================================================================

function Scan-RunningProcesses {
    if (-not $ScanProcesses) { return }
    Write-Log "Scanning running processes for AI agents and LLM workers..."

    $processPatterns = @{
        "claude*"="Claude"; "windsurf*"="Windsurf"; "aider*"="Aider"; "goose*"="Goose";
        "cline*"="Cline"; "openclaw*"="OpenClaw"; "gptscript*"="GPTScript"; "agentsonar*"="AgentSonar";
        "ollama*"="Ollama"; "llama-*"="llama.cpp"; "lmstudio*"="LM Studio"; "jan*"="Jan";
        "msty*"="Msty"; "anything*"="AnythingLLM"; "mcp-server*"="MCP server"; "fastmcp*"="FastMCP"
    }

    $allProcesses = Get-Process -ErrorAction SilentlyContinue
    foreach ($proc in $allProcesses) {
        $name = $proc.ProcessName.ToLower()
        if ($name -eq "cursor" -and $proc.Path -and $proc.Path -notmatch "Windows\\System32") {
            Add-Finding "AI_PROCESS" "Cursor - PID $($proc.Id) - $($proc.Path)"
            continue
        }
        foreach ($pattern in $processPatterns.Keys) {
            if ($name -like $pattern) {
                Add-Finding "AI_PROCESS" "$($processPatterns[$pattern]) - PID $($proc.Id) - $($proc.Path)"
                break
            }
        }
    }

    Write-Log "Checking Windows services for AI agents..."
    $servicePatterns = @("ollama", "openclaw", "lmstudio", "jan", "mcp")
    foreach ($pat in $servicePatterns) {
        $svcs = Get-Service | Where-Object { $_.Name -match $pat -or $_.DisplayName -match $pat }
        foreach ($svc in $svcs) {
            if ($svc.Status -eq "Running") {
                Add-Finding "AI_SERVICE" "Windows Service active: $($svc.Name)"
            }
        }
    }

    try {
        $tasks = schtasks /Query /FO CSV /NH 2>$null | ConvertFrom-Csv -Header "TaskName","NextRun","Status"
        foreach ($task in $tasks) {
            if ($task.TaskName -match "(?i)(openclaw|ollama|aider|agentsonar|mcp-server)") {
                Add-Finding "AI_SERVICE" "Scheduled Task found: $($task.TaskName)" "MEDIUM"
            }
        }
    } catch {}
}

# =============================================================================
# MODULE 4 — FILESYSTEM & CONFIG ARTIFACTS
# =============================================================================

function Scan-FilesystemArtifacts {
    if (-not $ScanFilesystem) { return }
    Write-Log "Scanning filesystem for AI tool artifacts and configs..."

    foreach ($uHome in Get-UserHomes) {
        $stateDirs = @{
            ".openclaw"="OpenClaw"; ".ollama"="Ollama"; ".cursor"="Cursor IDE"; ".windsurf"="Windsurf IDE";
            ".aider"="Aider"; ".goose"="Goose Agent"; ".config\claude"="Claude Code"; ".config\gemini"="Gemini CLI";
            ".config\github-copilot"="GitHub Copilot"; ".jan"="Jan"; ".msty"="Msty"; ".agentsonar"="AgentSonar";
            ".lmstudio"="LM Studio"; "AppData\Roaming\Claude"="Claude Desktop"; "AppData\Roaming\Cursor"="Cursor IDE";
            "AppData\Roaming\LM Studio"="LM Studio"; "AppData\Roaming\Jan"="Jan"
        }

        foreach ($dir in $stateDirs.Keys) {
            $path = Join-Path $uHome $dir
            if (Test-Path $path) {
                Add-Finding "AI_ARTIFACT" "$($stateDirs[$dir]) - state dir: $path" "MEDIUM"

                if ($ScanConfigs) {
                    $cfgFiles = Get-ChildItem -Path $path -Include "*.json","*.toml","*.yaml","*.yml" -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 20
                    foreach ($file in $cfgFiles) {
                        try {
                            $hits = Select-String -Path $file.FullName -Pattern "(?i)(api[_-]?key|apikey|secret|token|bearer)" -Quiet
                            if ($hits) {
                                Add-Finding "API_KEY_CONFIG" "$($stateDirs[$dir]) - config contains credential fields: $($file.FullName)" "MEDIUM"
                            }
                        } catch {}
                    }
                }
            }
        }

        $modelDirs = @(".ollama\models", ".lmstudio\models", ".cache\huggingface", ".cache\lm-studio", "AppData\Roaming\LM Studio\models", ".jan\models", "models")
        foreach ($mdir in $modelDirs) {
            $path = Join-Path $uHome $mdir
            if (Test-Path $path) {
                $files = Get-ChildItem -Path $path -Include "*.gguf","*.ggml","*.safetensors","*.bin" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 10
                if ($files) { Add-Finding "LOCAL_MODEL" "$path - local model weights found" }
            }
        }

        $mcpConfigPaths = @("AppData\Roaming\Claude\claude_desktop_config.json", ".config\claude\claude_desktop_config.json", ".cursor\mcp.json", ".windsurf\mcp.json", ".config\mcp\config.json")
        foreach ($c in $mcpConfigPaths) {
            $path = Join-Path $uHome $c
            if (Test-Path $path) {
                try {
                    $jsonInfo = Get-Content -Raw $path | ConvertFrom-Json
                    if ($jsonInfo.mcpServers) {
                        $count = ($jsonInfo.mcpServers.psobject.properties).Count
                        if ($count -gt 0) {
                            Add-Finding "MCP_CONFIG" "$path - $count configured MCP server(s)"
                            foreach ($srv in $jsonInfo.mcpServers.psobject.properties) {
                                $cmd = if ($srv.Value.command) { $srv.Value.command } else { "?" }
                                Add-Finding "MCP_CONFIG_ENTRY" "$($srv.Name) -> $cmd" "MEDIUM"
                            }
                        }
                    }
                } catch {}
            }
        }
        
        if ($ScanConfigs) {
            $historyFile = Join-Path $uHome "AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
            if (Test-Path $historyFile) {
                try {
                    $hits = Select-String -Path $historyFile -Pattern "(?i)(ollama|aider|claude|gemini|gpt|llm |sgpt |fabric |goose |cline|openclaw|cursor)" -AllMatches
                    if ($hits) {
                        Add-Finding "SHELL_HISTORY" "$historyFile - $($hits.Count) LLM-related command(s) found" "LOW"
                    }
                } catch {}
            }
        }
    }

    try {
        $dockerCmd = Get-Command "docker" -ErrorAction SilentlyContinue
        if ($dockerCmd) {
            Write-Log "Scanning Docker for AI images and containers..."
            $aiPatterns = "ollama|open-webui|anythingllm|jan|llama|mcp|fastmcp|litellm|anthropic|openai|langchain|autogen|crewai|agentsonar"
            
            $containers = & docker ps --format "{{.Names}} {{.Image}}" 2>$null
            if ($containers) {
                foreach ($c in $containers) {
                    if ($c -match "(?i)($aiPatterns)") { Add-Finding "DOCKER_AI" "Running container: $c" }
                }
            }

            $images = & docker images --format "{{.Repository}}:{{.Tag}}" 2>$null
            if ($images) {
                foreach ($img in $images) {
                    if ($img -match "(?i)($aiPatterns)") { Add-Finding "DOCKER_AI" "Docker image: $img" "MEDIUM" }
                }
            }
        }
    } catch {}
}

# =============================================================================
# MODULE 5 — NETWORK CONNECTIONS
# =============================================================================

function Scan-NetworkConnections {
    if (-not $ScanNetwork) { return }
    Write-Log "Scanning active network connections to known AI endpoints..."

    $aiDomains = @(
        "api.anthropic.com", "claude.ai", "api.openai.com", "chat.openai.com", "generativelanguage.googleapis.com", 
        "gemini.google.com", "api.mistral.ai", "api.cohere.com", "api.cohere.ai", "api.together.xyz", "api.groq.com", 
        "api.perplexity.ai", "api.replicate.com", "api.huggingface.co", "huggingface.co", "api.ai21.com", 
        "api-inference.huggingface.co", "bedrock-runtime.amazonaws.com", "openrouter.ai", "api.openrouter.ai", 
        "api.deepseek.com", "api.moonshot.cn", "cursor.sh", "api.cursor.sh", "copilot.github.com", "api.githubcopilot.com", 
        "codeium.com", "api.codeium.com", "sourcegraph.com", "tabnine.com", "api.tabnine.com", "supermaven.com"
    )

    try {
        $netstatOut = netstat -fon 2>$null
        foreach ($domain in $aiDomains) {
            $escaped = [regex]::Escape($domain)
            $p1 = '(?i)[^\s]+\s+[^\s]+\s+[^\s]+{0}[0-9:]*\s+ESTABLISHED\s+(\d+)' -f $escaped
            $hits = $netstatOut | Select-String -Pattern $p1
            foreach ($hit in $hits) {
                $pidNum = $hit.Matches.Groups[1].Value
                $procName = "unknown"
                try {
                    $proc = Get-Process -Id $pidNum -ErrorAction SilentlyContinue
                    if ($proc) { $procName = $proc.ProcessName }
                } catch {}
                Add-Finding "AI_NETWORK" "Active connection to $domain - process: $procName (PID: $pidNum)"
            }
            
            $p2 = '(?i){0}.*ESTABLISHED' -f $escaped
            if ($netstatOut -match $p2) {
                Add-Finding "AI_NETWORK_HINT" "Possible connection to $domain" "LOW"
            }
        }
    } catch {}
}

# =============================================================================
# OUTPUT & REPORTING
# =============================================================================

function Emit-Report {
    $hostname = $env:COMPUTERNAME
    $scanTime = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $userScanned = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $findingCount = $Script:FindingsText.Count

    if ($ReportFormat -eq "json") {
        $reportObj = [PSCustomObject]@{
            schema_version     = "1.0"
            scan_time          = $scanTime
            hostname           = $hostname
            scanned_as         = $userScanned
            platform           = "windows"
            shadow_ai_detected = $Script:Detected
            finding_count      = $findingCount
            findings           = $Script:FindingsJson
        }
        $jsonStr = $reportObj | ConvertTo-Json -Depth 10 -Compress
        Write-Output $jsonStr
    } else {
        Write-Output "`n======================================================================"
        Write-Output "|                  SHADOW AI DETECTION REPORT                |"
        Write-Output "======================================================================"
        Write-Output "  Host     : $hostname"
        Write-Output "  Scan     : $scanTime"
        Write-Output "  User     : $userScanned"
        Write-Output "  Platform : windows"
        Write-Output "  Findings : $findingCount`n"

        if ($findingCount -eq 0) {
            Write-Output "  [OK]  No shadow AI detected."
        } else {
            Write-Output "  [!]   Shadow AI DETECTED - $findingCount finding(s):"
            Write-Output "  --------------------------------------------------------------"
            foreach ($f in $Script:FindingsText) {
                Write-Output "  * $f"
            }
        }

        if ($Script:ScriptErrors.Count -gt 0) {
            Write-Output "`n  Script errors encountered:"
            foreach ($e in $Script:ScriptErrors) {
                Write-Output "  - $e"
            }
        }
        Write-Output "--------------------------------------------------------------"
    }
}

# =============================================================================
# MAIN
# =============================================================================

function Main {
    Scan-LLMApplications
    Scan-RunningProcesses
    Scan-McpServers
    Scan-FilesystemArtifacts
    Scan-NetworkConnections

    Emit-Report

    if ($Script:ScriptErrors.Count -gt 0 -and -not $Script:Detected) {
        exit 2
    } elseif ($Script:Detected) {
        exit 1
    } else {
        exit 0
    }
}

try {
    Main
} catch {
    Write-Output "[ERROR] Unhandled exception: $_"
    exit 2
}
