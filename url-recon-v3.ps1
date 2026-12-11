<#
============================================================
 Advanced URL & Endpoint Discovery (Interactive Mode)
 Native PowerShell version (rewritten from the bash script)
============================================================

Usage:
    .\url-recon.ps1 -InputFile subdomains.txt
    .\url-recon.ps1 subdomains.txt -Threads 50 -Depth 3

    # Skip specific tools non-interactively (otherwise you'll be asked):
    .\url-recon.ps1 subdomains.txt -SkipTools gau,gospider

Requirements (must be in PATH):
    gau
    urlfinder
    katana
    gospider
    uro          (optional - falls back to basic dedup if missing)

Run it with:
    pwsh -File .\url-recon.ps1 subdomains.txt
or, in Windows PowerShell 5.1:
    powershell -ExecutionPolicy Bypass -File .\url-recon.ps1 subdomains.txt

If script execution is blocked, either run it with -ExecutionPolicy Bypass
as shown above, or once per machine run (as admin, only if you understand
the security implications):
    Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

NOTE: httpx is intentionally NOT used.

INTERACTIVE MODE:
    Before anything runs, you're asked which tools to skip (press Enter
    to run all four). Skipping the earlier ones is effectively the same
    as choosing where to start, since the tools don't depend on each
    other's output.

    Each discovery tool that wasn't skipped then runs on its own. After
    it finishes you get a live preview of its output and a prompt:
        [Y]es    - continue to the next tool
        [R]etry  - re-run the SAME tool again
        [N]o     - stop the whole script right here
============================================================
#>

param(
    [Parameter(Position = 0, HelpMessage = "Path to the subdomains list file")]
    [string]$InputFile,

    [int]$Threads,
    [int]$Depth,

    # Tool names to skip non-interactively, e.g.:
    #   -SkipTools gau,gospider         (unquoted - PowerShell splits it into an array)
    #   -SkipTools "gau,gospider"       (quoted - a single string, also handled)
    # If omitted, an interactive menu is shown instead.
    [string[]]$SkipTools
)

# ============================================================
# Configuration
# ============================================================

if (-not $PSBoundParameters.ContainsKey('Threads')) {
    $Threads = if ($env:THREADS) { [int]$env:THREADS } else { 20 }
}
if (-not $PSBoundParameters.ContainsKey('Depth')) {
    $Depth = if ($env:DEPTH) { [int]$env:DEPTH } else { 2 }
}

$ErrorActionPreference = 'Continue'

# ============================================================
# Output helpers (color-coded, mirrors the bash info/success/warning/error)
# ============================================================

function Write-Info     { param([string]$Message) Write-Host "[*] $Message" -ForegroundColor Blue }
function Write-Success  { param([string]$Message) Write-Host "[+] $Message" -ForegroundColor Green }
function Write-Warn     { param([string]$Message) Write-Host "[!] $Message" -ForegroundColor Yellow }
function Write-ErrorMsg { param([string]$Message) Write-Host "[-] $Message" -ForegroundColor Red }

# Writes lines to disk as UTF-8 WITHOUT a BOM, regardless of PowerShell
# version (Windows PowerShell 5.1's Set-Content -Encoding utf8 adds a BOM,
# which would corrupt the very first URL in every file).
function Write-Lines {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowEmptyCollection()][string[]]$Lines
    )
    if ($null -eq $Lines) { $Lines = @() }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($Path, $Lines, $utf8NoBom)
}

function Get-LineCount {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $count = (Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue | Measure-Object -Line).Lines
        if (-not $count) { return 0 }
        return $count
    }
    return 0
}

function Format-ToolCount {
    param([bool]$Ran, [string]$Path)
    if (-not $Ran) { return "skipped" }
    return "$(Get-LineCount -Path $Path)"
}

function Test-FileHasContent {
    param([string]$Path)
    return (Test-Path -LiteralPath $Path -PathType Leaf) -and ((Get-Item -LiteralPath $Path).Length -gt 0)
}

# ------------------------------------------------------------
# Invoke-Step: run one discovery tool interactively.
#
#   StepName     - human readable name, e.g. "gau"
#   StepNumber   - e.g. 3
#   TotalSteps   - e.g. 7
#   OutFile      - the file this tool is expected to produce
#   FunctionName - name of the function that actually runs the tool
#                  (must return the tool's exit code)
#
# After the tool runs, always prompts with exactly three choices:
#   Y -> returns, continue to the next step
#   N -> exits the whole script immediately
#   R -> re-runs the same tool again (loops back and re-prompts)
# ------------------------------------------------------------

function Invoke-Step {
    param(
        [string]$StepName,
        [int]$StepNumber,
        [int]$TotalSteps,
        [string]$OutFile,
        [string]$FunctionName
    )

    while ($true) {
        Write-Host ""
        Write-Info "$StepNumber/$TotalSteps Running $StepName..."

        $exitCode = & $FunctionName

        $outCount = Get-LineCount -Path $OutFile

        Write-Host ""
        if ($exitCode -eq 0) {
            Write-Success "$StepName finished (exit code 0) - $outCount lines -> $OutFile"
        } else {
            Write-ErrorMsg "$StepName exited with code $exitCode - $outCount lines -> $OutFile"
        }

        if (Test-FileHasContent -Path $OutFile) {
            Write-Host "--- Preview: first 5 lines of $(Split-Path -Leaf $OutFile) ---" -ForegroundColor Cyan
            Get-Content -LiteralPath $OutFile -TotalCount 5
            Write-Host "------------------------------------------------------" -ForegroundColor Cyan
        } else {
            Write-Warn "$OutFile is empty."
        }

        Write-Host ""
        $validChoice = $false
        while (-not $validChoice) {
            $choice = Read-Host "$StepName done. Continue? (Y = next tool / N = stop script / R = retry $StepName)  [Y|N|R]"
            $choiceLower = $choice.Trim().ToLowerInvariant()

            if ($choiceLower -eq 'y' -or $choiceLower -eq 'yes') {
                return
            } elseif ($choiceLower -eq 'n' -or $choiceLower -eq 'no') {
                Write-ErrorMsg "Stopped by user after $StepName."
                exit 1
            } elseif ($choiceLower -eq 'r' -or $choiceLower -eq 'retry') {
                Write-Warn "Retrying $StepName..."
                $validChoice = $true
            } else {
                Write-Warn "Please answer Y, N, or R."
            }
        }
    }
}

# ============================================================
# Arguments
# ============================================================

if (-not $InputFile) {
    Write-ErrorMsg "Usage: $($MyInvocation.MyCommand.Name) <subdomains.txt>"
    exit 1
}

if (-not (Test-Path -LiteralPath $InputFile -PathType Leaf)) {
    Write-ErrorMsg "File not found: $InputFile"
    exit 1
}

# ============================================================
# Tool Selection (interactive)
#
# Lets you skip any discovery tool you don't want (gau, urlfinder,
# katana, gospider). Skipping the earlier ones is effectively the
# same as "starting from" a later tool, since the four tools are
# independent of each other and don't feed into one another.
#
# Can also be set non-interactively via -SkipTools, e.g.:
#   .\url-recon.ps1 subdomains.txt -SkipTools gau,gospider
# ============================================================

$AllToolsMenu = [ordered]@{
    '1' = 'gau'
    '2' = 'urlfinder'
    '3' = 'katana'
    '4' = 'gospider'
}

$RunGau       = $true
$RunUrlFinder = $true
$RunKatana    = $true
$RunGoSpider  = $true

function Set-ToolSkipped {
    param([string]$ToolName)

    switch ($ToolName.Trim().ToLowerInvariant()) {
        'gau'       { $script:RunGau       = $false; Write-Warn "Skipping gau" }
        'urlfinder' { $script:RunUrlFinder = $false; Write-Warn "Skipping urlfinder" }
        'katana'    { $script:RunKatana    = $false; Write-Warn "Skipping katana" }
        'gospider'  { $script:RunGoSpider  = $false; Write-Warn "Skipping gospider" }
        default     { Write-Warn "Ignoring unrecognized tool name: $ToolName" }
    }
}

if ($PSBoundParameters.ContainsKey('SkipTools') -and $SkipTools) {
    # Non-interactive: skip list came from the command line.
    # Normalize both styles into individual names:
    #   unquoted "gau,katana"   -> PowerShell already split it into @('gau','katana')
    #   quoted   "gau,katana"   -> arrives as one element @('gau,katana')
    $normalizedSkip = ($SkipTools -join ',') -split ','
    foreach ($t in $normalizedSkip) {
        if ($t.Trim()) { Set-ToolSkipped -ToolName $t }
    }
} else {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "                     Tool Selection                          " -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Info "Discovery tools (run in this order):"
    foreach ($key in $AllToolsMenu.Keys) {
        Write-Host "  $key) $($AllToolsMenu[$key])"
    }
    Write-Host ""

    $selection = Read-Host "Press Enter to run ALL tools, or type numbers to SKIP separated by commas (e.g. 1,3 to skip gau and katana / start from urlfinder onward, skipping katana)"

    if (-not [string]::IsNullOrWhiteSpace($selection)) {
        $skipNumbers = $selection -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }
        foreach ($num in $skipNumbers) {
            if ($AllToolsMenu.Contains($num)) {
                Set-ToolSkipped -ToolName $AllToolsMenu[$num]
            } else {
                Write-Warn "Ignoring unrecognized selection: $num"
            }
        }
    }
}

if (-not ($RunGau -or $RunUrlFinder -or $RunKatana -or $RunGoSpider)) {
    Write-ErrorMsg "Every tool was skipped - nothing left to run."
    exit 1
}

# ============================================================
# Dependency Check
# ============================================================

$RequiredTools = @()
if ($RunGau)       { $RequiredTools += 'gau' }
if ($RunUrlFinder) { $RequiredTools += 'urlfinder' }
if ($RunKatana)    { $RequiredTools += 'katana' }
if ($RunGoSpider)  { $RequiredTools += 'gospider' }

$Missing = $false

Write-Host ""
Write-Info "Checking dependencies..."

foreach ($tool in $RequiredTools) {
    if (Get-Command $tool -ErrorAction SilentlyContinue) {
        Write-Success "$tool found"
    } else {
        Write-ErrorMsg "$tool is not installed or not in PATH"
        $Missing = $true
    }
}

if ($Missing) {
    Write-ErrorMsg "Missing required dependencies."
    exit 1
}

$UroAvailable = $false
if (Get-Command uro -ErrorAction SilentlyContinue) {
    $UroAvailable = $true
    Write-Success "uro found"
} else {
    Write-Warn "uro not found - using basic deduplication"
}

# ============================================================
# Output Structure
# ============================================================

$Timestamp    = Get-Date -Format 'yyyyMMdd_HHmmss'
$OutputDir    = "url_recon_$Timestamp"
$RawDir       = Join-Path $OutputDir 'raw'
$ProcessedDir = Join-Path $OutputDir 'processed'
$LogDir       = Join-Path $OutputDir 'logs'

New-Item -ItemType Directory -Force -Path $RawDir       | Out-Null
New-Item -ItemType Directory -Force -Path $ProcessedDir | Out-Null
New-Item -ItemType Directory -Force -Path $LogDir       | Out-Null

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "     Advanced URL & Endpoint Discovery (Interactive)        " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

Write-Info "Input   : $InputFile"
Write-Info "Threads : $Threads"
Write-Info "Depth   : $Depth"
Write-Info "Output  : $OutputDir"

# File path shortcuts used throughout
$SubdomainsFile      = Join-Path $ProcessedDir 'subdomains.txt'
$CrawlerTargetsFile  = Join-Path $ProcessedDir 'crawler_targets.txt'

$GauFile        = Join-Path $RawDir 'gau.txt'
$UrlfinderFile  = Join-Path $RawDir 'urlfinder.txt'
$KatanaFile     = Join-Path $RawDir 'katana.txt'
$GospiderFile   = Join-Path $RawDir 'gospider.txt'
$GospiderDir    = Join-Path $RawDir 'gospider'

$GauLog        = Join-Path $LogDir 'gau.log'
$UrlfinderLog  = Join-Path $LogDir 'urlfinder.log'
$KatanaLog     = Join-Path $LogDir 'katana.log'
$GospiderLog   = Join-Path $LogDir 'gospider.log'

$RawAllUrlsFile   = Join-Path $RawDir 'all_urls_raw.txt'
$InScopeFile      = Join-Path $ProcessedDir 'in_scope_urls.txt'
$CleanFile        = Join-Path $ProcessedDir 'all_urls_clean.txt'

$ParamsFile       = Join-Path $ProcessedDir 'urls_with_params.txt'
$JsFile           = Join-Path $ProcessedDir 'js_files.txt'
$JsonFile         = Join-Path $ProcessedDir 'json_files.txt'
$XmlFile          = Join-Path $ProcessedDir 'xml_files.txt'
$ApiFile          = Join-Path $ProcessedDir 'api_endpoints.txt'
$AuthFile         = Join-Path $ProcessedDir 'auth_endpoints.txt'
$InterestingFile  = Join-Path $ProcessedDir 'interesting_endpoints.txt'
$SensitiveFile    = Join-Path $ProcessedDir 'potential_sensitive.txt'
$HostMapFile      = Join-Path $ProcessedDir 'host_url_map.txt'

# ============================================================
# 1. Normalize Subdomains
# ============================================================

Write-Host ""
Write-Info "1/7 Normalizing subdomains..."

$rawInputLines = Get-Content -LiteralPath $InputFile

$normalized = foreach ($line in $rawInputLines) {
    $l = $line.Trim()
    if ([string]::IsNullOrWhiteSpace($l)) { continue }

    $l = $l -replace '^https?://', ''
    $l = $l -replace '/.*$', ''
    $l = $l -replace ':80$', ''
    $l = $l -replace ':443$', ''
    $l = $l.ToLowerInvariant()

    if ($l -match '^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$') {
        $l
    }
}

$normalized = @($normalized | Sort-Object -Unique)
Write-Lines -Path $SubdomainsFile -Lines $normalized

$SubdomainCount = Get-LineCount -Path $SubdomainsFile

if ($SubdomainCount -eq 0) {
    Write-ErrorMsg "No valid subdomains found."
    exit 1
}

Write-Success "Unique subdomains: $SubdomainCount"

# ============================================================
# 2. Create Crawler Targets
# ============================================================

Write-Host ""
Write-Info "2/7 Preparing crawler targets..."

$crawlerTargets = foreach ($s in $normalized) {
    "https://$s"
    "http://$s"
}
$crawlerTargets = @($crawlerTargets | Sort-Object -Unique)
Write-Lines -Path $CrawlerTargetsFile -Lines $crawlerTargets

$CrawlerTargetCount = Get-LineCount -Path $CrawlerTargetsFile
Write-Success "Crawler targets: $CrawlerTargetCount"

# ============================================================
# 3-6. Discovery tools (interactive)
# ============================================================

# ------------------------------------------------------------
# gau
# ------------------------------------------------------------

function Step-Gau {
    $lines = Get-Content -LiteralPath $SubdomainsFile | & gau --subs --threads $Threads 2> $GauLog
    $exitCode = $LASTEXITCODE
    Write-Lines -Path $GauFile -Lines $lines
    return $exitCode
}

if ($RunGau) {
    Invoke-Step -StepName "gau" -StepNumber 3 -TotalSteps 7 -OutFile $GauFile -FunctionName "Step-Gau"
} else {
    Write-Host ""
    Write-Warn "3/7 Skipping gau (user choice)."
}

# ------------------------------------------------------------
# urlfinder
# ------------------------------------------------------------

function Step-UrlFinder {
    & urlfinder -list $SubdomainsFile -silent -o $UrlfinderFile 2> $UrlfinderLog
    return $LASTEXITCODE
}

if ($RunUrlFinder) {
    Invoke-Step -StepName "urlfinder" -StepNumber 4 -TotalSteps 7 -OutFile $UrlfinderFile -FunctionName "Step-UrlFinder"
} else {
    Write-Host ""
    Write-Warn "4/7 Skipping urlfinder (user choice)."
}

# ------------------------------------------------------------
# Katana
# ------------------------------------------------------------

function Step-Katana {
    & katana -list $CrawlerTargetsFile -jc -kf all -d $Depth -c $Threads -silent -o $KatanaFile 2> $KatanaLog
    return $LASTEXITCODE
}

if ($RunKatana) {
    Invoke-Step -StepName "katana" -StepNumber 5 -TotalSteps 7 -OutFile $KatanaFile -FunctionName "Step-Katana"
} else {
    Write-Host ""
    Write-Warn "5/7 Skipping katana (user choice)."
}

# ------------------------------------------------------------
# GoSpider
# ------------------------------------------------------------

function Step-GoSpider {
    New-Item -ItemType Directory -Force -Path $GospiderDir | Out-Null

    & gospider -S $CrawlerTargetsFile -d $Depth -c $Threads -q -o $GospiderDir 2> $GospiderLog
    $exitCode = $LASTEXITCODE

    $urls = [System.Collections.Generic.List[string]]::new()

    if (Test-Path -LiteralPath $GospiderDir) {
        Get-ChildItem -LiteralPath $GospiderDir -Recurse -File | ForEach-Object {
            $content = Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
            if ($content) {
                foreach ($m in [regex]::Matches($content, 'https?://[^\s<>"]+')) {
                    $clean = $m.Value
                    while ($clean -match '[\]\),;]$') {
                        $clean = $clean.Substring(0, $clean.Length - 1)
                    }
                    if ($clean) { $urls.Add($clean) }
                }
            }
        }
    }

    $uniqueUrls = @($urls | Sort-Object -Unique)
    Write-Lines -Path $GospiderFile -Lines $uniqueUrls
    return $exitCode
}

if ($RunGoSpider) {
    Invoke-Step -StepName "gospider" -StepNumber 6 -TotalSteps 7 -OutFile $GospiderFile -FunctionName "Step-GoSpider"
} else {
    Write-Host ""
    Write-Warn "6/7 Skipping gospider (user choice)."
}

# ============================================================
# 7. Merge + Scope + Classification
# ============================================================

Write-Host ""
Write-Info "7/7 Merging and processing results..."

# ------------------------------------------------------------
# Merge
# ------------------------------------------------------------

$mergeCandidates = @($GauFile, $UrlfinderFile, $KatanaFile, $GospiderFile) |
    Where-Object { Test-Path -LiteralPath $_ }

$allUrlsRaw = @()
if ($mergeCandidates.Count -gt 0) {
    $allUrlsRaw = Get-Content -LiteralPath $mergeCandidates -ErrorAction SilentlyContinue |
        Where-Object { $_ -match '^https?://' } |
        Sort-Object -Unique
}
$allUrlsRaw = @($allUrlsRaw)
Write-Lines -Path $RawAllUrlsFile -Lines $allUrlsRaw

$RawCount = Get-LineCount -Path $RawAllUrlsFile
Write-Success "Raw unique URLs: $RawCount"

# ------------------------------------------------------------
# Scope Filtering
# Keep only URLs whose exact hostname exists in the
# original subdomain list.
# ------------------------------------------------------------

$allowedHosts = @{}
foreach ($s in $normalized) { $allowedHosts[$s] = $true }

$inScope = foreach ($url in $allUrlsRaw) {
    $h = $url -replace '^https?://', ''
    $h = $h -replace '[/?#].*$', ''
    $h = $h -replace ':[0-9]+$', ''
    if ($allowedHosts.ContainsKey($h)) {
        $url
    }
}
$inScope = @($inScope | Sort-Object -Unique)
Write-Lines -Path $InScopeFile -Lines $inScope

$InScopeCount = Get-LineCount -Path $InScopeFile
Write-Success "In-scope URLs: $InScopeCount"

# ------------------------------------------------------------
# URL Normalization
# ------------------------------------------------------------

if ($UroAvailable) {
    Write-Info "Normalizing URLs with uro..."
    $cleanLines = Get-Content -LiteralPath $InScopeFile | & uro
    Write-Lines -Path $CleanFile -Lines $cleanLines
} else {
    Copy-Item -LiteralPath $InScopeFile -Destination $CleanFile -Force
}

$CleanCount = Get-LineCount -Path $CleanFile
Write-Success "Clean URLs: $CleanCount"

# ------------------------------------------------------------
# URL Classification
# ------------------------------------------------------------

$all = @(Get-Content -LiteralPath $CleanFile -ErrorAction SilentlyContinue)

# Parameters
$withParams = @($all | Where-Object { $_.Contains('?') } | Sort-Object -Unique)
Write-Lines -Path $ParamsFile -Lines $withParams

# JavaScript
$jsFiles = @($all | Where-Object { $_ -match '\.js([?#]|$)' } | Sort-Object -Unique)
Write-Lines -Path $JsFile -Lines $jsFiles

# JSON
$jsonFiles = @($all | Where-Object { $_ -match '\.json([?#]|$)' } | Sort-Object -Unique)
Write-Lines -Path $JsonFile -Lines $jsonFiles

# XML
$xmlFiles = @($all | Where-Object { $_ -match '\.xml([?#]|$)' } | Sort-Object -Unique)
Write-Lines -Path $XmlFile -Lines $xmlFiles

# API
$apiEndpoints = @($all | Where-Object { $_ -match '/(api|apis|rest|graphql|v[0-9]+)(/|[?#]|$)' } | Sort-Object -Unique)
Write-Lines -Path $ApiFile -Lines $apiEndpoints

# Authentication
$authEndpoints = @($all | Where-Object {
    $_ -match '/(login|logout|signin|signout|oauth|authorize|authentication|auth|sso|token|session|password|reset)(/|[?#]|$)'
} | Sort-Object -Unique)
Write-Lines -Path $AuthFile -Lines $authEndpoints

# Interesting endpoints
$interesting = @($all | Where-Object {
    $_ -match '/(admin|administrator|dashboard|internal|private|debug|test|dev|development|staging|swagger|openapi|actuator|metrics)(/|[?#]|$)'
} | Sort-Object -Unique)
Write-Lines -Path $InterestingFile -Lines $interesting

# Potential sensitive files
$sensitivePattern1 = '(^|/)(\.env|\.git|\.htaccess|\.htpasswd|config|configuration|settings|credentials|secrets?)([/?#]|$)'
$sensitivePattern2 = '\.(conf|config|ini|bak|backup|old|sql|sqlite|db|yaml|yml|toml|log)([?#]|$)'
$sensitive = @($all | Where-Object { $_ -match $sensitivePattern1 -or $_ -match $sensitivePattern2 } | Sort-Object -Unique)
Write-Lines -Path $SensitiveFile -Lines $sensitive

# ------------------------------------------------------------
# Host -> URL Mapping
# ------------------------------------------------------------

$hostMap = foreach ($url in $all) {
    $h = $url -replace '^https?://', ''
    $h = $h -replace '[/?#].*$', ''
    $h = $h -replace ':[0-9]+$', ''
    "$h`t$url"
}
$hostMap = @($hostMap | Sort-Object -Unique)
Write-Lines -Path $HostMapFile -Lines $hostMap

# ============================================================
# Summary
# ============================================================

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "[OK] Reconnaissance completed successfully" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan

Write-Host ""
Write-Host "Targets" -ForegroundColor Blue
Write-Host "  Subdomains              : $(Get-LineCount $SubdomainsFile)"
Write-Host "  Crawler targets         : $(Get-LineCount $CrawlerTargetsFile)"

Write-Host ""
Write-Host "Discovery" -ForegroundColor Blue
Write-Host "  gau                     : $(Format-ToolCount $RunGau $GauFile)"
Write-Host "  urlfinder               : $(Format-ToolCount $RunUrlFinder $UrlfinderFile)"
Write-Host "  Katana                  : $(Format-ToolCount $RunKatana $KatanaFile)"
Write-Host "  GoSpider                : $(Format-ToolCount $RunGoSpider $GospiderFile)"

Write-Host ""
Write-Host "Processed" -ForegroundColor Blue
Write-Host "  Raw unique URLs         : $(Get-LineCount $RawAllUrlsFile)"
Write-Host "  In-scope URLs           : $(Get-LineCount $InScopeFile)"
Write-Host "  Clean URLs              : $(Get-LineCount $CleanFile)"

Write-Host ""
Write-Host "Categories" -ForegroundColor Blue
Write-Host "  Parameter URLs          : $(Get-LineCount $ParamsFile)"
Write-Host "  JavaScript              : $(Get-LineCount $JsFile)"
Write-Host "  JSON                    : $(Get-LineCount $JsonFile)"
Write-Host "  XML                     : $(Get-LineCount $XmlFile)"
Write-Host "  API endpoints           : $(Get-LineCount $ApiFile)"
Write-Host "  Auth endpoints          : $(Get-LineCount $AuthFile)"
Write-Host "  Interesting endpoints   : $(Get-LineCount $InterestingFile)"
Write-Host "  Sensitive candidates    : $(Get-LineCount $SensitiveFile)"

Write-Host ""
Write-Host "Output" -ForegroundColor Blue
Write-Host "  $OutputDir\"
Write-Host "  |-- raw\"
Write-Host "  |-- processed\"
Write-Host "  `-- logs\"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
