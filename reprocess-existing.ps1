<#
============================================================
 Reprocess-UrlRecon.ps1

 Re-runs ONLY the merge/scope/classification stage on an
 output folder that a previous run of url-recon.ps1 already
 produced. It does NOT re-run gau / urlfinder / katana /
 gospider - it just re-reads the raw files they already wrote
 and redoes the merge + scope filter + classification, using
 the fast HashSet-based approach (no Sort-Object -Unique,
 no per-item Where-Object regex).

Usage:
    .\Reprocess-UrlRecon.ps1 -OutputDir .\url_recon_20260903_120000

Expected folder layout (exactly what url-recon.ps1 creates):
    <OutputDir>\
      processed\subdomains.txt
      raw\gau.txt
      raw\urlfinder.txt
      raw\katana.txt
      raw\gospider.txt

Any of the four raw files can be missing - it will just use
whichever ones exist and warn about the rest.

Run it with:
    pwsh -File .\Reprocess-UrlRecon.ps1 -OutputDir <path>
or:
    powershell -ExecutionPolicy Bypass -File .\Reprocess-UrlRecon.ps1 -OutputDir <path>
============================================================
#>

param(
    [Parameter(Mandatory = $true, Position = 0, HelpMessage = "Path to the existing url_recon_* output folder")]
    [string]$OutputDir
)

$ErrorActionPreference = 'Continue'

# ============================================================
# Output helpers
# ============================================================

function Write-Info     { param([string]$Message) Write-Host "[*] $Message" -ForegroundColor Blue }
function Write-Success  { param([string]$Message) Write-Host "[+] $Message" -ForegroundColor Green }
function Write-Warn     { param([string]$Message) Write-Host "[!] $Message" -ForegroundColor Yellow }
function Write-ErrorMsg { param([string]$Message) Write-Host "[-] $Message" -ForegroundColor Red }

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

function Get-UniqueSorted {
    param([System.Collections.Generic.List[string]]$Lines)
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($l in $Lines) {
        if ($set.Add($l)) { $out.Add($l) }
    }
    $arr = $out.ToArray()
    [System.Array]::Sort($arr, [System.StringComparer]::Ordinal)
    return $arr
}

function Get-UrlHost {
    param([string]$Url)
    try {
        return ([System.Uri]$Url).Host.ToLowerInvariant()
    } catch {
        return $null
    }
}

# ============================================================
# Validate folder + locate existing files
# ============================================================

if (-not (Test-Path -LiteralPath $OutputDir -PathType Container)) {
    Write-ErrorMsg "Folder not found: $OutputDir"
    exit 1
}

$RawDir       = Join-Path $OutputDir 'raw'
$ProcessedDir = Join-Path $OutputDir 'processed'

if (-not (Test-Path -LiteralPath $ProcessedDir -PathType Container)) {
    Write-ErrorMsg "Expected a 'processed' subfolder inside $OutputDir - are you sure this is a url-recon.ps1 output folder?"
    exit 1
}

$SubdomainsFile = Join-Path $ProcessedDir 'subdomains.txt'
if (-not (Test-Path -LiteralPath $SubdomainsFile -PathType Leaf)) {
    Write-ErrorMsg "Missing $SubdomainsFile - cannot rebuild the scope filter without it."
    exit 1
}

$GauFile       = Join-Path $RawDir 'gau.txt'
$UrlfinderFile = Join-Path $RawDir 'urlfinder.txt'
$KatanaFile    = Join-Path $RawDir 'katana.txt'
$GospiderFile  = Join-Path $RawDir 'gospider.txt'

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

$UroAvailable = $false
if (Get-Command uro -ErrorAction SilentlyContinue) {
    $UroAvailable = $true
    Write-Success "uro found"
} else {
    Write-Warn "uro not found - using basic deduplication for the clean-URL step"
}

$normalized = @(Get-Content -LiteralPath $SubdomainsFile | Where-Object { $_ -ne '' })
Write-Success "Loaded $($normalized.Count) subdomains from $SubdomainsFile"

$mergeCandidates = @()
foreach ($f in @($GauFile, $UrlfinderFile, $KatanaFile, $GospiderFile)) {
    if (Test-Path -LiteralPath $f -PathType Leaf) {
        $sizeMb = [math]::Round((Get-Item -LiteralPath $f).Length / 1MB, 1)
        Write-Success "Found $(Split-Path -Leaf $f) ($sizeMb MB)"
        $mergeCandidates += $f
    } else {
        Write-Warn "Missing $f - skipping it (existing results from that tool won't be included)"
    }
}

if ($mergeCandidates.Count -eq 0) {
    Write-ErrorMsg "None of gau.txt / urlfinder.txt / katana.txt / gospider.txt were found under $RawDir"
    exit 1
}

# ============================================================
# Merge + Scope + Classification (fast path)
# ============================================================

Write-Host ""
Write-Info "Merging existing raw files..."

$rawLines = [System.Collections.Generic.List[string]]::new()
foreach ($f in $mergeCandidates) {
    foreach ($line in [System.IO.File]::ReadLines($f)) {
        if ($line.StartsWith('http://') -or $line.StartsWith('https://')) {
            $rawLines.Add($line)
        }
    }
}

$allUrlsRaw = Get-UniqueSorted -Lines $rawLines
Write-Lines -Path $RawAllUrlsFile -Lines $allUrlsRaw
Write-Success "Raw unique URLs: $($allUrlsRaw.Count)"

Write-Info "Applying scope filter..."

$allowedHosts = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($s in $normalized) { [void]$allowedHosts.Add($s.Trim().ToLowerInvariant()) }

$inScopeList = [System.Collections.Generic.List[string]]::new()
foreach ($url in $allUrlsRaw) {
    $h = Get-UrlHost -Url $url
    if ($h -and $allowedHosts.Contains($h)) {
        $inScopeList.Add($url)
    }
}
$inScope = Get-UniqueSorted -Lines $inScopeList
Write-Lines -Path $InScopeFile -Lines $inScope
Write-Success "In-scope URLs: $($inScope.Count)"

if ($UroAvailable) {
    Write-Info "Normalizing URLs with uro..."
    $cleanLines = Get-Content -LiteralPath $InScopeFile | & uro
    Write-Lines -Path $CleanFile -Lines $cleanLines
} else {
    Copy-Item -LiteralPath $InScopeFile -Destination $CleanFile -Force
}
$CleanCount = Get-LineCount -Path $CleanFile
Write-Success "Clean URLs: $CleanCount"

Write-Info "Classifying URLs..."

$reJs          = [regex]::new('\.js([?#]|$)', 'Compiled')
$reJson        = [regex]::new('\.json([?#]|$)', 'Compiled')
$reXml         = [regex]::new('\.xml([?#]|$)', 'Compiled')
$reApi         = [regex]::new('/(api|apis|rest|graphql|v[0-9]+)(/|[?#]|$)', 'Compiled')
$reAuth        = [regex]::new('/(login|logout|signin|signout|oauth|authorize|authentication|auth|sso|token|session|password|reset)(/|[?#]|$)', 'Compiled')
$reInteresting = [regex]::new('/(admin|administrator|dashboard|internal|private|debug|test|dev|development|staging|swagger|openapi|actuator|metrics)(/|[?#]|$)', 'Compiled')
$reSensitive1  = [regex]::new('(^|/)(\.env|\.git|\.htaccess|\.htpasswd|config|configuration|settings|credentials|secrets?)([/?#]|$)', 'Compiled')
$reSensitive2  = [regex]::new('\.(conf|config|ini|bak|backup|old|sql|sqlite|db|yaml|yml|toml|log)([?#]|$)', 'Compiled')

$all = [System.Collections.Generic.List[string]]::new()
foreach ($line in [System.IO.File]::ReadLines($CleanFile)) { $all.Add($line) }

$paramsList      = [System.Collections.Generic.List[string]]::new()
$jsList          = [System.Collections.Generic.List[string]]::new()
$jsonList        = [System.Collections.Generic.List[string]]::new()
$xmlList         = [System.Collections.Generic.List[string]]::new()
$apiList         = [System.Collections.Generic.List[string]]::new()
$authList        = [System.Collections.Generic.List[string]]::new()
$interestingList = [System.Collections.Generic.List[string]]::new()
$sensitiveList   = [System.Collections.Generic.List[string]]::new()
$hostMapList     = [System.Collections.Generic.List[string]]::new()

foreach ($u in $all) {
    if ($u.Contains('?')) { $paramsList.Add($u) }
    if ($reJs.IsMatch($u)) { $jsList.Add($u) }
    if ($reJson.IsMatch($u)) { $jsonList.Add($u) }
    if ($reXml.IsMatch($u)) { $xmlList.Add($u) }
    if ($reApi.IsMatch($u)) { $apiList.Add($u) }
    if ($reAuth.IsMatch($u)) { $authList.Add($u) }
    if ($reInteresting.IsMatch($u)) { $interestingList.Add($u) }
    if ($reSensitive1.IsMatch($u) -or $reSensitive2.IsMatch($u)) { $sensitiveList.Add($u) }

    $h = Get-UrlHost -Url $u
    if ($h) { $hostMapList.Add("$h`t$u") }
}

Write-Lines -Path $ParamsFile      -Lines (Get-UniqueSorted -Lines $paramsList)
Write-Lines -Path $JsFile          -Lines (Get-UniqueSorted -Lines $jsList)
Write-Lines -Path $JsonFile        -Lines (Get-UniqueSorted -Lines $jsonList)
Write-Lines -Path $XmlFile         -Lines (Get-UniqueSorted -Lines $xmlList)
Write-Lines -Path $ApiFile         -Lines (Get-UniqueSorted -Lines $apiList)
Write-Lines -Path $AuthFile        -Lines (Get-UniqueSorted -Lines $authList)
Write-Lines -Path $InterestingFile -Lines (Get-UniqueSorted -Lines $interestingList)
Write-Lines -Path $SensitiveFile   -Lines (Get-UniqueSorted -Lines $sensitiveList)
Write-Lines -Path $HostMapFile     -Lines (Get-UniqueSorted -Lines $hostMapList)

# ============================================================
# Summary
# ============================================================

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "[OK] Reprocessing completed successfully" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan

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
Write-Host "Output written into: $ProcessedDir" -ForegroundColor Blue
Write-Host "============================================================" -ForegroundColor Cyan
