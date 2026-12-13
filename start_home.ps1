param(
    [ValidateRange(1024, 65535)][int]$Port = 8020,
    [switch]$Seed,
    [switch]$LoadIncident,
    [switch]$OpenBrowser
)

$ErrorActionPreference = 'Stop'

function Test-DemoReady($client, $url) {
    try {
        $health = $client.GetStringAsync("${url}healthz").GetAwaiter().GetResult() | ConvertFrom-Json
        return $health.ok -eq $true -and $health.mock_inventory -eq $true -and $health.auto_refresh -eq $false
    } catch {
        return $false
    }
}

$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'Set up the virtual environment using docs/HOME.md.'
}

$dataDir = Join-Path $PSScriptRoot 'runtime\home-demo'
$child = [System.Diagnostics.ProcessStartInfo]::new()
$child.FileName = $python
$child.WorkingDirectory = $PSScriptRoot
$child.UseShellExecute = $false

foreach ($name in @($child.EnvironmentVariables.Keys)) {
    if ($name -match '^(EW_|SECRET__|CLAUDE|ANTHROPIC|PYTHON)|^(SECRETS_DIR|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|SSL_CERT_FILE|SSL_CERT_DIR)$') {
        $child.EnvironmentVariables.Remove($name)
    }
}
$child.EnvironmentVariables['EW_HOME_DEMO'] = '1'
$child.EnvironmentVariables['EW_MOCK_INVENTORY'] = 'true'
$child.EnvironmentVariables['EW_AUTO_REFRESH'] = 'false'
$child.EnvironmentVariables['EW_DATA_DIR'] = $dataDir
$child.EnvironmentVariables['EW_DB_PATH'] = Join-Path $dataDir 'demo.db'
$child.EnvironmentVariables['EW_VM_CACHE_DIR'] = Join-Path $dataDir 'vm-cache'
$child.EnvironmentVariables['EW_OPERATOR'] = 'Demo Operator'
$child.EnvironmentVariables['EW_PORT'] = [string]$Port
$child.EnvironmentVariables['PYTHON_KEYRING_BACKEND'] = 'keyring.backends.null.Keyring'

if ($Seed -and $LoadIncident) {
    throw 'Use -Seed to create the demo, then -LoadIncident to load the example incident.'
}
if ($Seed) {
    if (Test-Path -LiteralPath $child.EnvironmentVariables['EW_DB_PATH']) {
        throw 'The home demo database already exists. Start without -Seed to open it.'
    }
    $child.Arguments = '-m seed.mock_assets'
} else {
    if (!(Test-Path -LiteralPath $child.EnvironmentVariables['EW_DB_PATH'])) {
        throw 'Run .\start_home.ps1 -Seed once to create the fictional estate.'
    }
    $child.Arguments = if ($LoadIncident) { '-m seed.incident_demo' } else { '-m app.main' }
}

$url = "http://127.0.0.1:$Port/"
$client = $null
$process = $null
try {
    if ($OpenBrowser -and !$Seed -and !$LoadIncident) {
        Add-Type -AssemblyName System.Net.Http
        $handler = [System.Net.Http.HttpClientHandler]::new()
        $handler.UseProxy = $false
        $handler.AllowAutoRedirect = $false
        $client = [System.Net.Http.HttpClient]::new($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(2)
        if (Test-DemoReady $client $url) {
            Start-Process $url
            exit 0
        }
    }

    $process = [System.Diagnostics.Process]::Start($child)
    if ($client) {
        $deadline = [DateTime]::UtcNow.AddSeconds(45)
        while (!$process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
            if ((Test-DemoReady $client $url) -and !$process.HasExited) {
                Start-Process $url -ErrorAction Continue
                break
            }
            Start-Sleep -Milliseconds 300
        }
        if (!$process.HasExited -and [DateTime]::UtcNow -ge $deadline) {
            Write-Warning "The dashboard is still starting. Open $url when the server reports that it is ready."
        }
    }
    $process.WaitForExit()
    exit $process.ExitCode
} finally {
    if ($client) { $client.Dispose() }
    if ($process) { $process.Dispose() }
}
