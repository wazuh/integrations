# aw-export.ps1 (v2) - sends finished ActivityWatch events to a JSON log read by the Wazuh agent
# Runs as SYSTEM from the scheduled task "AW-Wazuh-Export" (every 5 or 10 minutes).
#
# v2 changes:
#  - No duplicates: each event is sent once, when it is finished (tracked by event ID per bucket).
#    The event still in progress is sent on a later run, with its final duration.
#  - New fields: aw_user (signed-in user), aw_end (end time), aw_domain (website, web events only).
#  - App/title are under "aw_data"; duration in seconds is "aw_duration" (mapped as a number).

$IncludeTitles = $true   # $false = do not send window titles and full URLs (privacy); domains are still sent

$dir    = 'C:\ProgramData\AW-Wazuh'
$out    = Join-Path $dir 'activitywatch.json'
$state  = Join-Path $dir 'state.json'        # last exported event ID per bucket
$legacy = Join-Path $dir 'last_sync.txt'     # written by the previous script version
$api    = 'http://localhost:5600/api/0'
$utf8   = New-Object System.Text.UTF8Encoding($false)   # UTF-8 without BOM
$inv    = [Globalization.CultureInfo]::InvariantCulture
New-Item -ItemType Directory -Force -Path $dir | Out-Null

# Keep the log below 50 MB
if ((Test-Path $out) -and ((Get-Item $out).Length -gt 50MB)) { Move-Item $out "$out.old" -Force }

function ConvertTo-UtcOffset($value) {
    if ($value -is [datetime]) { return [datetimeoffset]$value.ToUniversalTime() }
    return [datetimeoffset]::Parse([string]$value, $inv).ToUniversalTime()
}

# Last exported event ID per bucket
$last = @{}
if (Test-Path $state) {
    try {
        (Get-Content $state -Raw | ConvertFrom-Json).PSObject.Properties |
            ForEach-Object { $last[$_.Name] = [long]$_.Value }
    } catch { }
}

# First run: continue where the previous script version stopped, otherwise send the last 24 hours
$since = (Get-Date).ToUniversalTime().AddHours(-24)
if (-not (Test-Path $state) -and (Test-Path $legacy)) {
    try { $since = (ConvertTo-UtcOffset (Get-Content $legacy -Raw).Trim()).UtcDateTime } catch { }
}

try   { $buckets = Invoke-RestMethod "$api/buckets/" -TimeoutSec 5 }
catch { exit 0 }   # nobody signed in, or ActivityWatch not running

$user = $null
try { $user = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName } catch { }
if (-not $user) { $user = 'unknown' }

$from = [uri]::EscapeDataString((Get-Date).ToUniversalTime().AddHours(-24).ToString('o', $inv))

foreach ($b in $buckets.PSObject.Properties.Value) {
    if ($b.type -notin 'currentwindow', 'afkstatus', 'web.tab.current') { continue }
    try { $raw = Invoke-RestMethod "$api/buckets/$($b.id)/events?start=$from" -TimeoutSec 30 }
    catch { continue }
    $events = @($raw | Sort-Object { [long]$_.id })
    if ($events.Count -lt 2) { continue }

    $prev = -1
    if ($last.ContainsKey($b.id)) { $prev = $last[$b.id] }
    if ($prev -gt [long]$events[-1].id) { $prev = -1 }   # ActivityWatch database was reset

    # The newest event can still grow, so it is sent on a later run once it is finished
    foreach ($e in $events[0..($events.Count - 2)]) {
        $id = [long]$e.id
        if ($prev -ge 0 -and $id -le $prev) { continue }
        $ts = ConvertTo-UtcOffset $e.timestamp
        if ($prev -lt 0 -and $ts.UtcDateTime -lt $since) { $last[$b.id] = $id; continue }

        $data   = $e.data
        $domain = $null
        if ($data.PSObject.Properties['url'] -and $data.url) {
            try { $domain = ([uri]$data.url).Host } catch { }
        }
        if (-not $IncludeTitles) {
            foreach ($p in 'title', 'url') {
                if ($data.PSObject.Properties[$p]) { $data.$p = '(hidden)' }
            }
        }

        $dur  = [math]::Round([double]$e.duration, 1)
        $line = [ordered]@{
            aw_source = 'activitywatch'
            aw_type   = $b.type
            aw_bucket = $b.id
            aw_user   = $user
            aw_time   = $ts.ToString('o', $inv)
            aw_end    = $ts.AddSeconds($dur).ToString('o', $inv)
            aw_duration = $dur
            aw_data   = $data
        }
        if ($domain) { $line.aw_domain = $domain }

        $json = $line | ConvertTo-Json -Compress -Depth 5
        [IO.File]::AppendAllText($out, $json + "`n", $utf8)
        $last[$b.id] = $id
    }
}

$last | ConvertTo-Json | Set-Content -Path $state
