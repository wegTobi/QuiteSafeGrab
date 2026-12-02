# Kleine Windows-Haertungen fuer Quite Safe Grab. Ohne Schalter nur ein BERICHT (aendert nichts).
#   powershell -ExecutionPolicy Bypass -File .\haertung.ps1
#   powershell -ExecutionPolicy Bypass -File .\haertung.ps1 -Storage D:\QuiteSafeGrabDaten
#   powershell -ExecutionPolicy Bypass -File .\haertung.ps1 -DisableShellHistory -DisableRecentFiles
#   powershell -ExecutionPolicy Bypass -File .\haertung.ps1 -ExcludeFromSearch -DisableThumbnails -ClearRecentFiles
# Keine Adminrechte noetig. Jede Aenderung ist einzeln zuschaltbar und wird angezeigt.
#   -Storage <Ordner>     Speicherort setzen und samt Inhalt von der Windows-Suche ausnehmen
#   -ExcludeFromSearch    nur den Inhalt des aktuellen Speicherorts von der Windows-Suche ausnehmen
#   -DisableShellHistory  PowerShell speichert keine Befehle (mit Links) mehr
#   -DisableRecentFiles   Windows merkt sich keine zuletzt geoeffneten Dateien mehr (Explorer, Start, Sprunglisten)
#   -ClearRecentFiles     vorhandene Liste "Zuletzt verwendet" und Sprunglisten ALLER Programme loeschen
#   -DisableThumbnails    Explorer zeigt nur Symbole statt Vorschaubildern (gilt fuer alle Ordner)
param(
  [string]$Storage = '',
  [switch]$ExcludeFromSearch,
  [switch]$DisableShellHistory,
  [switch]$DisableRecentFiles,
  [switch]$ClearRecentFiles,
  [switch]$DisableThumbnails
)
$ErrorActionPreference = 'Stop'
$config = Join-Path $PSScriptRoot 'config.toml'
if (-not (Test-Path -LiteralPath $config)) { throw 'config.toml fehlt.' }

function Expand-Storage([string]$p) { if ($p -eq '~' -or $p.StartsWith('~/') -or $p.StartsWith('~\')) { $p = $env:USERPROFILE + $p.Substring(1) }; [IO.Path]::GetFullPath($p) }
# OneDrive- und Verknuepfungspruefung gibt es getrennt auch in setup.ps1 (Frage 2) und grab.py (secure_directory).
function Under-OneDrive([string]$path) {
  foreach ($root in @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial) | Where-Object { $_ }) {
    if ($path.TrimEnd('\').StartsWith($root.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { return $true }
  }
  return ($path -match '\\OneDrive[^\\]*\\')
}
function Current-Storage {
  $m = [regex]::Match([IO.File]::ReadAllText($config), '(?m)^\s*storage\s*=\s*(?:"([^"]*)"|''([^'']*)'')')
  if (-not $m.Success) { throw 'storage in config.toml nicht lesbar.' }
  if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
}
function Has-Reparse([string]$path) {
  $p = $path
  while ($p -and (Test-Path -LiteralPath $p)) {
    if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
    $p = Split-Path $p -Parent
  }
  return $false
}
# Ordner UND Inhalt markieren: "attrib +I <Ordner> /S /D" traefe nur Eintraege, die selbst so heissen.
# Neue Dateien und Unterordner erben das Attribut danach von selbst (grab.py setzt es zusaetzlich).
function Exclude-FromSearch([string]$path) {
  $item = Get-Item -LiteralPath $path -Force
  $item.Attributes = $item.Attributes -bor [IO.FileAttributes]::NotContentIndexed
  & attrib.exe +I (Join-Path $path '*') /S /D | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Host "WARNUNG: attrib meldete Exitcode $LASTEXITCODE - einzelne Dateien evtl. nicht markiert." }
}
function Unmarked-Count([string]$path) {
  @(Get-ChildItem -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue |
    Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::NotContentIndexed) -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }).Count
}
# Eintraege der Windows-Suche unter dem Speicherort (nur lokale Abfrage des Suchdienstes, nichts geht ins Netz).
function Index-Count([string]$path) {
  try {
    $c = New-Object -ComObject ADODB.Connection
    $c.Open("Provider=Search.CollatorDSO;Extended Properties='Application=Windows';")
    try {
      $scope = 'file:' + $path.TrimEnd('\').Replace('\', '/').Replace("'", "''")
      $rs = $c.Execute("SELECT System.ItemUrl FROM SYSTEMINDEX WHERE SCOPE='$scope'")
      $n = 0
      while (-not $rs.EOF -and $n -lt 100000) { $n++; $rs.MoveNext() }
      return $n
    } finally { $c.Close() }
  } catch { return $null }
}
$recentDirs = @((Join-Path $env:APPDATA 'Microsoft\Windows\Recent'),
                (Join-Path $env:APPDATA 'Microsoft\Windows\Recent\AutomaticDestinations'),
                (Join-Path $env:APPDATA 'Microsoft\Windows\Recent\CustomDestinations'))
$advanced = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'

# ---- Aenderungen
if ($Storage) {
  $target = Expand-Storage $Storage
  if (Under-OneDrive $target) { throw "Speicherort liegt in OneDrive ($target) - wuerde synchronisiert. Anderen Ordner waehlen." }
  if (-not (Test-Path -LiteralPath $target)) { New-Item -ItemType Directory -Path $target | Out-Null }
  if (Has-Reparse $target) { throw "Pfad enthaelt eine Verknuepfung/Junction/Cloud-Platzhalter: $target" }
  Exclude-FromSearch $target   # nicht in den Windows-Suchindex (erbt auf neue Dateien)
  $text = [IO.File]::ReadAllText($config)
  $line = "storage = '" + $target.Replace("'", '') + "'"
  $new = [regex]::Replace($text, '(?m)^\s*storage\s*=.*$', [Text.RegularExpressions.MatchEvaluator]{ param($m) $line }, 1)
  [IO.File]::WriteAllText($config, $new, (New-Object Text.UTF8Encoding($true)))
  Write-Host "Speicherort gesetzt: $target (nicht indiziert). config.toml aktualisiert."
}
if ($ExcludeFromSearch -and -not $Storage) {
  $target = Expand-Storage (Current-Storage)
  if (-not (Test-Path -LiteralPath $target)) { throw "Speicherort existiert noch nicht: $target" }
  if (Has-Reparse $target) { throw "Pfad enthaelt eine Verknuepfung/Junction/Cloud-Platzhalter: $target" }
  Exclude-FromSearch $target
  Write-Host "Speicherort samt Inhalt von der Windows-Suche ausgenommen: $target"
}
if ($DisableShellHistory) {
  $profilePath = $PROFILE.CurrentUserCurrentHost
  $marker = '# Quite Safe Grab: keine PowerShell-Befehlshistorie speichern'
  if (-not (Test-Path -LiteralPath $profilePath)) { New-Item -ItemType File -Path $profilePath -Force | Out-Null }
  if (-not (Select-String -LiteralPath $profilePath -SimpleMatch $marker -Quiet)) {
    Add-Content -LiteralPath $profilePath -Value ("`r`n" + $marker + "`r`nSet-PSReadLineOption -HistorySaveStyle SaveNothing")
    Write-Host "PowerShell-Profil ergaenzt: $profilePath (gilt fuer neue Fenster; bestehende Historie bleibt, ggf. selbst loeschen)."
  } else { Write-Host 'PowerShell-Verlauf ist bereits abgeschaltet.' }
}
if ($DisableRecentFiles) {
  $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer'
  Set-ItemProperty -Path $key -Name ShowRecent -Value 0 -Type DWord
  Set-ItemProperty -Path $key -Name ShowFrequent -Value 0 -Type DWord
  # ShowRecent/ShowFrequent blenden nur aus; Start_TrackDocs = 0 verhindert das Aufzeichnen selbst
  # (Liste "Zuletzt verwendet", Start und Sprunglisten aller Programme, z. B. des Videoplayers).
  Set-ItemProperty -Path $advanced -Name Start_TrackDocs -Value 0 -Type DWord
  Write-Host 'Explorer/Start/Sprunglisten: zuletzt verwendete Dateien werden nicht mehr aufgezeichnet (Neustart des Explorers/Anmeldung noetig).'
}
if ($ClearRecentFiles) {
  $n = 0
  foreach ($dir in $recentDirs) {
    if (-not (Test-Path -LiteralPath $dir)) { continue }
    if (Has-Reparse $dir) { Write-Host "Uebersprungen (Verknuepfung): $dir"; continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue)) {
      try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $n++ } catch { }
    }
  }
  Write-Host "Zuletzt verwendet/Sprunglisten: $n Eintraege geloescht (gerade benutzte koennen gesperrt bleiben)."
  Write-Host '  Eigene Verlaufslisten einzelner Programme (z. B. VLC "Zuletzt geoeffnet") dort selbst leeren.'
}
if ($DisableThumbnails) {
  Set-ItemProperty -Path $advanced -Name IconsOnly -Value 1 -Type DWord
  Write-Host 'Explorer: nur Symbole, keine Vorschaubilder mehr (Neustart des Explorers/Anmeldung noetig).'
  Write-Host '  Schon gespeicherte Vorschaubilder: Datentraegerbereinigung (cleanmgr) -> "Miniaturansichten" loeschen.'
}

# ---- Bericht
Write-Host ''
Write-Host '=== Bericht ==='
$stor = Expand-Storage (Current-Storage)
Write-Host "Speicherort: $stor"
Write-Host ("  in OneDrive:        " + $(if (Under-OneDrive $stor) { 'JA  <- wird synchronisiert; -Storage <Ordner> verwenden' } else { 'nein' }))
Write-Host ("  Verknuepfung im Pfad: " + $(if (Has-Reparse $stor) { 'JA  <- Quite Safe Grab verweigert den Start' } else { 'nein' }))
if (Test-Path -LiteralPath $stor) {
  $ni = ((Get-Item -LiteralPath $stor -Force).Attributes -band [IO.FileAttributes]::NotContentIndexed) -ne 0
  $um = Unmarked-Count $stor
  Write-Host ("  vom Suchindex ausgenommen: " + $(if ($ni -and $um -eq 0) { 'ja' } elseif ($ni) { "nur teilweise ($um Eintraege ohne Markierung)  <- -ExcludeFromSearch" } else { 'NEIN  <- Dateinamen landen im Windows-Suchindex; -ExcludeFromSearch' }))
  $ic = Index-Count $stor
  if ($null -eq $ic) { Write-Host '  Eintraege im Suchindex: nicht feststellbar (Windows-Suche aus?)' }
  else { Write-Host ("  Eintraege im Suchindex: $ic" + $(if ($ic -gt 0) { '  <- nach dem Markieren entfernt Windows sie nach und nach; sonst Indizierungsoptionen -> Erweitert -> Neu erstellen (Admin)' } else { '' })) }
} else { Write-Host '  (Ordner existiert noch nicht)' }
try {
  $h = Get-PSReadLineOption
  Write-Host ("PowerShell-Verlauf: " + $h.HistorySaveStyle + $(if ($h.HistorySaveStyle -ne 'SaveNothing') { '  <- Befehle mit URLs werden gespeichert; -DisableShellHistory' } else { '' }))
} catch { Write-Host 'PowerShell-Verlauf: nicht feststellbar' }
$r = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer' -ErrorAction SilentlyContinue
Write-Host ("Zuletzt verwendete Dateien (Explorer): " + $(if ($r -and $r.ShowRecent -eq 0) { 'aus' } else { 'an  <- -DisableRecentFiles' }))
$a = Get-ItemProperty $advanced -ErrorAction SilentlyContinue
Write-Host ("Aufzeichnung zuletzt verwendeter Dateien/Sprunglisten: " + $(if ($a -and $a.Start_TrackDocs -eq 0) { 'aus' } else { 'an  <- -DisableRecentFiles' }))
$rc = 0; foreach ($dir in $recentDirs) { if (Test-Path -LiteralPath $dir) { $rc += @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue).Count } }
Write-Host ("  gespeicherte Eintraege (Zuletzt verwendet + Sprunglisten): $rc" + $(if ($rc -gt 0) { '  <- -ClearRecentFiles' } else { '' }))
Write-Host ("Vorschaubilder im Explorer: " + $(if ($a -and $a.IconsOnly -eq 1) { 'aus (nur Symbole)' } else { 'an  <- Videobilder landen im Vorschau-Cache (thumbcache); -DisableThumbnails' }))
# Wie setup.ps1 (Abschnitt 3): eigene Laufzeit = .\python mit einer ._pth-Datei.
$own = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'python') -Filter 'python*._pth' -File -ErrorAction SilentlyContinue).Count -gt 0
Write-Host ("Eigene Python-Laufzeit (.\python) fuer die Firewallregeln: " + $(if ($own) { 'ja' } else { 'NEIN - setup.ps1 noch nicht ausgefuehrt' }))
Write-Host 'Nur manuell moeglich: WLAN -> Einstellungen -> "Zufaellige Hardwareadressen" fuer dein Netz einschalten (Windows 10/11).'
Write-Host 'Nicht aenderbar: Defender/SmartScreen-Abfragen, Windows-Diagnosedaten, Prefetch (Systemweit).'
