# Quite Safe Grab – Technische Details

Ausführliche Beschreibung für Fortgeschrittene. Die Kurzanleitung steht in der [README](../README.md).

*Quite safe* – ziemlich sicher, aber ehrlich nie hundertprozentig. (Und möglichst *quiet*.)

Archivwerkzeug für Videos, die **gemeinfrei oder frei lizenziert** sind (zum Beispiel Creative Commons, Open Movies, eigene Aufnahmen). Quite Safe Grab lädt einzelne Videos von direkten Adressen, HLS-Streams sowie VOE-, MixDrop-, Streamtape-, DoodStream-, Filemoon- und Firestream-Links und speichert sie unverändert (verlustfreier Remux mit FFmpeg).

Der Download läuft **nur, wenn dein VPN nachweislich aktiv ist**. Vor jedem Schritt prüft Quite Safe Grab Adapter, Firewallregeln, öffentliche IP, IPv6 und DNS-Ausgang. Ist etwas unklar, bricht es ab (Exitcode 2), statt ungeschützt weiterzumachen.

> **Bitte beachten:** Lade nur Inhalte, die du laden darfst. Quite Safe Grab umgeht keinen Kopierschutz und keine Anmeldung. Anonymität ist **nicht** garantiert: Metadaten, Wasserzeichen und Kennungen in Bild und Ton bleiben erhalten, und Windows hinterlässt lokale Spuren.

## Voraussetzungen

- Windows 10 (ab 1803) oder Windows 11, 64 Bit (x64 oder ARM64)
- Ein VPN-Client mit eigenem Netzwerkadapter. Getestet mit dem **Proton VPN**-Windows-Client (Adapter `ProTUN`). Andere VPNs sind möglich, müssen aber in `config.toml` eingetragen werden (siehe unten).
- Etwa 400 MB freier Speicher und eine Internetverbindung für die Einrichtung.
- Ein bereits installiertes Python wird **nicht** gebraucht und nicht verändert.

## Einrichtung (einmalig, ca. 5 Minuten)

1. **ZIP herunterladen** von der Release-Seite (`QuiteSafeGrab-Windows-x.y.z.zip`) und in einen Ordner entpacken, der **nicht** in OneDrive liegt (z. B. `C:\Tools\QuiteSafeGrab`).
   Vorher: Rechtsklick auf die ZIP → Eigenschaften → unten „Zulassen“ anhaken → OK. Sonst warnt Windows bei jedem Skript.
2. **VPN verbinden** (Kill-Switch im VPN-Client einschalten wird empfohlen).
3. **Doppelklick auf `!Einrichten.cmd`.** Die Einrichtung
   - lädt eine eigene Python-Laufzeit (`python\`, ca. 10 MB) und FFmpeg (`tools\`, ca. 114 MB) – nur von fest eingetragenen Adressen (python.org, GitHub/gyan.dev), jede Datei per SHA256 geprüft; ein vorhandenes Python wird weder benutzt noch verändert,
   - fragt nur zwei Dinge: dein **Heimatland** (Vorschlag aus den Windows-Regionseinstellungen) und den **Speicherort**. Proton VPN erkennt sie selbst (sonst Auswahl des VPN-Adapters), den Browser wählt sie automatisch (Mullvad, sonst Edge), Internetanbieter kommen aus einer Ländervorgabe (DE/AT/CH; die Heimatland-Prüfung trägt den Schutz). Daraus entsteht `config.toml`,
   - legt auf Wunsch die **Netzsperre** an (Windows fragt einmal nach Administratorrechten: „Ja“; das zweite Fenster zeigt FERTIG und schließt sich selbst) und eine **Desktop-Verknüpfung** mit Logo,
   - sagt am Ende, welche Datei du startest.

Die Einrichtung kann **jederzeit erneut** gestartet werden: Sie erkennt die fertige Einrichtung, fragt nichts erneut (außer du möchtest Einstellungen ändern), sucht auf Wunsch eine **neue Version auf GitHub** und spielt sie ein, erneuert Python, FFmpeg und Abhängigkeiten nur bei Bedarf und prüft die Netzsperre.

Ohne Doppelklick geht es auch in PowerShell: `powershell -ExecutionPolicy Bypass -File .\setup.ps1` (Optionen: `-Reconfigure` Einstellungen neu abfragen, `-NoUpdateCheck`, `-Offline`, `-Defaults` ohne Fragen).

## Benutzung

### Oberfläche (empfohlen)

Doppelklick auf **`Oberflaeche-starten.cmd`** (oder `.\qsgrab.cmd ui`). Es öffnet sich ein Browserfenster mit:

- **Sicherheit:** Ampel für VPN-Adapter, Netzsperre, Selbsttest, IPv4-Ausgang, IPv6 und DNS-Ausgang, jeweils mit Ergebnis und Uhrzeit. „Jetzt prüfen“ testet alles ohne Download. Vor und nach jedem Download prüft Quite Safe Grab ohnehin automatisch.
- **Links hinzufügen:** ein Link pro Zeile, optional ein eigener Dateiname. Quite Safe Grab sucht sofort die **Titel aller neuen Links** (mit denselben Sicherheitsprüfungen wie vor einem Download) und zeigt sie in der Warteschlange an; nicht auflösbare Links werden schon jetzt als Fehler markiert. Danach „Start“ – wer schon während der Titelsuche „Start“ drückt, startet die Downloads direkt im Anschluss.
- **Aktuell:** Titel, Phase (Prüfen → Probe → Auflösen → Download → Remux → Abschluss), Fortschritt, Geschwindigkeit, Restzeit, Größe.
- **Warteschlange**, **fertige Videos** (mit „Ordner öffnen“) und ein **Protokoll**.

Beim Start prüft Quite Safe Grab einmal automatisch alles, die Ampel ist also sofort aktuell. Das schwarze Konsolenfenster offen lassen; schließen beendet Quite Safe Grab. Schließt du das QuiteSafeGrab-Browserfenster, beendet sich Quite Safe Grab nach wenigen Sekunden selbst (nie während eines Downloads). Öffne die Oberfläche immer über die Startdatei: Jeder Start hat eine neue Adresse und einen neuen Schlüssel, alte Lesezeichen funktionieren nicht.

**Welcher Browser?** Einstellung `ui_browser` in `config.toml`:

| Wert | Verhalten |
|---|---|
| `"auto"` (Vorgabe) | [Mullvad Browser](https://mullvad.net/browser), wenn installiert, sonst Microsoft Edge |
| `"mullvad"` | nur Mullvad Browser – ohne ihn startet die Oberfläche nicht |
| `"edge"` | immer Edge |

Empfohlen ist der Mullvad Browser: immer privat, keine Telemetrie, keine Synchronisierung. Quite Safe Grab startet ihn mit einem **eigenen Profil** im Ordner `.ui-profile\mullvad`, getrennt von deinem normalen Mullvad-Fenster. Beim ersten Mal richtet Quite Safe Grab dieses Profil kurz unsichtbar ein (Mullvad installiert dabei seine Erweiterungen); danach bleibt es bestehen, enthält aber keinen Verlauf, weil Mullvad immer privat surft. Edge wird als eigenes App-Fenster mit **eigenem, leerem Profil** gestartet (ohne Anmeldung, Sync und Erweiterungen); dieses Profil löscht Quite Safe Grab bei jedem Start und Ende. Dein normaler Browser bleibt in beiden Fällen unberührt.

Bleibt die Seite leer bzw. „Nicht geprüft“ und erscheint ein Hinweis zu JavaScript: Im QuiteSafeGrab-Mullvad-Fenster über das Schild-Symbol die Sicherheitsstufe „Standard“ wählen. Die Seite lädt nur Dateien von diesem PC.

**Datenschutz der Oberfläche:** Sie läuft nur auf diesem PC (`127.0.0.1`, zufälliger Port) und ist im Netz nicht erreichbar. Jede Anfrage braucht einen zufälligen Schlüssel, der bei jedem Start neu entsteht; fremde Webseiten im selben Browser können sie nicht steuern. Die Seite lädt nichts von außen (keine Schriften, Skripte oder Bilder aus dem Internet). Video-Adressen werden nur als Text angezeigt, nie als anklickbarer Link. Links und Warteschlange liegen nur im Arbeitsspeicher; gespeichert werden nur die letzten Prüfergebnisse (ohne Links) in `.state\ui-checks.json` im Speicherort. Diese Datei enthält **keine IP-Adressen**: Exit-IP, DNS-Ausgang, VPN-Adresse und IPv6-Adresse stehen nur in der Live-Anzeige; gespeichert werden Land, Betreiber, Quelle und Uhrzeit. Bricht ein Download hart ab (Absturz, Stromausfall), kann im Arbeitsordner `work\` eine Datei `media.json` mit den signierten Videoadressen zurückbleiben; sie wird beim nächsten Start gelöscht, sobald sie älter als 24 Stunden ist. Downloads und alle Sicherheitsprüfungen laufen unverändert im selben Programm wie auf der Kommandozeile.

### Kommandozeile

```powershell
.\qsgrab.cmd "https://beispiel.example/video.mp4"
.\qsgrab.cmd "https://beispiel.example/video.mp4" "Mein Dateiname"
.\qsgrab.cmd                      # ohne Adresse: interaktive Warteschlange
.\qsgrab.cmd --check-only         # nur alle Sicherheitsprüfungen, kein Download
Get-Content links.txt | .\qsgrab.cmd --preview   # nur Titel ermitteln (ein Link pro Zeile), kein Download
```

Adressen immer in Anführungszeichen setzen. Fertige Videos liegen in `%USERPROFILE%\Videos\QuiteSafeGrab\finished\` (änderbar über `storage`).

Exitcodes: 0 Erfolg · 1 Eingabe/Konfiguration/Abbruch · 2 Netzwerk/VPN (Sicherheitsabbruch) · 4 Download/Auflösung · 5 Remux/Metadaten.

## Häufige Meldungen

| Meldung | Bedeutung und Abhilfe |
|---|---|
| `VPN_ADAPTER_MISSING` | VPN ist nicht verbunden. Verbinden und erneut starten. |
| `FIREWALL_RULES_MISSING` | Die VPN-Adresse hat sich geändert (anderer Server-Typ/Protokoll) oder die Regeln fehlen. `.\qsgrab.cmd firewall apply` erneut ausführen. |
| `FIREWALL_SELFTEST_FAILED` | Eine Verbindung an der Firewall vorbei war möglich. `.\qsgrab.cmd firewall apply` erneut; bleibt es so, nicht weiter benutzen und ein Issue anlegen. |
| `DNS_GEO_FAILED` / `TUNNEL_STATUS_UNAVAILABLE` | Die Geodienste (am.i.mullvad.net, ipapi.co, ipinfo.io) haben nicht geantwortet oder drosseln. Ein paar Minuten warten oder einen anderen VPN-Server wählen. |
| `VOE_RESOLUTION_FAILED` | Video gelöscht, VOE-Seitenformat geändert oder Erreichbarkeitsproblem. Neue VOE-Spiegel-Domains werden automatisch akzeptiert (HTTPS/443, öffentliche Adresse, VOE-Pfadmuster). |
| `STREAMTAPE_RESOLUTION_FAILED` | Video gelöscht, Streamtape hat das Seitenformat geändert oder leitet auf eine neue Domain um. Neue Domain in `streamtape_hosts` in `config.toml` ergänzen. |
| `DOODSTREAM_RESOLUTION_FAILED` | Video gelöscht, DoodStream zeigt eine Prüfseite (Captcha; wird nicht umgangen) oder leitet auf eine neue Domain um. Neue Domain in `doodstream_hosts` in `config.toml` ergänzen. |
| `FILEMOON_RESOLUTION_FAILED` | Video gelöscht, Prüfseite (wird nicht umgangen) oder neue Domain: in `filemoon_hosts` ergänzen. Filemoon ist der einzige Dienst, der ein Sitzungs-Cookie der Seite nutzt – nur im Speicher, nur für Filemoon-Adressen, an yt-dlp und an die HLS-Playlist-Prüfung (curl) nur über die Standardeingabe und nur für den Host der Videoadresse. |
| `FIRESTREAM_RESOLUTION_FAILED` | Video gelöscht, Firestream hat seine Schnittstelle geändert, verlangt zusätzliche Angaben (werden nicht vorgetäuscht, siehe unten) oder nutzt eine neue Domain: in `firestream_hosts` ergänzen. |
| `FIRESTREAM_DIFFICULTY_TOO_HIGH` | Firestream verlangt eine schwerere Rechenaufgabe, als Quite Safe Grab rechnet (mehr als 32 Bits); die Meldung nennt den Wert. Wird nicht umgangen – später erneut versuchen. |
| `DR0PSTREAM_RESOLUTION_FAILED` | Video gelöscht, dr0pstream zeigt eine Prüfseite (Captcha/Turnstile; wird nicht umgangen), hat das Formular der Downloadseite geändert oder nutzt eine neue Domain: in `dr0pstream_hosts` ergänzen. |
| `FIRESTREAM_RESOLUTION_REJECTED` | Firestream hat die Auflösung abgelehnt (`ok: false`). Die Meldung nennt den Rohwert der Schwierigkeit und die Deutung (zum Beispiel „Schwierigkeit 5, gedeutet als 5 Bits“): So lässt sich später unterscheiden, ob Feldnamen oder Deutung nicht stimmen. |
| `COOKIE_SCOPE_INVALID` | Ein Sitzungs-Cookie hätte an eine Nicht-Filemoon-Adresse gehen sollen. Der Transfer wird verweigert. |
| `HOME_COUNTRY_DETECTED` / `BLOCKED_ORG` | Verkehr läuft sichtbar nicht über das VPN. Nicht weiter benutzen, VPN prüfen. |

**Neue VOE-Spiegel:** VOE wechselt die Domains regelmäßig. Quite Safe Grab akzeptiert neue Spiegel automatisch, solange sie HTTPS/443, eine öffentliche Adresse und ein VOE-Pfadmuster (`/e/<id>` oder `/<id>`) haben. `voe_hosts` in `config.toml` ist nur noch die Startliste bekannter Domains; ein manuelles Ergänzen ist normalerweise nicht nötig.

**Schnellere VOE-Downloads:** VOE drosselt jede Verbindung einzeln (Messung: ca. 0,4 MB/s je Verbindung). Direkte VOE-Videodateien lädt Quite Safe Grab deshalb in Stücken über mehrere Verbindungen gleichzeitig (`voe_connections` in `config.toml`, Vorgabe 27 ≈ 10 MB/s, `0` = aus). Es gelten dieselben Regeln wie sonst: nur HTTPS, nur öffentliche Adressen (auch nach Weiterleitungen), kein Proxy, keine Cookies, Prüfpunkt direkt davor. Jedes Stück wird geprüft (206, Bereich, ETag) und am Ende die Größe. Klappt etwas nicht, lädt Quite Safe Grab wie bisher über yt-dlp.

## Wie die Netzsperre funktioniert

Für die Programme des Downloaders legt `qsgrab.cmd firewall apply` je eine ausgehende **Blockregel** in der Windows-Firewall an: `python\python.exe` (die eigene Laufzeit von Quite Safe Grab), `tools\ffmpeg.exe`, `tools\ffprobe.exe` sowie `curl.exe` und `nslookup.exe` aus `System32`. Gesperrt ist jeder Verkehr, dessen Quelladresse weder die VPN-Adresse noch Loopback ist; IPv6 ist für diese Programme ganz gesperrt. Fällt das VPN aus, scheitert jede Verbindung sofort an der Firewall.

Vor jedem Prüfpunkt kontrolliert Quite Safe Grab Adapter, Regeln und Firewall-Profile. Beim ersten Start je VPN-Adresse (und wenn eine neue lokale Adresse auftaucht) folgt ein Selbsttest: Von jeder anderen lokalen Adresse aus muss ein Verbindungsversuch scheitern. Das Ergebnis wird unterschieden:
- **Blockiert** (mindestens eine Adresse von der Firewall abgewiesen): echter Nachweis, dass die Sperrregel greift – Ampel grün.
- **Nur „kein Weg ins Netz“** oder **keine weitere lokale Adresse**: kein Abbruch, denn auch so verlässt nichts das VPN – aber die Regel wurde dabei nicht berührt, ein Blockbeweis fehlt. Die Ampel wird gelb, die Konsole zeigt eine Warnung, oben steht „Geprüft – mit Einschränkung“.
Gibt eine Adresse dagegen einen offenen Weg frei, bricht Quite Safe Grab ab.

**Einordnung – private VPN-Adresse:** Die Adresse des VPN-Adapters ist fast immer privat (RFC 1918, z. B. `10.2.0.2` bei Proton). Dieselben Bereiche (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) nutzen auch Heimnetze. Dass der erkannte Adapter eine private Adresse hat, beweist deshalb nichts – weder, dass es ein VPN ist, noch, dass der Verkehr durch den Tunnel geht. Quite Safe Grab weist einmal je Lauf darauf hin, sperrt aber nicht. Was tatsächlich schützt: die Firewallregel, die genau an diese Adresse gebunden ist (Verkehr von jeder anderen Adresse wird blockiert), und die Prüfung der Exit-IP, die Land und Anbieter der öffentlichen Adresse gegen die Vorgaben abgleicht (kein Heimanbieter, erwartetes Land).

**Welche Dienste Quite Safe Grab fragt:** Die öffentliche IP und ihr Land/Anbieter kommen von `am.i.mullvad.net` (ersatzweise `ipapi.co`). Den DNS-Ausgang ermittelt eine DNS-Abfrage an Google (`o-o.myaddr.l.google.com`); Land/Anbieter dieser Adresse kommen von `ipapi.co`, bei Drosselung ersatzweise von `ipinfo.io`. Alle Abfragen laufen über das VPN, und keiner dieser Dienste erfährt, was du herunterlädst.

Wichtige Hinweise:

- **Nebenwirkung:** `curl.exe` und `nslookup.exe` sind Windows-Programme. Ohne VPN funktionieren sie auch außerhalb von Quite Safe Grab nicht mehr (mit VPN normal). Python-Programme außerhalb von Quite Safe Grab sind nicht betroffen.
- Die Regeln bleiben nach dem Beenden aktiv (wie ein Kill-Switch). Entfernen: `.\qsgrab.cmd firewall remove`. Status ohne Adminrechte: `.\qsgrab.cmd firewall status`.
- `firewall_enforce = false` schaltet die Erzwingung ab (nur noch Adapterprüfung, mit Warnung bei jedem Start). Nicht empfohlen.
- Gesperrt werden Programme, kein ganzer Netzbereich. Wer Administratorrechte hat, kann die Regeln ändern; gegen einen kompromittierten PC schützt das nicht.

**Restrisiko DNS-Rebinding:** Bevor eine Videoquelle, eine HLS-Playlist oder ein Weiterleitungsziel abgerufen wird, löst Quite Safe Grab den Hostnamen auf und verweigert das Ziel, wenn auch nur eine Adresse lokal, privat oder reserviert ist. Ein präparierter DNS-Server könnte aber beim ersten Mal eine öffentliche Adresse und kurz darauf `127.0.0.1` liefern. Was dagegen getan ist und was nicht:

- **Fest gebunden (curl):** Die Größenabfrage und die Prüfung der HLS-Playlists binden curl an genau die geprüften Adressen (`resolve` in der curl-Konfiguration auf der Standardeingabe, jeder Weiterleitungsschritt einzeln). curl fragt den DNS dann nicht noch einmal. Lässt sich ein Name nicht sicher binden, bricht Quite Safe Grab ab, statt ungebunden zu verbinden.
- **Nur erneut geprüft (yt-dlp):** yt-dlp lässt sich nicht an geprüfte Adressen binden und löst die Namen selbst noch einmal auf. Deshalb prüft Quite Safe Grab alle Videoquellen hinter dem letzten Prüfpunkt, unmittelbar vor jedem yt-dlp-Versuch. Die Lücke zwischen dieser Prüfung und der Verbindung von yt-dlp bleibt – sie ist kurz, aber nicht null. Dasselbe gilt für Segmente und Schlüssel, die yt-dlp aus einer HLS-Playlist lädt.
- **Nicht gebunden (Auflösung von VOE, MixDrop, Streamtape, DoodStream, Filemoon, Firestream, dr0pstream; paralleler VOE-Download):** Diese Schritte laufen mit Python (`urllib`) und prüfen Ziel und Weiterleitungsziele vor jedem Schritt, binden die Verbindung aber nicht an die geprüfte Adresse. Hier besteht dieselbe Lücke.
- **Was die Firewall trotzdem garantiert:** Jede Verbindung läuft weiter über `python.exe` oder `curl.exe` und damit nur über die VPN-Adresse oder Loopback. Ziele im Heimnetz scheitern deshalb auch bei einem gelungenen Rebinding an der Firewall, und an der VPN-Sperre ändert sich nichts. Übrig bleiben als mögliche Ziele **Dienste auf diesem PC (Loopback)** und Adressen, die über den VPN-Tunnel selbst erreichbar sind (etwa das Gateway des VPN-Anbieters). Ein Angreifer bräuchte dafür die Kontrolle über den DNS-Eintrag einer Videoquelle und könnte dann eine Anfrage an einen solchen Dienst auslösen.

### Firestream

Firestream gibt die Videoadresse erst nach einer kleinen Rechenaufgabe heraus (Proof-of-Work), die jeder Browser beim Abspielen ebenfalls löst. `firestream_resolver.py` macht dasselbe ohne JavaScript:

1. Einbettungsseite `/e/<id>` lesen: Token (`token-blob`) und Videodaten (`video-data`).
2. `POST /api/videos/<id>/challenge` mit dem Token → Nonce und Schwierigkeit.
3. Rechenaufgabe: der kleinste Zähler, für den `sha256(Nonce + Zähler)` mit so vielen **führenden Null-Bits** beginnt, wie die Schwierigkeit verlangt (bei ganzen Bytes = führende Nullbytes). Felder `difficultyBits`/`bits` sind Bits; bei `difficulty`/`target` gelten 1 bis 4 als Nullbytes, größere Werte als Bits (eine 16-Bit-Challenge wird also als 16 Bits gelesen). Wie Firestream die Schwierigkeit tatsächlich angibt, ist noch nicht live geprüft. Mehr als 32 Bits (4 Nullbytes) → Abbruch mit `FIRESTREAM_DIFFICULTY_TOO_HIGH`; die Meldung nennt die geforderte Schwierigkeit. Gerechnet wird in **Blöcken zu 2000 Versuchen mit 16 ms Pause** dazwischen – im Tempo eines normalen Besuchers, auch wenn der Server weniger verlangen sollte.
4. `POST /api/videos/<id>/resolve` mit `token`, `work` (Zähler), `timing` (gemessene Dauer der Rechenaufgabe in Millisekunden – ein Messwert, kein behauptetes Signal) und `__sbx__` (Wert aus den Videodaten der Seite, sonst leer). Weitere Felder kommen nur aus `_signals()`, die bewusst leer ist: Quite Safe Grab täuscht **keine Browser-Signale** vor (kein `webdriver`, keine Grafikkarte, keine `entropy`, kein `x-adblock`, keine Nutzeraktionen). Verlangt Firestream solche Angaben, scheitert die Auflösung (`FIRESTREAM_RESOLUTION_FAILED`).
5. Aus der Antwort zählt nur eine HTTPS-Adresse (Port 443) auf einer Firestream-Domain oder deren Subdomain, die per DNS nur auf öffentliche Adressen zeigt, mit `.mp4` oder `.m3u8`. **MP4 zuerst**; nur wenn die Seite `isOriginalBrowserPlayable = true` meldet, die Videoliste (HLS) zuerst. Bei `false` (Original nicht direkt im Browser abspielbar) wird also die MP4-Fassung geladen.

Keine Cookies, keine Daten auf der Festplatte; Token und Adresse gehen nur über die Pipe an `grab.py`. Jede unbekannte Antwortform endet mit Exitcode 4.

### dr0pstream (Dropload)

`dr0pstream_resolver.py` liest die Downloadseite wie ein Browser, ohne JavaScript (Stand der Prüfung: 07.12.2026):

1. `GET /d/<code>` (`/e/<code>` wird auf `/d/<code>` umgestellt; der Code kann ein Anhängsel `_<modus>` tragen). Die Seite enthält ein POST-Formular mit leerem `action` und genau vier versteckten Feldern: `op=download_orig`, `id`, `mode`, `hash`. Alles andere (andere Felder, andere Form, ein Ziel außerhalb der Downloadseite) endet mit Exitcode 4.
2. `POST` dieser Felder (urlencoded) an die Downloadseite selbst, Referer = Downloadseite. Die Antwort enthält genau einen Link „Direct Download Link“ auf den Videoserver (signiert, an die IP gebunden, einige Stunden gültig). Er wird nur auf HTTPS (Port 443) und öffentliche Adressen geprüft, nicht gegen die Hostliste: der Videoserver liegt auf einer fremden Domain.
3. Titel und Größe stehen im Knopftext der Downloadseite; fehlt der Titel, kommt er aus `<title>` (nicht aus dem allgemeinen Seitennamen), sonst aus dem Dateinamen der Adresse.

Zeigt die Seite stattdessen eine Captcha-/Turnstile-Prüfung, wird sie nicht umgangen (Exitcode 4). Die frühere Annahme (`?op=download1` ohne Felder, `sources: [{file: …}]`) hat sich bei der Prüfung als falsch erwiesen und wird nicht benutzt. **IP-Bindung:** Die Adresse ist an die IP gebunden, die sie abgerufen hat, und nur einige Stunden gültig (bei der Prüfung: vier). Auflösung und Download müssen deshalb aus derselben VPN-Sitzung kommen. Wechselt die Exit-IP dazwischen (zum Beispiel weil Proton die Verbindung neu aufbaut), ist eine schon aufgelöste Adresse wertlos: der Download scheitert, und der Link muss neu aufgelöst werden. Bei VOE ist die Zeitabhängigkeit ähnlich, die IP-Bindung ist hier neu.

Der geprüfte Ablauf wurde an einem kommerziellen Beispiel gemessen; für eigene Proben einen freien Upload verwenden.

Keine Cookies, keine Daten auf der Festplatte; die Adresse geht nur über die Pipe an `grab.py`.

## Mehr Privatsphäre auf dem PC (optional)

```powershell
powershell -ExecutionPolicy Bypass -File .\haertung.ps1                       # nur Bericht
powershell -ExecutionPolicy Bypass -File .\haertung.ps1 -Storage "D:\Quite Safe Grab" -DisableShellHistory -DisableRecentFiles
```

`-Storage` setzt einen Speicherort außerhalb von OneDrive und nimmt ihn aus dem Windows-Suchindex. `-DisableShellHistory` schaltet den PowerShell-Verlauf ab (neue Fenster). `-DisableRecentFiles` schaltet „Zuletzt verwendet/Häufig“ im Explorer ab. Nur von Hand möglich: Einstellungen → WLAN → „Zufällige Hardwareadressen“.

## Update und Deinstallation

- **Update:** `!Einrichten.cmd` erneut starten und die Frage nach einer neuen Version mit „j“ beantworten. Die neue Version (geprüft per SHA256 aus dem Release) wird in denselben Ordner eingespielt; `config.toml` und deine Videos bleiben unberührt, die Netzsperre bleibt gültig.
- **Python- und FFmpeg-Updates** kommen mit neuen Quite-Safe-Grab-Versionen; die Einrichtung erneuert sie dann automatisch.
- **Deinstallation:** `.\qsgrab.cmd firewall remove`, danach den Ordner löschen.

## Was nicht unterstützt wird

- **YouTube** und andere Seiten, die JavaScript-Ausführung oder eine Anmeldung brauchen: yt-dlp läuft bewusst ohne JavaScript-Laufzeit und ohne Cookies. YouTube-Links über den generischen yt-dlp-Weg werden versucht; verlangt YouTube eine Bot-Prüfung, schlägt die Auflösung fehl.
- Playlists (nur einzelne Videos).

## Entwicklung

- Tests: `python\python.exe -m unittest discover -s tests -v` (nach `setup.ps1`).
- Release bauen: `powershell -ExecutionPolicy Bypass -File .\make-release.ps1 -Version 1.0.0` – packt nur eine feste Dateiliste und bricht ab, wenn Benutzername, Profilpfad, Rechnername, lokale IP-Adressen oder die Git-E-Mail dieses PCs in einer Datei stehen.
- Python- oder FFmpeg-Version wechseln: Version, Adresse und SHA256 oben in `setup.ps1` gemeinsam ändern (Prüfsummen von der offiziellen Download-Seite).
- Herkunft: Portierung einer Raspberry-Pi-Fassung (Linux-Netzwerk-Namespace mit WireGuard). Plattformabhängiges steht in `syscompat.py` und `winguard.py`.

## Lizenz

GPL-3.0-only, siehe `LICENSE`. Fremdkomponenten und ihre Lizenzen: `THIRD_PARTY_NOTICES.md`.
