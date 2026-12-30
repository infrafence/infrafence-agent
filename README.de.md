<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.it.md">Italiano</a> ·
  <a href="README.pt-br.md">Português (BR)</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.de.md">Deutsch</a>
</p>

<p align="center">
  <img src="docs/logo.png" alt="InfraFence" width="200">
</p>

<h3 align="center">Den Angriff stoppen. Die Lücke schließen, durch die er kam.</h3>

<p align="center">
  InfraFence blockiert Angriffe auf deine Linux-Server, während sie passieren, eingehend wie ausgehend. Danach härtet es das System, spielt Patches ein, prüft das Ergebnis und nimmt jede Korrektur zurück, die etwas kaputtmacht.<br>
  SSH-Brute-Force, Web-Angriffe, Bots, Malware, DNS- und ausgehende Bedrohungen, Dateiintegrität, Docker — mit sicheren Voreinstellungen, gesteuert über ein einziges Dashboard.
</p>

<p align="center">
  <a href="https://github.com/infrafence/infrafence-agent/releases"><img src="https://img.shields.io/github/v/release/infrafence/infrafence-agent?label=version&color=brightgreen" alt="Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSL%201.1-blue.svg" alt="License: BSL 1.1"></a>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white" alt="Go"></a>
  <a href="https://github.com/infrafence/infrafence-agent"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20OPNsense-orange?logo=linux&logoColor=white" alt="Platform"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/infrafence/infrafence-agent"><img src="https://api.securityscorecards.dev/projects/github.com/infrafence/infrafence-agent/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="https://infrafence.com/de/">Website</a> ·
  <a href="https://infrafence.com/de/pricing">Preise</a> ·
  <a href="https://infrafence.com/de/dokumentation">Dokumentation</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://github.com/infrafence/infrafence-agent/issues">Issues</a>
</p>

---

## Warum InfraFence

- **Es sieht, was den Server verlässt.** Es meldet ausgehende Verbindungen zu bekannten bösartigen IPs und liest jede DNS-Anfrage auf Paketebene, zugeordnet dem Programm, das sie gestellt hat: DNS-Tunnel und zufällige Domains (DGA) kommen mit Prozessname und PID.
- **Es weiß, wer angemeldet war.** Jede SSH-Sitzung erhält eine Risikobewertung von 0 bis 100, die steigt, wenn WAF, Dateiintegrität, Malware-, Portscan-, Egress- oder DNS-Erkennung anschlagen, während sie offen ist.
- **Korrekturen, die die Produktion nicht lahmlegen.** Nach jeder Änderung (Port schließen, ausgehenden Verkehr sperren, Härtungskorrektur, virtueller Patch) prüft es SSH und die überwachten Websites und macht die Änderung rückgängig, wenn sie nicht mehr antworten.
- **KI, die nur innerhalb fester Grenzen handelt.** AutoMode wählt aus einem festen Katalog von Aktionen, führt nie eigene Befehle aus und sperrt nie deine eigenen Adressen oder SSH-Anmeldungen. Aktionen, die nicht automatisch laufen (zum Beispiel einen MySQL- oder PostgreSQL-Port schließen, der nicht angegriffen wird, manche PHP-Korrekturen, ein virtueller Patch außerhalb der automatischen Regel), warten im Dashboard auf eine Freigabe, und entscheiden kann nur ein Inhaber oder Administrator, der mit Zwei-Faktor-Authentifizierung angemeldet ist. [Was deine Freigabe braucht](https://infrafence.com/de/dokumentation/automode#what-needs-your-approval)

Starter ist kostenlos für einen Server, kostenpflichtige Tarife ab 8,90 € pro Server und Monat: [Preise ansehen](https://infrafence.com/de/pricing).

## Schnellstart

Erstelle im Dashboard ein Installations-Token (Server → Server hinzufügen) und führe dann auf dem Server als root aus:

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

Möchtest du zuerst sehen, was passieren würde? Füge `--dry-run` hinzu (kein Token nötig): Der Agent wird heruntergeladen, der Server nur lesend geprüft, der Plan angezeigt — und nichts verändert.

Eine OPNsense-Firewall? Siehe [OPNsense-Firewalls](#opnsense-firewalls).

> **[Hol dir dein Token auf infrafence.com](https://infrafence.com/add-server)** — der Starter-Tarif ist kostenlos und umfasst 1 Server mit vollem Schutz.

## Kostenloser Sicherheits-Audit

Ohne Konto. Auf dem Server, als root:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh
```

Er lädt den Agent herunter, prüft Prüfsumme und Release-Signatur (mit `openssl`, wie `install.sh`: ohne `openssl` bricht er ab, bevor etwas heruntergeladen wird), führt einen einmaligen, rein lesenden Audit aus (höchstens eine Minute, mit niedriger Priorität) und löscht das Binary wieder. Er installiert nichts und ändert nichts: kein Dienst, keine Firewall-Regel, kein Paket, keine Konfigurationsdatei.

- **Was er liest:** die SSH-Konfiguration, die offenen Ports (Datenbanken, Redis, Docker-API… aus dem Internet erreichbar), ausstehende Updates aus dem Cache des Paketmanagers, die vorhandene Firewall und Brute-Force-Abwehr, Konten mit UID 0 oder ohne Passwort, für alle beschreibbare Systemdateien, riskante PHP-Einstellungen sowie die fehlgeschlagenen SSH-Logins und Web-Angriffe der letzten 24 Stunden in den Logs.
- **Was er sendet:** Check-IDs und kurze Fakten (zum Beispiel `ssh.password_auth: yes`), Zählwerte und die Adressen, die den Server angegriffen haben. Die Angreiferadressen sind die aus den Logs des Servers: Kamen fehlgeschlagene Logins oder verdächtige Anfragen aus Ihrem eigenen Büro oder über ein CDN oder einen Proxy vor dem Server, kann diese Adresse in der Liste stehen (das Dashboard verwirft die Adresse, von der der Bericht hochgeladen wird). Nie den Hostnamen, die Adressen des Servers, andere Benutzernamen als root, Dateiinhalte oder Geheimnisse. Jedes Feld wird vor dem Senden angezeigt, und in einem Terminal wartet er vorher 5 Sekunden (Strg+C bricht ab, nichts wird gesendet); Sie erhalten einen privaten Link zum Ergebnis, 7 Tage gültig.
- **Nichts senden:** mit `--no-upload` wird der Bericht nur im Terminal ausgegeben:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh -s -- --no-upload
```

---

## Was erkannt wird

### SSH und Brute-Force
15 Erkennungsmuster im SSH-Log: falsche Passwörter, nicht existierende Benutzer, PAM-Fehler, Scans vor der Authentifizierung, Protokollkonflikte, abgebrochene Schlüsselaustausche. Angreifer werden in der Firewall für steigende Zeiträume gesperrt — 24 Stunden, 7 Tage, 30 Tage, dann dauerhaft — oder für die im Dashboard gewählte Dauer. Eine Adresse, die viele Menschen gleichzeitig nutzen (ein Cloudflare-WARP-Ausgang, `104.28.0.0/16`), wird bei einem Angriff trotzdem gesperrt, eine automatische Sperre dauert aber 1 Stunde, dann 3, höchstens 6: Minuten später gehört dieselbe Adresse einem echten Besucher.

### Web Application Firewall
Liest die Access-Logs deiner Webserver und vergibt für jede besuchende IP einen Punktwert:

| Angriffsart | Punkte | Modus |
|---|:---:|---|
| RCE / Web-Shell / Shellshock | +50 | Punktbasiert |
| Scanner-UA (sqlmap, nikto, nmap, nuclei…) | +50 | Punktbasiert |
| SQL-Injection / SSRF / Web-Exploits | +40 | Punktbasiert |
| Honeypot-Falle (Köderpfade als eigene Regeln definiert) | +40 | Punktbasiert |
| Path Traversal / Header-Injection | +30 | Punktbasiert |
| WordPress-Brute-Force | +30 | Schwellenwert (10 Anfragen / 2 Min.) |
| Brute Force auf den Medusa-Login (`/auth/user/emailpass`, `/auth/customer/emailpass`) | +30 | Schwellenwert (10 fehlgeschlagen / 2 Min.) |
| XSS / Suche nach `.env` / XMLRPC | +25 | Punktbasiert |
| Suche nach Konfigurationsdateien | +20 | Punktbasiert |
| 404-Flut | +15 | Schwellenwert (15 Anfragen / 5 Min.) |
| HTTP-Flut (`http_flood`) | — | Direkte Sperre (600 Anfragen / 1 Min. von einer Adresse, alle Websites zusammen) |

Die **HTTP-Flut** zählt keine Punkte: Eine Adresse, die in einer Minute 600 oder mehr Anfragen sendet (10 pro Sekunde; statische Dateien zählen nicht), über alle Zugriffslogs zusammen (jeder vhost, cPanel-domlogs einschließlich HTTPS, nginx, Apache, LiteSpeed), wird sofort für 30 Minuten gesperrt, für 6 Stunden, wenn sie innerhalb von 24 Stunden nach der letzten Sperre wieder flutet, danach für 24 Stunden. Schwellenwert (Anfragen pro Minute, 120 bis 10.000) und Modus (aus, nur erkennen) stellst du im Dashboard ein; im Lernmodus wird sie nur gemeldet. Nie gesperrt: Adressen auf der Whitelist, private und CGNAT-Adressen, die eigenen des Servers, verifizierte Suchmaschinen-Crawler (vorwärtsbestätigtes Reverse-DNS) und CDN-Knoten (Cloudflare, Fastly, Akamai, Sucuri, Imperva, CloudFront, QUIC.cloud): Eine Flut von einem CDN-Knoten wird einmal gemeldet, weil die Website das CDN statt des Besuchers protokolliert (aktiviere `mod_remoteip` oder `real_ip`).

Der Punktwert sinkt um 5 Punkte pro Minute. Aktionsstufen: **beobachten** (30) → **drosseln** (60) → **blockieren** (80) → **Firewall-Sperre** (100). Im Dashboard siehst du jede eingebaute Regel, änderst Gewichte, Schwellenwerte und Modus pro Typ, deaktivierst einzelne Muster und fügst eigene Regeln hinzu (URL, User-Agent oder Referer, Text oder Regex). Jedes Release veröffentlicht den Katalog der eingebauten Regeln als `waf-catalog.json`.

### Bot-Verwaltung
Rund 1.500 bekannte Bots aus täglich aktualisierten öffentlichen Listen ([crawler-user-agents](https://github.com/monperrus/crawler-user-agents), [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt), beide MIT) — Suchmaschinen, KI-Crawler, KI-Assistenten, SEO-Tools, Scanner, Monitoring, Link-Vorschauen und mehr. Gefälschte Suchmaschinen-Bots werden per vorwärts bestätigtem Reverse-DNS entlarvt: Eine Anfrage, die sich als Googlebot oder Bingbot ausgibt, aber nicht von Google oder Bing kommt, wird wie jede andere schädliche Anfrage bewertet und gesperrt, wenn sie weitermacht; die echten Crawler von Google, Bing, Yahoo, DuckDuckGo und Apple werden von einer Bot-Sperrregel nie gesperrt. Für jede Kategorie oder jeden einzelnen Bot wählst du im Dashboard: **erlauben**, **nur protokollieren** oder **blockieren**. **KI-Crawler** (die Websites kopieren, um Modelle zu trainieren oder einen Index aufzubauen) und **KI-Assistenten** (Claude, ChatGPT, Codex, Cursor und andere Werkzeuge, die Menschen selbst nutzen: im Browser, auf der Kommandozeile oder über einen Connector) sind zwei getrennte Kategorien: Wenn du die ersten blockierst, bleiben die zweiten unberührt.

Ein blockierter Bot wird abgewiesen, seine Adresse aber nicht gesperrt: nginx oder Apache weisen seine Anfragen ab, wenn du Änderungen am Webserver erlaubst; sonst erreicht die Adresse eine Stunde lang die Ports 80 und 443 dieses Servers nicht mehr, während E-Mail, SSH, FTP und das Control Panel für sie offen bleiben. Eine Anfrage, die der Webserver mit einem angemeldeten Benutzer protokolliert hat, führt nie zu einer Blockierung, und der Name eines Bots zählt nur als ganzes Wort.

### Malware-Scanner
- **Signatur-Scan** — 28 eingebaute Muster für Web-Shells, Backdoors, Krypto-Miner und Phishing-Kits
- **YARA-Engine** — Community-Regeln gegen Web-Bedrohungen von [YARA Forge](https://github.com/YARAHQ/yara-forge), täglich aktualisiert, nur aus Quellen, deren Lizenz kommerzielle Nutzung erlaubt (signature-base, ReversingLabs). Benötigt das Werkzeug `yara` (4.0 oder neuer), mit einem Klick aus dem Dashboard installierbar
- **Jeder Fund** erklärt, warum er gemeldet wurde, den Schweregrad und den SHA-256 der Datei, mit Links zur Prüfung in öffentlichen Malware-Datenbanken
- **Framework-Erkennung** — WordPress, Laravel, Django, Symfony, CakePHP, CodeIgniter, Node/Express, Rails, Joomla, Drupal
- **Framework-Sicherheitsprüfungen** — offene `.env`, DEBUG-Modus, APP_KEY, zu weite Berechtigungen, Telescope, wp-config
- **Heuristiken** — Shannon-Entropie, Datumsanomalien in Upload-Ordnern
- **Begrenzt, ohne blinde Flecken** — in Cache-, Build-, Log- und Versionskontroll-Ordnern (`cache`, `storage`, `dist`, `.git`...) werden nur die Dateien gelesen, die PHP ausführt; in `vendor` und `node_modules`, die Composer oder npm installiert hat, nur die PHP-Dateien, die nach der Installation geändert wurden, und alle PHP-Dateien, wenn es keine Aufzeichnung der Installation gibt oder sie jünger als 2 Tage ist (höchstens 2.000 Dateien pro Website und Scan; der nächste Scan macht dort weiter). Dateien über 2 MiB werden anhand ihres ersten und letzten MiB geprüft; PHP-Dateien werden bis 4 MiB ganz gelesen, eine größere wird anhand ihrer ersten und letzten 2 MiB geprüft und als `LARGE_PHP_FILE` (Schweregrad niedrig) gemeldet. Sicherheits-Plugins (Wordfence, Sucuri...) werden in ihrem eigenen Ordner, `wp-content/plugins/<name>` oder einem Joomla-`components/<name>`, nur per Hash-Abgleich und Heuristiken geprüft
- **Systemintegrität** — veränderte System-Binaries (`dpkg -V` / `rpm -Va`), Rootkit-Indikatoren
- **Zugangsdaten-Scan** — offene `.env`-Dateien, Berechtigungen von SSH-Schlüsseln, `.git` im Web-Ordner, Cloud-Zugangsdaten
- **WordPress-Datenbank-Scan** — eingeschleuste Skripte in Beiträgen und Optionen, nicht autorisierte Administratoren
- **Prozesserkennung** — laufende Miner, Reverse Shells, verdächtige Skripte aus `/tmp`
- **Quarantäne und Ignorieren** — mit einem Klick verschiebst du eine schädliche Datei nach `/var/lib/infrafence/quarantine/` (wiederherstellbar) oder markierst einen Fehlalarm, den spätere Scans überspringen
- **Geplante Scans** alle 3, 6, 12 oder 24 Stunden, dazu „Jetzt scannen" im Dashboard
- **Echtzeit-Prüfung** — prüft Upload-Ordner alle 30 Sekunden auf neue PHP-Dateien
- **Das Document Root jeder Website** — cPanel, HestiaCP/VestaCP, Plesk (`httpdocs`, Subdomains, zusätzliche Domains) und jeder aktive virtuelle Host in der Konfiguration von Apache (`Include`/`IncludeOptional` folgend, auch cPanels `/etc/apache2/conf/httpd.conf`), nginx und OpenLiteSpeed/LiteSpeed, nur lesend und begrenzt
- **Pfade und Ausschlüsse pro Server** — zusätzliche Ordner und Ordner oder Muster, die nie gescannt werden, im Dashboard festgelegt; jeder Scan hat eine eigene ID, ein Zeitlimit (standardmäßig 6 Stunden, dann endet er als `timed_out` mit den bis dahin geprüften Ordnern) und meldet sich alle 10 Minuten
- **Weniger Fehlalarme** — WordPress-Prüfsummen nur für Core-Dateien (nicht `wp-content/`); PDF-Schriftdateien (TCPDF/FPDF) und leere `index.php` werden nicht als PHP in Uploads gemeldet, Signaturen und YARA lesen sie aber weiterhin
- **PHP-Versionen, die die Websites ausliefern** — das Software-Inventar listet jeden PHP-FPM-Pool, mod_php und CGI mit den zugeordneten Websites, neben der Version der Kommandozeile

### ModSecurity-Inline-WAF (optional)
- Nur wenn du Änderungen am Webserver in den Dashboard-Einstellungen erlaubst — standardmäßig aus
- Niemals auf Servern, deren Konfiguration von einem Hosting-Panel oder einem Konfigurationsmanagement-Werkzeug verwaltet wird
- Für Apache mit mod_security2: 13 Regeln (SQL-Injection, XSS, RCE, SSRF, Path Traversal, Shellshock, Log4Shell, Spring4Shell, Scanner-Sperre), Blockierung bei der ersten Anfrage
- Sicher: Schlägt der Apache-Konfigurationstest fehl, wird die Änderung rückgängig gemacht
- Eine Sperre durch einen virtuellen Patch oder durch eine Regel mit dem Tag einer CVE, wird mit dieser CVE gemeldet (`cve`, bei mehreren auch `cves`), damit das Dashboard weiß, welche Schwachstellen angegriffen werden
- Ein vorhandenes ModSecurity-Audit-Log wird ebenfalls gelesen: Treffer von OWASP CRS und Comodo WAF (cPanel) werden nach Angriffsart gemeldet (SQL-Injection, XSS, RCE, Path Traversal...); eine Comodo-Regel, deren Meldung keinen bekannten Angriff nennt, bleibt `unknown`. Als Blockierung zählen nur Anfragen, die ModSecurity gestoppt hat: Ein nur protokollierter Angriff wird als `info` gemeldet, eine Regel, die nur Traffic verfolgt, wird nicht gemeldet

### Ausgehende und DNS-Bedrohungen
- **Ausgehende Verbindungen** zu IPs aus öffentlichen Threat-Intelligence-Listen, die jeder Server einmal täglich herunterlädt (als gekapert bekannte Netze, die Liste kompromittierter Hosts von Emerging Threats)
- **DNS-Inspektion** — jede DNS-Anfrage und -Antwort wird auf Paketebene gelesen (UDP 53, nur lesend, mit einem im Kernel laufenden Filter) und dem Programm zugeordnet, das sie gestellt hat: Anfragen an unerwartete oder bösartige DNS-Server, Domains, die auf bekannte bösartige IPs zeigen, DNS-Tunnel und Malware, die zufällige Domains erzeugt (DGA)
- Der DNS-Dienst des Servers selbst sowie Abfragen von Antiviren- und Antispam-Software werden erkannt und nicht gemeldet
- Das eingehende Blockieren gelisteter Netze ist standardmäßig aus und wird im Dashboard aktiviert (benötigt `ipset`)

### Dateiintegrität und Persistenz
SHA-256-Referenzhashes, mit Warnung bei jeder Änderung:
- Zentrale Systemdateien — `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` (+ `sudoers.d/*`), `/etc/ssh/sshd_config`, `/etc/hosts`, `/etc/resolv.conf`
- Geplante Aufgaben — `/etc/crontab`, `/etc/cron.d/*`, Crontabs der einzelnen Benutzer
- SSH-Persistenz — `authorized_keys` von root und jedem Benutzer unter `/home/*`
- `/etc/ld.so.preload` und systemd-Units (`/etc/systemd/system/*.service`, `*.timer`)

### Risiko von SSH-Sitzungen
Verfolgt jede SSH-Sitzung von Anfang bis Ende — Authentifizierungsmethode, Reputation der Quell-IP, Anmeldezeit, privilegierte Befehle (`sudo`, `useradd`, `passwd`, `crontab`, `su`) — und bewertet sie beim Schließen mit 0 bis 100. **Sigma-Korrelation**: Schlägt ein anderer Detektor (WAF, Integrität, Malware, Portscan, ausgehend, DNS) an, während eine Sitzung offen ist, steigt das Risiko dieser Sitzung. **Wiederkehrende Automatisierung**: Derselbe Schlüssel von derselben Adresse in regelmäßigem Takt (ein Deployment-Panel wie Coolify, das sich alle paar Minuten als root anmeldet, ein Backup-Job) wird erkannt; seine Sitzungen werden weiter aufgezeichnet, aber nur nach ihren Befehlen bewertet (Faktor `recurring_automation`, Schweregrad info). Ein neuer Schlüssel oder eine neue Adresse wird normal bewertet.

### Und mehr
- **Portscans** — jeder eingehende Verbindungsversuch wird gesehen (TCP SYN, Kernel-Filter, nur lesend): 15 oder mehr Ports von einer Adresse in 10 Minuten oder 30 oder mehr von mindestens 3 Adressen eines Netzes sind ein Portscan. Es zählen nur Ports, auf die nichts geantwortet hat: nie offene Dienste und nie die Datenverbindungen eines FTP-Clients im Passivmodus (FileZilla) zum Passiv-Portbereich von Pure-FTPd, ProFTPD oder vsftpd, den der Agent aus deren Konfiguration liest (auch bei cPanel); probiert derselbe Client andere Ports, wird er trotzdem gemeldet. Das Sperren von Portscannern ist standardmäßig aus; ist es an, wird nur eine Adresse gesperrt, die außerdem Verbindungen zu 3 oder mehr offenen Ports des Servers vollständig aufgebaut hat (der Test eines geschlossenen Ports ist ein einziges Paket, und seine Absenderadresse kann gefälscht sein). Die anderen werden mit `unauthenticated_source: true` gemeldet, bei aktivem Sperren zusätzlich mit `not_banned: unverified_source`; `handshake_ports` im Ereignis gibt an, zu wie vielen offenen Ports die Adresse eine Verbindung vollständig aufgebaut hat
- **Mail, Datenbanken und FTP** — Brute-Force-Erkennung für Postfix, Exim (`exim_mainlog` bei cPanel, `exim4/mainlog` bei Debian), Dovecot, Roundcube, MySQL, PostgreSQL, MongoDB, Pure-FTPd, ProFTPD und vsftpd. Mail-Ereignisse enthalten, was in der Logzeile steht: das angegriffene Postfach, das Protokoll (SMTP, Submission, IMAP, POP3, ManageSieve, Roundcube), die Anmeldemethode, die Versuche von der Adresse und bei Relay-Tests den Empfänger und seine Domain. Eine fehlgeschlagene Mail-Anmeldung hat den Schweregrad `warning`; ab dem fünften Fehlschlag von derselben Adresse innerhalb von 5 Minuten ist das Ereignis `critical`, und die Adresse wird gesperrt. Ohne Syslog-Mail-Log (`/var/log/mail.log`, `/var/log/maillog`), wie auf Debian 12+ und Fedora ohne rsyslog, werden Postfix und Dovecot aus dem systemd-Journal gelesen. Auf jedem Server, mit oder ohne Hosting-Panel, zählen Datenbank-Sperren nur fehlgeschlagene Anmeldungen: Eine abgebrochene Verbindung (MySQL `Aborted connection`, PostgreSQL `could not receive data from client`) wird höchstens einmal alle 5 Minuten pro Adresse gemeldet, nie gesperrt. Nie wegen fehlgeschlagener Datenbank-Anmeldungen gesperrt, auch nicht wegen ihres Landes: ab der ersten Minute die Clients, die die Datenbank selbst erlaubt (die Adressen und Bereiche der Hosts der MySQL/MariaDB-Konten, gesperrte und abgelaufene Konten eingeschlossen, und aus `pg_hba.conf`), auf cPanel/WHM die Additional MySQL Access Hosts und die Whitelist; nach 3 der letzten 7 Tage die regelmäßigen Clients, die eine Verbindung 2 Minuten oder länger offen halten (ein Connection-Pool, ein Replikat; von Docker veröffentlichte Ports eingeschlossen). Alle anderen, etwa eine Anwendung, die nur ein `%`-Grant erlaubt, brauchen die Whitelist. Eine Anwendung mit falschem Passwort wird als `not_banned` gemeldet
- **Offene Datenbanken** — MySQL/MariaDB, PostgreSQL, Redis und MongoDB, die auf allen Adressen (`0.0.0.0`, `[::]`) oder auf einer öffentlichen Adresse lauschen, gelesen aus der Socket-Tabelle des Kernels beim Start und alle 10 Minuten; das Ereignis nennt die Adresse und wird nur bei einer Änderung erneut gesendet
- **Docker-fähig** — findet die Logs von Web-Containern und schützt veröffentlichte Ports (`DOCKER-USER`)
- **Länder-Sperre** im Dashboard (benötigt `ipset`). Der Agent lädt die Länderdatenbank von deinem Dashboard ([DB-IP](https://db-ip.com) IP to Country Lite, CC BY 4.0), nur solange ein Land gesperrt ist und höchstens einmal am Tag. Die Erlaubt-Liste, die eigenen Adressen des Servers und SSH-Sitzungen, die beim Sperren eines Landes angemeldet sind, werden nie gesperrt (eine Verbindung, die sich noch anzumelden versucht, etwa ein Brute-Force-Angriff, zählt nicht). [Ländersperre](https://infrafence.com/de/dokumentation/laendersperre)
- **Erkannte Hosting-Panels** (24, z. B. cPanel/WHM, Plesk, DirectAdmin, CyberPanel, HestiaCP, Coolify, Easypanel) und **LiteSpeed / OpenLiteSpeed** — InfraFence ändert nie eine Konfiguration, die von einem Panel oder von LiteSpeed verwaltet wird
- **Überwachungsmodus** — erkennt alles, blockiert nichts: Bereits aktive automatische Sperren werden ausgesetzt und kehren im Schutzmodus zurück, falls sie noch nicht abgelaufen sind; Sperren, die du selbst hinzugefügt hast, bleiben aktiv
- **Systemmetriken** — CPU, Arbeitsspeicher, Festplatte und Netzwerk

---

## Über die Erkennung hinaus

Was InfraFence zu den Erkennungen oben hinzufügt, jeweils mit einer Seite in der [Dokumentation](https://infrafence.com/de/dokumentation):

- **Härtung, Schwachstellen und Sicherheitswert** — rund 40 Härtungsprüfungen, mit Korrektur per Klick für die sicheren; bekannte Schwachstellen (CVE) der installierten Pakete nach echtem Risiko: zuerst die bereits ausgenutzten (CISA KEV), dann nach Ausnutzungswahrscheinlichkeit (EPSS); ein Sicherheitswert von 0 bis 100. Die SSH-Prüfungen lesen die Konfiguration, die sshd wirklich verwendet (`sshd -T` oder die Dateien in der Reihenfolge von sshd), und nennen Datei und Zeile, die jeden Wert setzen: Eine Datei in `sshd_config.d`, etwa `50-cloud-init.conf` von cloud-init, hat Vorrang vor `sshd_config`. Die SSH-Korrekturen ändern `sshd_config` nie: Sie landen in einer Datei, die zuerst gelesen wird, und werden zurückgenommen, wenn sshd weiter einen anderen Wert verwendet. [Härtung und Schwachstellen](https://infrafence.com/de/dokumentation/haertung-und-schwachstellen)
- **PHP-Härtung** — findet riskante PHP-Einstellungen in jeder Runtime und jedem Pool und behebt die sicheren. Korrekturen kommen in eine Datei, die InfraFence gehört (`zz-infrafence-hardening.ini`), werden geprüft und zurückgenommen, wenn eine Website nicht mehr antwortet; `cgi.fix_pathinfo` und `disable_functions` brauchen eine Freigabe. Der Agent überwacht außerdem die PHP-Konfiguration und meldet einen riskanten Wert, sobald er auftaucht. Das ist Härtung und Überwachung der Konfiguration: Nichts wird in PHP geladen, und es ist kein Schutz, der innerhalb deiner Anwendungen läuft. [PHP-Härtung](https://infrafence.com/de/dokumentation/haertung-und-schwachstellen#php-hardening)
- **Offene Ports schließen, gefährliche Ziele sperren** (Pro · AutoMode) — jede Änderung wird geprüft und zurückgenommen, wenn sie etwas kaputtmacht. Ausgehender Verkehr wird nie zu einer Adresse gesperrt, die per SSH angemeldet ist; eine SSH-Verbindung ohne Anmeldung schützt niemanden. Ein Ziel, mit dem der Server regelmäßig spricht (an 3 der letzten 7 Tage, etwa die API eines Kunden), wird nie automatisch gesperrt, wenn es auf einer Bedrohungsliste auftaucht: Die Sperre wartet auf deine Freigabe. Ein Datenbank- oder Admin-Port wird nie geschlossen, solange einer seiner regelmäßigen Clients nicht auf deiner Whitelist steht: eine Adresse, die an 3 der letzten 7 Tage verbunden war (der Agent schaut einmal pro Minute auf die bestehenden Verbindungen, nur lesend), oder auf cPanel/WHM ein Additional MySQL Access Host, der ab der ersten Minute zählt. Das Lernen dauert ein paar Tage: Setz auf einem neuen Server deine Anwendungs- und Backup-Server auf die Whitelist und starte im Überwachungsmodus. [Ports und ausgehende Sperren](https://infrafence.com/de/dokumentation/ports-und-ausgehende-sperren)
- **Virtuelle Patches für ausgenutzte Schwachstellen** (Pro · AutoMode) — eine gezielte ModSecurity-Regel schützt die verwundbare Software, bis du das Update installierst; Apache mit ModSecurity. Magento und Adobe Commerce sind abgedeckt (CosmicSting, CVE-2024-34102; SessionReaper, CVE-2025-54236), und die in den Web-Roots gefundenen Magento-Installationen stehen mit ihrem Release im Software-Inventar, damit das Dashboard auch ihre Schwachstellen prüfen kann. [Virtuelle Patches](https://infrafence.com/de/dokumentation/virtuelle-patches)
- **Notfallmodus** — ein roter Knopf: 24 Stunden lang reagiert InfraFence selbst auf den Angriff, mit demselben sicheren Katalog und denselben Grenzen wie AutoMode (ab Basic). [Notfallmodus](https://infrafence.com/de/dokumentation/notfallmodus)
- **Benachrichtigungen** per E-Mail, Slack, Discord, Telegram oder Webhook, dazu eine wöchentliche Zusammenfassung per E-Mail. [Benachrichtigungen](https://infrafence.com/de/dokumentation/benachrichtigungen)
- **KI-Analyse** — eine Sofortanalyse jedes Vorfalls in jedem Tarif, im Dashboard berechnet; ab Pro eine KI-Analyse mit sicheren Korrekturen per Klick. [Ereignisse und Aktivität](https://infrafence.com/de/dokumentation/ereignisse-und-aktivitaet)
- **InfraFence-Netzwerk und Angriffskarte** — Teilen ist optional: Adressen, die mehrere Kunden angreifen, werden markiert, und Netzwerkzahlen erscheinen nur, wo 3 oder mehr Organisationen beigetragen haben. [Das InfraFence-Netzwerk](https://infrafence.com/de/dokumentation/infrafence-netzwerk) · [Angriffskarte](https://infrafence.com/de/dokumentation/angriffskarte)
- **Monitoring-Badge** — das Badge „Überwacht von InfraFence“ verlinkt auf eine öffentliche Transparenzseite mit dem Zeitpunkt der letzten Prüfung, den blockierten Angriffen der letzten 30 Tage und den aktiven Schutzfunktionen. Um zu zeigen, dass die Domain von deinem Server ausgeliefert wird, legt der Agent eine Prüfdatei, `/.well-known/infrafence-verification.txt`, im Document Root der Website ab und entfernt sie, wenn das Badge abgeschaltet wird. Eine Website in einem Container hinter einem Reverse Proxy (Coolify, Traefik, Caddy) hat keinen Document Root auf dem Host: Der Agent schreibt dort nichts, und das Dashboard prüft die Domain stattdessen über einen DNS-TXT-Eintrag, `_infrafence.<domain>`. Es ist kein Zertifikat. [Monitoring-Badge](https://infrafence.com/de/features#trust-badge) · [Beispiel einer Transparenzseite ansehen](https://infrafence.com/de/trust/demo)
- **Schutz auch ohne erreichbares Dashboard** — Sperren, Whitelist und Ländersperren bleiben in Kraft, neue Angriffe werden weiter gesperrt, und Ereignisse warten in einer Warteschlange. Angriffsereignisse dürfen höchstens vier Fünftel davon belegen und werden zuerst verworfen, sodass eine Flut nie Malware-, Quarantäne-, Update- oder Agent-Ereignisse verdrängt; ist ihr Anteil voll, werden die eines Typs und einer Adresse innerhalb einer Minute zu einem Ereignis mit `aggregated_count` und `aggregated_since` zusammengefasst. Ab 1.0.53 gehen die Ereignisse nach 30 Sekunden ohne Dashboard in ein Journal auf der Festplatte (`/var/lib/infrafence/event-journal`, nur root), sodass ein Ausfall von Tagen oder Wochen oder ein Neustart in der Zwischenzeit keines davon verliert; ist das Dashboard wieder da, werden sie in ihrer ursprünglichen Reihenfolge gesendet, 100 auf einmal, während neue dringende Ereignisse zuerst gehen. Das Journal belegt höchstens 256 MB und nie mehr als 5 % des freien Speicherplatzes seiner Festplatte; ist es voll, werden Angriffsereignisse zusammengefasst und dann die ältesten verworfen, nie Malware-, Quarantäne-, Update- oder Agent-Ereignisse, und ein Warnereignis meldet, was verworfen und zusammengefasst wurde. [Wenn das Dashboard nicht erreichbar ist](https://infrafence.com/de/dokumentation/dashboard-nicht-erreichbar)
- **Neben CSF und anderen Tools** — InfraFence bleibt in seinen eigenen Chains und ändert nie die Dateien von CSF oder die Regeln anderer Tools; nach `csf -r` stellt es seine eigenen Regeln innerhalb von Sekunden wieder her. [Koexistenz mit anderen Sicherheitstools](https://infrafence.com/de/dokumentation/koexistenz) Neben Imunify360, das seine Regeln jede Minute neu anlegt und seine eigenen Ketten an den Anfang setzt, stellt InfraFence seinen Sprung binnen Sekunden wieder davor (erwartet: einmal pro Stunde protokolliert, nie ein Alarm) und verwirft seine Sperren zusätzlich in der raw-Tabelle, vor den Ketten von Imunify360, sodass sie in der Zwischenzeit gelten. Ein Regelsatz, den du speicherst, während der Agent läuft (`netfilter-persistent save`, `service iptables save`, HestiaCP), wird beim Booten wiederhergestellt: `infrafence-ipsets.service` legt die ipsets des Agenten vorher leer an.
- **Plugin für cPanel & WHM** (verfügbar) **, Plugin für DirectAdmin** (verfügbar) **und Erweiterung für Plesk** (verfügbar), in den Tarifen Basic, Pro und AutoMode und in der kostenlosen Testphase enthalten — Schutzstatus, Sperren, Funde, Ereignisse und Scans pro Website direkt im Panel. [cPanel & WHM](https://infrafence.com/de/integrationen/cpanel-whm) · [Hosting-Panels](https://infrafence.com/de/dokumentation/hosting-panels) · [WHM-Plugin](https://infrafence.com/de/dokumentation/whm-plugin)

---

## Sicher auf Produktionsservern

- **Prüfen vor dem Ändern** — `infrafence-agent preflight` ist eine rein lesende Prüfung des Servers (Firewall und andere Sicherheitswerkzeuge, Webserver, Hosting-Panels, Konfigurationsmanagement, Paketoperationen, Ressourcen). Der Installer führt sie aus, bevor er irgendetwas ändert; der Agent beim Start und täglich.
- **Dein eigener SSH-Zugang ist ab der ersten Minute bekannt** — beim Start und einmal täglich liest der Agent, nur lesend und mit festen Grenzen, die erfolgreichen SSH-Anmeldungen der letzten 30 Tage aus den Authentifizierungs-Logs (auch rotierten und komprimierten), dem Journal des SSH-Dienstes und `wtmp`. Diese Adressen und jede danach gesehene Anmeldung sperrt der Agent nie (Brute Force, Portscan, Land, Bedrohungslisten, Sperren aus dem Dashboard oder dem InfraFence-Netzwerk), und das Dashboard listet sie auf. Eine Anmeldung, die älter ist als das, was die Logs aufbewahren, ist unbekannt: Die Garantie bleibt die Whitelist. Deploy- und Automatisierungskonten (ein Benutzer, der sich in 30 Tagen aus mehr als 10 Netzen angemeldet hat oder im Dashboard eingetragen ist) schützen keine Adresse. [Bekannte SSH-Anmeldungen](https://infrafence.com/de/dokumentation/ssh-und-brute-force#known-ssh-logins)
- **Ein gerade angemeldeter Kunde wird nicht beim ersten Verdacht gesperrt** — eine Adresse mit einer erfolgreichen Anmeldung bei cPanel, WHM, Webmail (dem von cPanel), DirectAdmin, E-Mail (Dovecot, authentifiziertes SMTP in Exim und Postfix) oder FTP in den letzten 7 Tagen wird gemeldet, aber nicht gesperrt, wenn ein vergessenes Mailprogramm ein altes Passwort benutzt, viele 404 auf einmal kommen oder Anmeldungen per SSH, an der Datenbank oder an der Website fehlschlagen; auch die Sperren von AutoMode und aus dem Netzwerk warten. Die Ereignisdetails nennen `not_banned: customer_login`. Ein Freibrief ist das nicht: Web-Shell, Code- oder SQL-Injection, die Suche nach Konfigurationsdateien und Scanner werden sofort gesperrt, und der Schutz endet nach fehlgeschlagenen Anmeldungen an 5 Konten innerhalb eines Tages, die sich nie von dieser Adresse angemeldet haben, nach 300 fehlgeschlagenen Anmeldungen in einer Stunde oder bei der dritten anderen Erkennung an einem Tag. Gesperrte Länder, Bedrohungslisten und deine Firewall-Regeln gelten weiterhin. Es zählen nur Logs, in die deine Kunden nicht schreiben können; Anmeldungen an Mail- und FTP-Servern, die über syslog protokollieren, werden aus dem systemd-Journal gelesen. Plesk: Anmeldungen an E-Mail und FTP, noch nicht die am Panel.
- **Deine Datenbank-Clients werden nicht ausgesperrt** — auf jedem Server sperrt der Datenbank-Watcher ab Agent 1.0.43 nie die Clients, die deine Datenbank per Adresse erlaubt (Hosts der MySQL/MariaDB-Konten, `pg_hba.conf`), oder die Additional MySQL Access Hosts von WHM, ab der ersten Minute, und nach 3 Tagen auch keinen regelmäßigen Client, der eine Verbindung offen hält, egal wie viele Anmeldungen fehlschlagen; eine abgebrochene Verbindung zählt nie für eine Sperre. Setz jeden anderen Client auf die Whitelist, etwa eine Anwendung, die nur ein `%`-Grant erlaubt
- **Vorsichtige Voreinstellungen** — Änderungen am Webserver und eingehendes Blockieren über Bedrohungslisten bleiben aus, bis du sie aktivierst; Agent-Updates stehen auf „Nur benachrichtigen“, bis du automatische Installation wählst, die dann nur in deinem Update-Fenster stattfindet (z. B. 02:00-05:00 in deiner Zeitzone; ein Update, das du mit „Jetzt installieren“ anstößt, und ein Sicherheits-Release werden sofort installiert), und installiert werden nur mit cosign signierte Releases.
- **IPv6 wie IPv4** — ab 1.0.49 gelten Sperren, Whitelist, Bedrohungslisten, gesperrte Länder, gesperrte Bots (Web-Ports), geschlossene Ports, gesperrte Ziele und deine Firewall-Regeln auch über IPv6, in denselben Chains in `ip6tables` (iptables-legacy oder iptables-nft) mit eigenen Sets (`infrafence-bans6`, `infrafence-allow6`, `infrafence-threat6`, `infrafence-geo-xx6`, `infrafence-webblock6`, `infrafence-egress6`). Neighbour Discovery, "Packet too big", Loopback und private Quellen kommen immer durch. **Eine Regel ohne Quelladresse, die sperrt, gilt für IPv4 und IPv6; eine Regel ohne Quelle, die erlaubt, bleibt nur IPv4**, damit ein Update nie einen Port über IPv6 öffnet: dafür braucht die Regel eine IPv6-Quelle. Über IPv6 verschont eine Regel, die alle sperrt, die Whitelist und die Adressen mit offener SSH-Sitzung oder einem vom Agenten geschützten SSH-Login. Auf einem Server ohne oder mit deaktiviertem IPv6 ändert sich nichts und nichts schlägt fehl; dort wird eine IPv6-Sperre abgelehnt, statt als aktiv zu erscheinen. Ohne `ipset`, das `ip6tables` nutzen kann, sind IPv6-Sperren und gesperrte Ziele je eine Regel, und Bedrohungslisten und Länder gelten nur über IPv4.
- **Eigene Firewall-Chains** — jede Regel liegt in den `INFRAFENCE`-Chains des Agenten, aufgerufen aus `INPUT` (und `DOCKER-USER`), atomar neu aufgebaut und innerhalb von Sekunden automatisch wiederhergestellt, falls ein anderes Werkzeug (ufw, firewalld, CSF) sie entfernt. Schreibt ein Werkzeug dieselben Regeln in festen Abständen neu, werden sie jedes Mal wiederhergestellt, aber einmal pro Stunde zusammengefasst statt jede Minute gemeldet. Deine bestehenden Regeln werden nie verändert. IPs auf der Whitelist werden ausgenommen, nie freigeschaltet.
- **Saubere Deinstallation** — entfernt den Agenten und alles, was er hinzugefügt hat: Firewall-Chains, Webserver-Änderungen, den Dienst. Enthält ein gespeicherter Regelsatz noch die Chains von InfraFence, nennt es ihn und den Befehl, mit dem du ihn neu speicherst.

---

## Funktionsweise

```
SSH, web, mail, database and FTP logs · DNS packets · connections · files
    │
    ▼
Detectors (per log line, per packet, periodic scans)
    │
    ▼
Per-IP scoring (web) / thresholds (SSH, mail, DB, FTP)
    │
    ▼
Ban → ipset "infrafence-bans" in the INFRAFENCE chain
      (without ipset: one rule per IP in the chain, up to 500)
    │
    └──► event and ban reported to the dashboard (HTTPS)

Dashboard changes (settings, bans, whitelist, rules, scans)
    └──► pushed to the agent in about a second (real-time channel),
         checked on every heartbeat (60 s), full sync every 5 minutes
```

Der Agent **sperrt niemals** reservierte oder private IPs, die eigenen Adressen des Servers, die Adresse des Dashboards oder IPs auf der Whitelist — selbst wenn er dazu aufgefordert wird.

---

## Installation

### Linux

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

| Option | Wirkung |
|---|---|
| `--dry-run` | Prüft den Server und zeigt den Plan; ändert nichts. Kein Token nötig |
| `--no-ipset` | Installiert `ipset` nicht (Sperren funktionieren weiterhin, bis zu 500; Länder-Sperre und Bedrohungslisten benötigen es) |
| `--fips` | Startet den Agenten im FIPS-140-3-Modus ([FIPS 140-3](#fips-140-3)); bleibt bei erneuten Ausführungen und Updates erhalten, `--no-fips` schaltet ihn ab |
| `--skip-checksum` | **Unsicher.** Installiert auch dann, wenn Prüfsumme oder Signatur des Releases nicht heruntergeladen werden können (die Binärdatei wird gar nicht geprüft). Nur für ein Netz, das die Dateien `.sha256` und `.sig` und sonst nichts blockiert |
| `--uninstall` | Entfernt den Agenten und alles, was er hinzugefügt hat |

Der Agent wird nur von GitHub Releases heruntergeladen, und der Installer bricht ab, wenn die Prüfsumme oder die Signatur des Release fehlt oder nicht passt. Das Let's-Encrypt-Stammzertifikat, das er eventuell braucht (ISRG Root X1), ist mit festgelegtem Fingerabdruck im Skript enthalten, statt heruntergeladen zu werden. [Was der Installer macht](https://infrafence.com/de/dokumentation/was-der-installer-macht)

**Voraussetzungen:** x86-64 oder ARM64, root-Zugriff, `iptables`; systemd, upstart oder sysvinit. Der Installer nutzt `apt`, `dnf` oder `yum` für fehlende Abhängigkeiten und installiert `ipset` nur, wenn die Serverprüfung dies als sicher einstuft.

**Vor jedem Release getestet** auf 15 Distributionen: Ubuntu 20.04, 22.04, 24.04 und 26.04, Debian 12 und 13, Rocky Linux 8 und 9, AlmaLinux 8 und 9, CentOS Stream 9, Oracle Linux 9, Fedora 41 und 42, Amazon Linux 2023. Auf jeder läuft der echte Installer, erkennt einen SSH-Brute-Force-Angriff, sperrt ihn in der Firewall und deinstalliert sich sauber. Andere Distributionen der Debian- und RHEL-Familie funktionieren meist: Starte den Installer zuerst mit `--dry-run`. Siehe [Unterstützte Distributionen](https://infrafence.com/de/dokumentation/unterstuetzte-distributionen).

### Docker

```bash
docker run -d --name infrafence-agent --restart unless-stopped \
  --privileged --network host --pid host \
  -v /var/log:/var/log:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v infrafence-config:/etc/infrafence \
  -e INFRAFENCE_TOKEN=<YOUR_TOKEN> \
  ghcr.io/infrafence/infrafence-agent:latest
```

Multi-Architektur-Image (amd64 + arm64), mit jedem Release veröffentlicht. Ein Stack für Docker Swarm liegt in [docker-compose.swarm.yml](docker-compose.swarm.yml).

### Kubernetes

Erstelle im Dashboard einen Cluster-Schlüssel (Einstellungen → Kubernetes), dann:

```bash
helm install infrafence-agent oci://ghcr.io/infrafence/charts/infrafence-agent \
  --namespace infrafence --create-namespace \
  --set apiKey="IFK-..." --set clusterName="production"
```

Jeder Knoten registriert sich als eigener Server. Alle Werte, Upgrades und GitOps: [Kubernetes](https://infrafence.com/de/dokumentation/kubernetes) in der Dokumentation und das [Chart-README](charts/infrafence-agent/README.md).

### Deinstallation

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --uninstall
```

---

## OPNsense-Firewalls

Dasselbe Dashboard schützt auch ein Netzwerk von der OPNsense-Firewall davor aus. Die Firewall verbindet sich wie ein Server, mit ihrem eigenen Installations-Token.

Das Plugin `os-infrafence` installiert den Agenten auf der Firewall. Er füllt nur seine eigenen pf-Tabellen (Sperren, Bedrohungs-Feed, blockierte Länder) hinter reinen Blockregeln auf den Interfaces, die du wählst, fügt nie eine Pass-Regel hinzu und ändert nie deine Regeln oder die `config.xml`. Er liest das Firewall-Log, Suricata, SSH-, GUI- und VPN-Anmeldungen und prüft die Konfiguration der Firewall nur lesend. Im Lernmodus meldet er und blockiert nichts; nie gesperrt werden private Adressen, die Adressen und Netze der Firewall selbst, Gateways, DNS-Server, VPN-Peers, das Dashboard, die Adressen, von denen sich Administratoren angemeldet haben, und die Erlaubt-Liste.

**Unterstützt:** OPNsense 26.1 und 26.7, amd64 und aarch64.

Öffne im Dashboard **Server → Server hinzufügen → OPNsense** für ein Token und führe dann auf der Firewall als root aus (per SSH oder über *Diagnostics → Command Prompt*):

```sh
fetch -o - https://pkg.infrafence.com/opnsense-install.sh | sh
```

Der Befehl prüft den Repository-Schlüssel gegen den Fingerabdruck im Skript, fügt das signierte InfraFence-Repository hinzu und installiert das Plugin; Updates kommen danach wie bei jedem Plugin über *System → Firmware*. Öffne *Services → InfraFence*, wähle die Interfaces, füge das Token ein und verbinde. Beim Deinstallieren des Plugins werden seine Tabellen geleert und seine Aliase entfernt. Details: [OPNsense](https://infrafence.com/de/dokumentation/opnsense).

---

## Konfiguration

Fast alles wird im Dashboard eingestellt und erreicht die Server in etwa einer Sekunde: Brute-Force-Schwellenwerte, Sperrdauer, Überwachungsmodus, WAF-Regeln, Bot-Entscheidungen, Whitelist, gesperrte Länder, Zeitplan der Malware-Scans, DNS-Inspektion, Webserver-Änderungen, Blockieren über Bedrohungslisten, automatische Updates. Vollständige Referenz: [Konfiguration](https://infrafence.com/de/dokumentation/konfiguration).

Auf dem Server:

| Umgebungsvariable | Wirkung |
|---|---|
| `AUTH_LOG_PATH` | SSH-Logdatei, die statt des systemd-Journals gelesen wird (Standard: das Journal auf Systemen mit systemd, sonst `/var/log/auth.log` oder `/var/log/secure`) |
| `WEB_LOG_PATH` | Web-Access-Logs, kommagetrennt (Standard: erkannt aus nginx, Apache, LiteSpeed, Caddy, HAProxy, Traefik, Panels, Docker) |
| `MAIL_LOG_PATH`, `DB_LOG_PATH`, `FTP_LOG_PATH` | Ersetzen die erkannten Mail-, Datenbank- und FTP-Logs |
| `MODSEC_AUDIT_LOG` | ModSecurity-Audit-Log |
| `GEOIP_DB_PATH` | Länderdatenbank (MaxMind-DB-Format), die statt der vom Dashboard nach `/etc/infrafence/geoip-country.mmdb` geladenen verwendet wird; ist sie gesetzt, wird nichts heruntergeladen |
| `INFRAFENCE_CONFIG` | Konfigurationsdatei des Agenten (Standard `/etc/infrafence/config.json`) |

Setze sie mit `sudo systemctl edit infrafence-agent` (`[Service]` → `Environment=...`) und starte den Dienst neu.

**Docker-Labels** an deinen Containern: `infrafence.monitor` (`true`/`false`), `infrafence.log-path` (Pfade auf dem Host), `infrafence.domain` (Domains). Ab 1.0.35 listet der Agent auch die Domains der Container hinter einem Reverse Proxy auf, nur lesend, aus den Labels, die der Proxy selbst liest: `traefik.http.routers.<name>.rule` von Traefik (`Host(...)`; `HostRegexp` wird übersprungen) und die Site-Adressen `caddy` / `caddy_<n>` von Caddy. So funktioniert Coolify (`coolify-proxy`, Traefik oder Caddy), ohne dass du ein Label setzen musst. Sie werden alle 2 Minuten aktualisiert und mit dem Heartbeat gesendet; der Agent führt im Proxy-Container nie etwas aus.

**Traefik, Caddy, HAProxy und Webserver in Containern.** Dieselben Regeln lesen auch das Access-Log von Traefik (JSON oder das Standardformat von Traefik), aus der mit `--accesslog.filepath` gesetzten Datei (ermittelt aus Befehl, Umgebung oder statischer Konfigurationsdatei des Containers und seinen Mounts) oder aus der Ausgabe des Containers; das JSON-Access-Log von Caddy (`log { output file ... }` im Caddyfile des Hosts oder die Ausgabe eines Caddy-Containers); das HTTP-Log von HAProxy (`option httplog`) in `/var/log/haproxy.log`; und die Ausgabe von nginx-, Apache- (httpd, WordPress) und LiteSpeed-Containern, die Port 80/443 veröffentlichen oder hinter einem Proxy stehen, dessen Log nicht gelesen wird. Hinter einem Proxy-Container wird der Client nur für Anfragen von der Adresse des Proxys selbst aus `X-Forwarded-For` genommen. In den JSON-Logs von Traefik und Caddy ist der Client die Adresse, die sich verbunden hat (`ClientAddr`, `remote_ip`); der Client, den der Proxy aus einem weitergeleiteten Header genommen hat (`ClientHost`, `client_ip`), wird nur bei einer Verbindung von einer privaten Netzadresse (ein vorgeschalteter Load Balancer) oder einem Cloudflare-Edge verwendet, und dann nur die Adresse, die dieser Hop hinzugefügt hat (der Eintrag ganz rechts in `X-Forwarded-For`). Eine Cloudflare-Edge-Adresse wird nie gesperrt: Der Besucher wird aus `CF-Connecting-IP` genommen, eine Anfrage ohne diesen Header wird übersprungen. Alles nur lesend, über die Docker-API; der Agent ändert nie die Konfiguration eines Proxys. Traefik schreibt standardmäßig kein Access-Log, auch nicht der von Coolify: Dann schreibt der Agent einmal ins Log, was du ergänzen musst, und meldet es mit dem Heartbeat, damit das Dashboard es anzeigt. Öffne in Coolify **Servers › dein Server › Proxy › Configuration**, füge diese Zeilen zum `command` des Proxys hinzu, speichere und starte den Proxy neu:

```yaml
      - '--accesslog=true'
      - '--accesslog.format=json'
      - '--accesslog.filepath=/traefik/access.log'
      - '--accesslog.fields.headers.names.User-Agent=keep'
```

Auf dem Host ist die Datei `/data/coolify/proxy/access.log`, und Coolify rotiert sie nicht: Lege eine logrotate-Regel mit `copytruncate` an. Hinter Cloudflare ergänze auch `--accesslog.fields.headers.names.Cf-Connecting-Ip=keep`. Anderswo (Dokploy, eigenständiges Traefik) reichen `--accesslog=true`, `--accesslog.format=json` und die User-Agent-Zeile: Der Agent liest die Ausgabe des Containers.

**Befehle:** `infrafence-agent preflight [--json]` (rein lesende Serverprüfung), `infrafence-agent status [--json]` (lokaler Status, siehe unten), `infrafence-agent version` (installierte Version), `infrafence-agent check`, `infrafence-agent uninstall --clean`. Alle Befehle: [Befehlsreferenz](https://infrafence.com/de/dokumentation/befehlsreferenz).

**Wenn das Dashboard nicht erreichbar ist** (ab 1.0.53), schützt der Agent weiter mit der zuletzt erhaltenen Kopie, egal wie alt: Sperren, Whitelist, gesperrte Länder, Überwachungsmodus, Firewall-Regeln, WAF-Einstellungen, Bot-Richtlinie, Malware-Signaturen und Scan-Zeitplan, die Bedrohungs-Feeds, Bot-Listen, Länderdatenbank und YARA-Regeln. Jede wird auf der Festplatte gespeichert (0600, atomar ersetzt), beim Start ohne Netzwerk wieder geladen und nur durch eine neuere Kopie ersetzt, nie wegen ihres Alters verworfen. Ereignisse kommen in die Warteschlange und werden gesendet, sobald das Dashboard wieder da ist; Sperren aus der Zwischenzeit werden dann gemeldet. `sudo infrafence-agent status` zeigt, ob das Dashboard erreichbar ist (oder seit wann nicht), den letzten Sync und Heartbeat, die Sperren (eigene und vom Dashboard), Whitelist, Länder, Ereignis-Warteschlange und das Alter jeder Liste; `--json` liefert dasselbe als JSON. Exit-Status: 0 alles in Ordnung, 1 offline oder eingeschränkt (eine veraltete Liste, Schutz abgeschaltet, Agent läuft nicht), 2 keine Statusdatei. Der Agent schreibt sie alle 30 Sekunden nach `/var/lib/infrafence/status.json` (OPNsense: `/var/db/infrafence/status.json`). Nach 15 Minuten ohne Dashboard schreibt er ein `WARNING` ins Journal, höchstens alle 6 Stunden eine Erinnerung und bei der Wiederherstellung eine Zeile mit der Dauer des Ausfalls und dem, was lokal getan wurde. Zwei optionale Schlüssel in `/etc/infrafence/config.json` (OPNsense: `/usr/local/etc/infrafence/config.json`), beim Start gelesen:

| Schlüssel | Wirkung |
|---|---|
| `offline_alert_after_minutes` | Minuten ohne Dashboard bis zur Warnung (Standard 15, 1 bis 10080) |
| `offline_alert_command` | Absoluter Pfad zu einer ausführbaren Datei, die bei der Warnung, jeder Erinnerung und der Wiederherstellung gestartet wird: keine Shell, keine Argumente, 30 Sekunden Limit. Sie muss eine reguläre Datei sein, die root gehört und für niemanden sonst beschreibbar ist, sonst wird sie abgelehnt (mit Log-Eintrag). Ihre Umgebung: `INFRAFENCE_EVENT` (`offline`, `offline_reminder`, `online`), `INFRAFENCE_AGENT_ID`, `INFRAFENCE_HOSTNAME`, `INFRAFENCE_OFFLINE_SINCE`, `INFRAFENCE_OFFLINE_SECONDS`, `INFRAFENCE_LOCAL_BANS`, `INFRAFENCE_EVENTS_QUEUED`, `INFRAFENCE_EVENTS_DROPPED`; nie das Agent-Token. Standard: keine |

Details: [docs/offline.md](docs/offline.md).

**Air-gapped-Server** (ab 1.0.54 unter Linux, ab 1.0.55 auf OPNsense-Firewalls): `install.sh --standalone --binary <Datei> [--policy <Datei>]` installiert ohne Token und ohne Netzwerk (Monitor-Modus, bis du eine Policy setzt). Mit `"standalone": true` und einer lokalen `policy` in `config.json` kontaktiert der Agent nie das Dashboard, GitHub oder einen Listenanbieter; Ereignisse landen im Journal und bei einem optionalen `alert_command`. Listen, Signaturen, YARA-Regeln, die Länderdatenbank und Agent-Updates kommen als Ed25519-signierte Offline-Bundles: `sudo infrafence-agent bundle verify|import <Datei>.ifbundle` prüft alles, bevor etwas geändert wird, und lehnt Downgrades ab. Auf Standalone-Agents brauchst du für Listenimporte eine signierte Offline-Lizenz (`infrafence-agent license install|show`); ohne sie laufen Schutz und Binary-Updates weiter. `infrafence-agent policy check` prüft deine Policy. Auf OPNsense installierst du mit `opnsense-install.sh --standalone --repo <Kopie des Repositorys> [--policy <Datei>]` aus einer signierten lokalen Kopie des Paket-Repositorys; die Policy landet in den pf-Tabellen der Firewall, und die Bundles bringen das Agent-Paket mit (`bundle build --pkg`, das Paket des Releases samt Signatur, geprüft, bevor pkg es liest), das pkg installiert und zurückrollt, wenn der neue Agent nicht startet. Details: [docs/airgapped.md](docs/airgapped.md).

**Mesh zwischen Agenten** (ab 1.0.54, standardmäßig aus): Agenten im selben Netz teilen Sperren direkt miteinander, ohne Dashboard. Ein Angreifer, der auf einem Server gesperrt wird, ist so innerhalb von Sekunden auch auf den anderen gesperrt, auch während eines Dashboard-Ausfalls oder an einem abgeschotteten Standort (air-gapped). Jeder Agent nennt seine Peers (`host:port`, keine automatische Erkennung) und eine gemeinsame Schlüsseldatei im Abschnitt `mesh` von `/etc/infrafence/config.json`; den Schlüssel erzeugst du mit `sudo infrafence-agent mesh keygen --out /etc/infrafence/mesh.key` und kopierst ihn auf jeden Peer (root, Modus 0600). Die Peers sprechen über **TCP-Port 27946** (öffne ihn nur zwischen ihnen; der Agent öffnet ihn nie). Jede Nachricht ist mit HMAC-SHA256 authentifiziert, mit einem Uhrzeitfenster von ±120 Sekunden und Schutz vor Wiederholung; verbinden dürfen sich nur die Adressen der eingetragenen Peers. Eine Sperre von einem Peer durchläuft dieselben Prüfungen und denselben Weg wie die eigenen Sperren des Agenten (Whitelist, private und eigene Adressen, die des Dashboards und der Peers, kürzliche SSH- und Kunden-Logins, die DNS-Resolver, NTP-Server, Gateways und ausgehenden Verbindungen des Servers, CDNs, geteilte VPN-Ausgänge, verifizierte Crawler, Überwachungsmodus), mit Limits pro Peer und insgesamt und höchstens 24 Stunden, und wird als `mesh:<Grund>` gemeldet. `sudo infrafence-agent mesh status [--json]` zeigt die Peers, den letzten Kontakt und die Zähler für gesendet/empfangen/abgelehnt. Das Mesh ist eine Enterprise-Funktion: Ab dem Release nach 1.0.54 startet es nur mit einer installierten Lizenz, die `mesh` enthält (`sudo infrafence-agent license install <Datei>`), und eine abgelaufene Lizenz hält ein laufendes Mesh nie an, du bekommst nur eine Warnung. Details: [docs/mesh.md](docs/mesh.md).

**Hosting-Panels (cPanel/WHM, Plesk, DirectAdmin):** Die Panel-Plugins führen `infrafence-agent panel <command> --json` als root aus und lesen ein JSON-Objekt von stdout (`{"ok": true, ...}` oder `{"ok": false, "error": "<code>", "message": "..."}`, Exit-Status 0 nur bei ok). Befehle: `status`, `bans [--limit N]`, `unban <ip>`, `allow <ip> [--note ...]`, `allowlist`, `disallow <ip>`, `findings [--limit N]`, `events [--limit N] [--since 24h]`, `coexistence`, `sites`, `scan <document root>`, `map [--hours 24|168]`, `score`, `ssh-logins [--limit N]`, `db-clients`; die Befehle, die etwas ändern, brauchen `--actor <Panel-Benutzer>` und werden dem Dashboard als Ereignisse mit der Quelle `panel` gemeldet. Der Befehl spricht über `/run/infrafence/panel.sock` mit dem laufenden Agenten (nur root, Modus 0600, kein Netzwerkport); läuft kein Agent, antwortet er trotzdem, mit `"agent_running": false`. Die Plugins sind in den Tarifen Basic, Pro und AutoMode enthalten (Agent 1.0.34 oder neuer): `status` antwortet immer, mit `"entitled"` und `"entitlement"` (`ok`, `plan_required`, `unpaid`, `unknown`); jeder andere Befehl antwortet nur mit diesem Fehler und ohne Daten, wenn die Organisation keinen Anspruch hat (ein Tarif ohne die Plugins, Schutz nach 24 Stunden Ablehnung abgeschaltet, oder der Tarif ist noch nicht bekannt). Der Tarif der letzten erfolgreichen Synchronisierung bleibt über Neustarts erhalten, damit ein Ausfall des Dashboards das Plugin nicht leert. `map` (die Angriffe auf diesen Server nach Land und Kategorie) und `score` (sein Sicherheitswert und der Verlauf über 30 Tage) kommen vom Dashboard, brauchen Agent 1.0.33 oder neuer und werden vom Agenten zwischengespeichert: höchstens eine Anfrage alle 5 Minuten für die Karte und alle 15 Minuten für den Wert, mit `"stale": true`, wenn das Dashboard nicht erreichbar ist. Alle Felder jeder Antwort: [docs/panel-json.md](docs/panel-json.md) (auf Englisch).

**Offen oder behoben:** Jedes Problem-Ereignis, das der Agent meldet (ein offener Datenbank-Port, eine geänderte Systemdatei, eine riskante PHP-Einstellung, Malware...), trägt `details.subject` (`port:tcp/3306`, `file:/etc/passwd`...). Ab 1.0.34 sagen `panel events` und `panel findings`, ob jedes Problem noch `open` oder `resolved` ist (`subject`, `state`, `resolved_at`, `resolved_how`): im Dashboard behoben oder vom Agenten selbst (ein Port, den seine Firewall geschlossen hat, ein angewendeter und geprüfter Fix, eine Datei in Quarantäne, ein aktualisiertes Paket). Ein Datenbank-Port, den die Firewall des Agenten schließt, wird beim Neustart des Agenten nicht mehr als offen gemeldet. Details: [docs/panel-json.md](docs/panel-json.md#problems-and-resolution) (auf Englisch).

**Wer den Server erreicht, Details der Ereignisse:** Ab 1.0.41 listet `panel ssh-logins [--limit N]` die Adressen mit einer SSH-Anmeldung in den letzten 30 Tagen (Benutzer, erste und letzte Anmeldung, Anzahl, aus den Logs gelesen und/oder live gesehen, Land, wenn die Länderdatenbank des Agenten es kennt) und `panel db-clients` die regelmäßigen Clients der Datenbank-, Cache- und Admin-Ports (an 3 oder mehr der letzten 7 Tage gesehen, erstes und letztes Mal) und die deklarierten (die Additional MySQL Access Hosts von cPanel); für jeden steht da, ob er jetzt auf der Allowlist dieses Servers steht (`allowed`). Jede SSH-Anmeldung sagt auch, ob der Anmeldeschutz die Adresse schützt (`protected`), und wenn nicht, warum (`not_protected`: nur SSH-Dienstbenutzer haben sich von dort angemeldet). Beide werden auf dem Server aus den Listen beantwortet, die der Agent ohnehin führt, ohne das Dashboard zu fragen. `panel events` gibt außerdem zu jedem Ereignis die `details`, die die Plugins zeigen: Postfach, Protokoll, Anmeldeverfahren und Versuche eines Mail-Angriffs, die CVE, den Angriffstyp, das Regelwerk und die Website einer WAF-Blockierung, die Datenbank und die Adressen einer offenen Datenbank (`bind_address`). Details: [docs/panel-json.md](docs/panel-json.md#ssh-logins) (auf Englisch).

**Plugin-Version:** Das Panel-Plugin wird im Dashboard (Panel-Plugins) aktualisiert, nicht mit dem Agenten. Ab 1.0.35 liest der Agent die Version des installierten WHM-Plugins (nur lesend: `/usr/local/share/infrafence-whm/VERSION`, sonst das Paket `infrafence-whm`; beim Start, höchstens einmal pro Stunde und sofort wieder, sobald sich die VERSION-Datei ändert) und schickt sie mit dem Heartbeat (`panel_plugin`). `panel status` zeigt sie als `plugin_installed`, neben `plugin_latest`, der neuesten Version, die das Dashboard bei der Synchronisierung schickt. So kann das Plugin dir sagen, wenn ein Update verfügbar ist. Ab 1.0.50 macht er dasselbe für das DirectAdmin-Plugin (`/usr/local/directadmin/plugins/infrafence/VERSION`, es gibt kein Paket), ab 1.0.58 auch für die Plesk-Erweiterung (`/usr/local/psa/admin/plib/modules/infrafence/VERSION`). Details: [docs/panel-json.md](docs/panel-json.md#status).

---

## Noch nicht verfügbar

Eine ehrliche Liste dessen, was es heute noch nicht gibt:

- **SSH-Erkennungsmuster pro Server** aus dem Dashboard

Wir arbeiten daran; das [Changelog](CHANGELOG.md) sagt, wann sie kommen.

---

## Architektur

```
┌──────────────────────────────────────────────┐
│              InfraFence dashboard             │
│   web app + API · Postgres · real-time push   │
└───────────────────────┬──────────────────────┘
                        │ HTTPS (agent → dashboard)
                        │ real-time channel (dashboard → agent)
        ┌───────────────┼───────────────┐
        ▼               ▼               ▼
   ┌─────────┐    ┌─────────┐    ┌─────────┐
   │  Agent  │    │  Agent  │    │  Agent  │
   │  (VPS)  │    │ (Docker)│    │  (...)  │
   └─────────┘    └─────────┘    └─────────┘
```

Der Agent ist ein einzelnes statisches Go-Binary (~9 MB, ohne Abhängigkeiten) und läuft als systemd-Dienst (oder upstart/sysvinit) oder als Docker-Container. Auf dem Demo-Server nutzt er etwa 25 MB Arbeitsspeicher und weniger als 1 % CPU.

---

## Sicherheit und Vertrauen

| | Detail |
|---|---|
| **Quelloffen einsehbar** | Der Agent steht unter der BSL 1.1: kostenlos im Produktivbetrieb auf deinen Servern und denen deiner Kunden, vollständig transparent, und du kannst jede Zeile vor der Installation prüfen. |
| **Was er liest** | System- und Webserver-Logs, die Dateien der Websites für den Malware-Scan (einschließlich `.env` und Konfigurationsdateien), WordPress-Beiträge und -Benutzer für den WordPress-Scan sowie den DNS-Verkehr und die Netzwerkverbindungen des Servers. |
| **Was er sendet** | Nur Sicherheitsereignisse: IP des Angreifers, Typ, Zeit und die zum Verständnis nötigen Details — bei einem Web-Angriff die auslösende Logzeile, bei Malware der Dateipfad und der gefundene Text. Vollständige Logs und Dateien verlassen deinen Server nie. Keine Telemetrie, keine Weitergabe an Dritte. |
| **Firewall** | Eigene `INFRAFENCE`-Chains; deine bestehenden Regeln werden nie verändert. |
| **Signierte Binaries** | Jedes Release wird von GitHub Actions gebaut, mit [Cosign](https://github.com/sigstore/cosign)-Signaturen und [Herkunftsnachweis](https://github.com/infrafence/infrafence-agent/attestations). |
| **Saubere Deinstallation** | `install.sh --uninstall` entfernt den Agenten und alles, was er hinzugefügt hat. |
| **FIPS 140-3** | Der Agent verwendet ein nach FIPS 140-3 validiertes kryptografisches Modul (das Go Cryptographic Module v1.26.0, CMVP-Zertifikat #5581); der FIPS-Modus ist optional. Siehe unten. |

Details in [SECURITY.md](SECURITY.md).

### FIPS 140-3

Die Release-Builds (Linux amd64 und arm64, die Kubernetes-Builds und das Image sowie der FreeBSD/OPNsense-Build) werden gegen das eingefrorene **Go Cryptographic Module v1.26.0** kompiliert (Snapshot `v1.26.0-cd900eea`, Go 1.27.5 oder neuer), NIST-CMVP-Zertifikat [#5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581): Der Agent verwendet ein nach FIPS 140-3 validiertes kryptografisches Modul. Der FIPS-Modus ist **standardmäßig aus**, der Agent verhält sich also wie bisher; so schaltest du ihn ein:

| Installation | Option |
|---|---|
| Linux (`install.sh`) | `--fips` (ein systemd-Drop-in, `infrafence-agent.service.d/fips.conf`, mit `GODEBUG=fips140=on`; bleibt bei erneuten Ausführungen und Agent-Updates erhalten; `--no-fips` entfernt es) |
| Docker / Compose / Swarm | `-e INFRAFENCE_FIPS=true` |
| Helm | `--set fips.enabled=true` |
| OPNsense | `infrafence_fips="YES"` in `/usr/local/etc/rc.conf.d/infrafence`, dann den Dienst neu starten |

Im FIPS-Modus verwendet TLS nur FIPS-zugelassene Versionen, Cipher-Suites, Schlüsselaustauschverfahren und Zertifikate (TLS 1.2 und 1.3 mit AES-GCM, NIST-Kurven und ML-KEM-Hybriden), und die Kryptografie des Agenten führt die Selbsttests des Moduls aus und nutzt zugelassene Algorithmen. Beim Start protokolliert der Agent den Modus und die Modulversion (`[fips] FIPS 140-3 mode on; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)`). Die Validierung gilt für das kryptografische Modul, nicht für den Agenten oder InfraFence als Produkt. Mehr in [docs/fips.md](docs/fips.md).

---

## Mitwirken

Beiträge sind willkommen. [Öffne ein Issue](https://github.com/infrafence/infrafence-agent/issues) vor größeren Änderungen.

```bash
go build -o infrafence-agent ./cmd/infrafence-agent
go test ./...
bash scripts/firewall-integration.sh   # real firewall tests in Docker
```

## Lizenz

Der Agent ist source-available unter der [Business Source License 1.1](LICENSE) (Lizenzgeber: ComCart S.r.l.). Der Produktivbetrieb mit dem InfraFence-Dashboard ist auf beliebig vielen Servern kostenlos, auch auf denen deiner Kunden, solange du damit kein Konkurrenzprodukt baust. Ab Version 1.0.56 brauchen die Enterprise-Funktionen (Standalone-/Offline- oder Air-Gapped-Betrieb, Offline-Bundles, das Peer-Mesh und die Verwaltung über ein On-Premises-Dashboard) im Produktivbetrieb eine kommerzielle Lizenz, die ComCart S.r.l. auf Grundlage eines Vertrags mit dir ausstellt; die Lizenzprüfung zu entfernen oder zu umgehen, um sie zu nutzen, ist nicht erlaubt. Evaluierung, Tests und Entwicklung bleiben kostenlos. Vier Jahre nach jeder Veröffentlichung steht diese Version unter der Apache-Lizenz 2.0 zur Verfügung.

<p align="center">
  <a href="https://infrafence.com">infrafence.com</a>
</p>
