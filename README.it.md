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

<h3 align="center">Ferma l'attacco. Correggi ciò che l'ha fatto entrare.</h3>

<p align="center">
  InfraFence blocca gli attacchi ai tuoi server Linux mentre accadono, in entrata e in uscita. Poi rinforza la configurazione, applica le patch e verifica il risultato, e annulla ogni correzione che rompe qualcosa.<br>
  Brute force SSH, attacchi web, bot, malware, minacce DNS e in uscita, integrità dei file, Docker — con impostazioni sicure, gestito da un'unica dashboard.
</p>

<p align="center">
  <a href="https://github.com/infrafence/infrafence-agent/releases"><img src="https://img.shields.io/github/v/release/infrafence/infrafence-agent?label=version&color=brightgreen" alt="Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSL%201.1-blue.svg" alt="License: BSL 1.1"></a>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white" alt="Go"></a>
  <a href="https://github.com/infrafence/infrafence-agent"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20OPNsense-orange?logo=linux&logoColor=white" alt="Platform"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/infrafence/infrafence-agent"><img src="https://api.securityscorecards.dev/projects/github.com/infrafence/infrafence-agent/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="https://infrafence.com/it/">Sito</a> ·
  <a href="https://infrafence.com/it/prezzi">Prezzi</a> ·
  <a href="https://infrafence.com/it/documentazione">Documentazione</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://github.com/infrafence/infrafence-agent/issues">Segnalazioni</a>
</p>

---

## Perché InfraFence

- **Vede cosa esce dal server.** Segnala le connessioni in uscita verso IP noti come malevoli e legge ogni query DNS a livello di pacchetto, legata al programma che l'ha fatta: tunnel DNS e domini casuali (DGA) arrivano con nome del processo e pid.
- **Sa chi era collegato.** Ogni sessione SSH riceve un punteggio di rischio da 0 a 100, che sale se WAF, integrità dei file, malware, port scan, traffico in uscita o DNS scattano mentre è aperta.
- **Correzioni che non fermano la produzione.** Dopo ogni modifica (chiusura di una porta, blocco del traffico in uscita, correzione di hardening, virtual patch) controlla SSH e i siti monitorati, e annulla la modifica se smettono di rispondere.
- **Un'AI che agisce solo entro limiti fissi.** AutoMode sceglie da un catalogo fisso di azioni, non esegue mai comandi propri e non blocca mai i tuoi indirizzi né i tuoi accessi SSH. Le azioni che non sono automatiche (per esempio chiudere una porta MySQL o PostgreSQL che non è sotto attacco, alcune correzioni PHP, una patch virtuale fuori dalla regola automatica) attendono l'approvazione nella dashboard, e può deciderle solo un proprietario o un admin che ha effettuato l'accesso con l'autenticazione a due fattori. [Cosa richiede la tua approvazione](https://infrafence.com/it/documentazione/automode#what-needs-your-approval)

Starter è gratis per un server, piani a pagamento da 8,90 € per server al mese: [vedi i prezzi](https://infrafence.com/it/prezzi).

## Avvio rapido

Crea un token di installazione nella dashboard (Server → Aggiungi server), poi sul server, come root:

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

Vuoi prima vedere cosa farebbe? Aggiungi `--dry-run` (non serve il token): scarica l'agente, controlla il server in sola lettura, mostra il piano e non modifica nulla.

Un firewall OPNsense? Vedi [Firewall OPNsense](#firewall-opnsense).

> **[Ottieni il tuo token su infrafence.com](https://infrafence.com/add-server)** — il piano Starter è gratuito e include 1 server con protezione completa.

## Audit di sicurezza gratuito

Nessun account necessario. Sul server, come root:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh
```

Scarica l'agente, ne verifica checksum e firma della release (con `openssl`, come fa `install.sh`: senza `openssl` si ferma prima di scaricare qualsiasi cosa), esegue un audit una tantum in sola lettura (al massimo un minuto, a bassa priorità) e cancella il binario. Non installa nulla e non cambia nulla: nessun servizio, nessuna regola firewall, nessun pacchetto, nessun file di configurazione.

- **Cosa legge:** la configurazione SSH, le porte in ascolto (database, Redis, API Docker… aperti a internet), gli aggiornamenti in sospeso dalla cache del gestore pacchetti, il firewall e la protezione brute force presenti, gli account con UID 0 o senza password, i file di sistema scrivibili da tutti, le impostazioni PHP rischiose, e i login SSH falliti e gli attacchi web delle ultime 24 ore nei log.
- **Cosa invia:** id dei controlli e fatti brevi (per esempio `ssh.password_auth: yes`), conteggi, e gli indirizzi che hanno attaccato il server. Gli indirizzi degli attaccanti sono quelli nei log del server: se accessi falliti o richieste sospette sono arrivati dal tuo ufficio, o tramite una CDN o un proxy davanti al server, quell'indirizzo può comparire nell'elenco (il dashboard scarta l'indirizzo da cui il report viene inviato). Mai il nome host, gli indirizzi del server, nomi utente diversi da root, contenuti di file o segreti. Ogni campo viene stampato prima dell'invio e, in un terminale, attende 5 secondi prima di inviare (Ctrl+C annulla, non viene inviato nulla); ricevi un link privato al risultato, valido 7 giorni.
- **Non inviare nulla:** aggiungi `--no-upload` e il report viene solo stampato nel terminale:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh -s -- --no-upload
```

---

## Cosa rileva

### SSH e brute force
15 schemi di rilevamento nel log SSH: password errate, utenti inesistenti, errori PAM, scansioni prima dell'autenticazione, incompatibilità di protocollo, interruzioni dello scambio di chiavi. Gli attaccanti vengono bannati sul firewall per durate progressive — 24 ore, 7 giorni, 30 giorni, poi permanente — o per la durata che scegli nella dashboard. Un indirizzo condiviso da molte persone insieme (un'uscita Cloudflare WARP, `104.28.0.0/16`) viene comunque bannato se attacca, ma un ban automatico dura 1 ora, poi 3, poi al massimo 6: pochi minuti dopo lo stesso indirizzo è di un visitatore vero.

### Web Application Firewall
Legge gli access log dei tuoi web server e assegna un punteggio a ogni IP visitatore:

| Tipo di attacco | Punteggio | Modalità |
|---|:---:|---|
| RCE / Web shell / Shellshock | +50 | A punteggio |
| UA di scanner (sqlmap, nikto, nmap, nuclei…) | +50 | A punteggio |
| SQL injection / SSRF / Exploit web | +40 | A punteggio |
| Trappola honeypot (percorsi esca definiti come regole personalizzate) | +40 | A punteggio |
| Path traversal / Header injection | +30 | A punteggio |
| Brute force WordPress | +30 | Soglia (10 richieste / 2 min) |
| Brute force sul login di Medusa (`/auth/user/emailpass`, `/auth/customer/emailpass`) | +30 | Soglia (10 falliti / 2 min) |
| XSS / Ricerca di `.env` / XMLRPC | +25 | A punteggio |
| Ricerca di file di configurazione | +20 | A punteggio |
| Raffica di 404 | +15 | Soglia (15 richieste / 5 min) |
| Flood HTTP (`http_flood`) | — | Ban diretto (600 richieste / 1 min da un indirizzo, tutti i siti insieme) |

Il **flood HTTP** non usa il punteggio: un indirizzo che manda 600 o più richieste in un minuto (10 al secondo; i file statici non contano), su tutti i log di accesso insieme (ogni vhost, i domlogs di cPanel compresi quelli HTTPS, nginx, Apache, LiteSpeed), viene bannato subito per 30 minuti, 6 ore se ricomincia entro 24 ore dal ban precedente, poi 24 ore. La soglia (richieste al minuto, da 120 a 10.000) e la modalità (spenta, solo rilevamento) si impostano dalla dashboard; in Apprendimento viene solo segnalato. Mai bannati: indirizzi in whitelist, privati e CGNAT, quelli del server, i crawler dei motori di ricerca verificati (DNS inverso confermato) e i nodi CDN (Cloudflare, Fastly, Akamai, Sucuri, Imperva, CloudFront, QUIC.cloud): un flood da un nodo CDN viene segnalato una volta, perché il sito registra la CDN al posto del visitatore (attiva `mod_remoteip` o `real_ip`).

Il punteggio scende di 5 punti al minuto. Livelli di azione: **osserva** (30) → **rallenta** (60) → **blocca** (80) → **ban sul firewall** (100). Dalla dashboard vedi ogni regola integrata, cambi pesi, soglie e modalità per tipo, disattivi singoli schemi e aggiungi regole tue (URL, User-Agent o Referer, testo o regex). Ogni release pubblica il catalogo delle regole integrate come `waf-catalog.json`.

### Gestione dei bot
Circa 1.500 bot riconosciuti da liste pubbliche aggiornate ogni giorno ([crawler-user-agents](https://github.com/monperrus/crawler-user-agents), [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt), entrambe MIT) — motori di ricerca, crawler di IA, assistenti IA, strumenti SEO, scanner, monitoraggio, anteprime dei link e altro. I falsi bot dei motori di ricerca vengono smascherati tramite il DNS inverso con conferma diretta: una richiesta che si dichiara Googlebot o Bingbot ma non viene da Google o Bing riceve un punteggio come ogni altra richiesta malevola e viene bannata se continua, mentre i veri crawler di Google, Bing, Yahoo, DuckDuckGo e Apple non vengono mai bannati da una regola di blocco dei bot. Per ogni categoria, o singolo bot, scegli nella dashboard: **consenti**, **solo registra** o **blocca**. I **crawler di IA** (quelli che copiano i siti per addestrare modelli o creare un indice) e gli **assistenti IA** (Claude, ChatGPT, Codex, Cursor e gli altri strumenti che le persone usano in prima persona, dal browser, dalla riga di comando o tramite un connettore) sono due categorie distinte: bloccare i primi non tocca i secondi.

Un bot bloccato viene rifiutato, il suo indirizzo non viene bannato: nginx o Apache ne rifiutano le richieste se consenti le modifiche al web server; altrimenti l'indirizzo resta fuori dalle porte 80 e 443 di quel server per un'ora, mentre posta, SSH, FTP e pannello di controllo gli restano aperti. Una richiesta che il web server ha registrato con un utente autenticato non è mai motivo di blocco, e il nome di un bot vale solo come parola intera.

### Scanner malware
- **Scansione a firme** — 28 schemi integrati per web shell, backdoor, miner di criptovalute e kit di phishing
- **Motore YARA** — regole della community per le minacce web da [YARA Forge](https://github.com/YARAHQ/yara-forge), aggiornate ogni giorno, solo da fonti la cui licenza consente l'uso commerciale (signature-base, ReversingLabs). Richiede lo strumento `yara` (4.0 o successiva), installabile con un clic dalla dashboard
- **Ogni rilevamento** spiega perché è stato segnalato, la gravità e lo SHA-256 del file, con link per verificarlo nei database pubblici di malware
- **Riconoscimento dei framework** — WordPress, Laravel, Django, Symfony, CakePHP, CodeIgniter, Node/Express, Rails, Joomla, Drupal
- **Controlli di sicurezza dei framework** — `.env` esposto, modalità DEBUG, APP_KEY, permessi troppo aperti, Telescope, wp-config
- **Euristiche** — entropia di Shannon, anomalie di data nelle cartelle di upload
- **Con limiti, senza punti ciechi** — nelle cartelle di cache, build, log e controllo di versione (`cache`, `storage`, `dist`, `.git`...) vengono letti solo i file che PHP esegue; in `vendor` e `node_modules` installati da Composer o npm, solo i file PHP modificati dopo l'installazione, e tutti i file PHP quando manca una traccia dell'installazione o ha meno di 2 giorni (al massimo 2.000 file per sito e per scansione; la scansione successiva riprende da lì). I file oltre 2 MiB vengono controllati nel primo e nell'ultimo MiB; i file PHP vengono letti interi fino a 4 MiB, e uno più grande viene controllato nei primi e negli ultimi 2 MiB e segnalato come `LARGE_PHP_FILE` (gravità bassa). I plugin di sicurezza (Wordfence, Sucuri...), nella loro cartella, `wp-content/plugins/<name>` o un `components/<name>` di Joomla, vengono controllati solo con la ricerca degli hash e le euristiche
- **Integrità del sistema** — binari di sistema modificati (`dpkg -V` / `rpm -Va`), indicatori di rootkit
- **Scansione delle credenziali** — file `.env` esposti, permessi delle chiavi SSH, `.git` nella cartella web, credenziali cloud
- **Scansione del database WordPress** — script iniettati in articoli e opzioni, amministratori non autorizzati
- **Rilevamento dei processi** — miner in esecuzione, reverse shell, script sospetti da `/tmp`
- **Quarantena e ignora** — con un clic sposti un file malevolo in `/var/lib/infrafence/quarantine/` (ripristinabile) o segni un falso positivo, che le scansioni successive saltano
- **Scansioni pianificate** ogni 3, 6, 12 o 24 ore, più "Scansiona ora" dalla dashboard
- **Controllo in tempo reale** — verifica ogni 30 secondi le cartelle di upload in cerca di nuovi file PHP
- **La document root di ogni sito** — cPanel, HestiaCP/VestaCP, Plesk (`httpdocs`, sottodomini, domini aggiuntivi) e ogni virtual host attivo nella configurazione di Apache (seguendo `Include`/`IncludeOptional`, anche `/etc/apache2/conf/httpd.conf` di cPanel), nginx e OpenLiteSpeed/LiteSpeed, in sola lettura e con limiti
- **Percorsi ed esclusioni per server** — cartelle in più e cartelle o modelli da non controllare mai, impostati dalla dashboard; ogni scansione ha un suo id, un limite di tempo (6 ore di base, poi termina come `timed_out` con le cartelle già fatte) e si fa sentire ogni 10 minuti
- **Meno falsi positivi** — checksum di WordPress confrontati solo per i file del core (non `wp-content/`); i file di font per PDF (TCPDF/FPDF) e gli `index.php` vuoti non sono segnalati come PHP negli upload, ma firme e YARA li leggono comunque
- **Versioni di PHP che servono i siti** — l'inventario software elenca ogni pool PHP-FPM, mod_php e CGI con i siti associati, oltre alla versione da riga di comando

### WAF inline ModSecurity (opzionale)
- Solo se consenti le modifiche al web server nelle impostazioni della dashboard — disattivato per impostazione predefinita
- Mai sui server la cui configurazione è gestita da un pannello di hosting o da uno strumento di gestione della configurazione
- Per Apache con mod_security2: 13 regole (SQL injection, XSS, RCE, SSRF, path traversal, Shellshock, Log4Shell, Spring4Shell, blocco degli scanner), blocco alla prima richiesta
- Sicuro: se il test di configurazione di Apache fallisce, la modifica viene annullata
- Un blocco di una virtual patch, o di una regola con il tag di una CVE, viene segnalato con quella CVE (`cve`, e `cves` se sono più di una), così la dashboard sa quali vulnerabilità vengono attaccate
- Viene letto anche un audit log di ModSecurity già presente: le corrispondenze OWASP CRS e Comodo WAF (cPanel) vengono riportate per tipo di attacco (SQL injection, XSS, RCE, path traversal...); una regola Comodo il cui messaggio non nomina un attacco noto resta `unknown`. Contano come blocchi solo le richieste fermate da ModSecurity: un attacco solo registrato viene segnalato come `info`, e una regola che si limita a tracciare il traffico non viene segnalata

### Minacce in uscita e DNS
- **Connessioni in uscita** verso IP presenti in liste pubbliche di threat intelligence, scaricate da ogni server una volta al giorno (reti note per essere state dirottate, la lista di host compromessi di Emerging Threats)
- **Ispezione DNS** — ogni query e risposta DNS viene letta a livello di pacchetto (UDP 53, sola lettura, con un filtro eseguito nel kernel) e collegata al programma che l'ha fatta: query verso server DNS inattesi o malevoli, domini che puntano a IP malevoli noti, tunnel DNS e malware che genera domini casuali (DGA)
- Il servizio DNS del server e le verifiche di antivirus e antispam vengono riconosciuti e non segnalati
- Il blocco in entrata delle reti in lista è disattivato per impostazione predefinita e si attiva dalla dashboard (richiede `ipset`)

### Integrità dei file e persistenza
Hash SHA-256 di riferimento con un avviso a ogni modifica:
- File di sistema principali — `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` (+ `sudoers.d/*`), `/etc/ssh/sshd_config`, `/etc/hosts`, `/etc/resolv.conf`
- Attività pianificate — `/etc/crontab`, `/etc/cron.d/*`, crontab dei singoli utenti
- Persistenza SSH — `authorized_keys` di root e di ogni utente in `/home/*`
- `/etc/ld.so.preload` e unità systemd (`/etc/systemd/system/*.service`, `*.timer`)

### Rischio delle sessioni SSH
Segue ogni sessione SSH dall'inizio alla fine — metodo di autenticazione, reputazione dell'IP di origine, orario di accesso, comandi privilegiati (`sudo`, `useradd`, `passwd`, `crontab`, `su`) — e le assegna un punteggio da 0 a 100 alla chiusura. **Correlazione Sigma**: se un altro rilevatore (WAF, integrità, malware, scansione porte, uscita, DNS) scatta mentre una sessione è aperta, il punteggio di rischio di quella sessione sale. **Automazioni ricorrenti**: la stessa chiave dallo stesso indirizzo a intervalli regolari (un pannello di deploy come Coolify che accede come root ogni pochi minuti, un job di backup) viene riconosciuta; le sue sessioni vengono comunque registrate, valutate solo sui comandi eseguiti (fattore `recurring_automation`, gravità info). Una chiave nuova o un indirizzo nuovo mantengono la valutazione normale.

### E altro
- **Port scan** — ogni tentativo di connessione in entrata viene visto (TCP SYN, filtro nel kernel in sola lettura): 15 o più porte da un indirizzo in 10 minuti, o 30 o più da almeno 3 indirizzi di una stessa rete, sono un port scan. Contano solo le porte a cui nessuno ha risposto: mai i servizi aperti, né le connessioni dati di un client FTP in modalità passiva (FileZilla) verso le porte passive di Pure-FTPd, ProFTPD o vsftpd, lette dalla loro configurazione (anche con cPanel); lo stesso client che prova altre porte viene comunque segnalato. Il ban dei port scanner è disattivato per impostazione predefinita; quando è attivo, viene bannato solo un indirizzo che ha anche completato connessioni a 3 o più porte aperte del server (una prova su una porta chiusa è un singolo pacchetto, e il suo indirizzo di origine può essere falsificato). Gli altri vengono segnalati con `unauthenticated_source: true`, e con `not_banned: unverified_source` quando il ban è attivo; `handshake_ports` nell'evento dice a quante porte aperte l'indirizzo ha completato una connessione
- **Posta, database e FTP** — rilevamento del brute force per Postfix, Exim (`exim_mainlog` di cPanel, `exim4/mainlog` di Debian), Dovecot, Roundcube, MySQL, PostgreSQL, MongoDB, Pure-FTPd, ProFTPD e vsftpd. Gli eventi di posta riportano quello che dice la riga di log: la casella presa di mira, il protocollo (SMTP, submission, IMAP, POP3, ManageSieve, Roundcube), il metodo di login, i tentativi dall'indirizzo e, per le prove di relay, il destinatario e il suo dominio. Un login di posta fallito è un `warning`; dal quinto fallimento dallo stesso indirizzo entro 5 minuti l'evento è `critical` e l'indirizzo viene bannato. Senza un log di posta di syslog (`/var/log/mail.log`, `/var/log/maillog`), come su Debian 12+ e Fedora senza rsyslog, Postfix e Dovecot vengono letti dal journal di systemd. Su ogni server, con o senza pannello di hosting, i ban dei database contano solo i login falliti: una connessione interrotta (MySQL `Aborted connection`, PostgreSQL `could not receive data from client`) viene segnalata al massimo una volta ogni 5 minuti per indirizzo, mai bannata. Non vengono mai bannati per login falliti sul database, nemmeno per il loro paese: dal primo minuto, i client che il database stesso autorizza (gli indirizzi e gli intervalli degli host degli account MySQL/MariaDB, compresi quelli bloccati o scaduti, e di `pg_hba.conf`), su cPanel/WHM gli Additional MySQL Access Hosts, e la whitelist; dopo 3 degli ultimi 7 giorni, i client abituali che tengono una connessione aperta per 2 minuti o più (un pool di connessioni, una replica; porte pubblicate da Docker incluse). Tutti gli altri, come un'applicazione autorizzata solo da un grant `%`, hanno bisogno della whitelist. Un'applicazione con la password sbagliata viene segnalata come `not_banned`
- **Database esposti** — MySQL/MariaDB, PostgreSQL, Redis e MongoDB in ascolto su tutti gli indirizzi (`0.0.0.0`, `[::]`) o su un indirizzo pubblico, letti dalla tabella dei socket del kernel all'avvio e ogni 10 minuti; l'evento indica l'indirizzo e viene inviato di nuovo solo quando cambia
- **Compatibile con Docker** — trova i log dei container web e protegge le porte pubblicate (`DOCKER-USER`)
- **Blocco per paese** dalla dashboard (richiede `ipset`). L'agent scarica il database dei paesi dalla tua dashboard ([DB-IP](https://db-ip.com) IP to Country Lite, CC BY 4.0) solo finché un paese è bloccato, al massimo una volta al giorno. La lista consentiti, gli indirizzi del server stesso e le sessioni SSH con accesso effettuato quando un paese viene bloccato non vengono mai bloccati (una connessione che sta ancora tentando l'accesso, come un attacco brute force, non conta). [Blocco per paese](https://infrafence.com/it/documentazione/blocco-per-paese)
- **Pannelli di hosting riconosciuti** (24, ad es. cPanel/WHM, Plesk, DirectAdmin, CyberPanel, HestiaCP, Coolify, Easypanel) e **LiteSpeed / OpenLiteSpeed** — InfraFence non modifica mai una configurazione gestita da un pannello o da LiteSpeed
- **Modalità monitor** — rileva tutto, non blocca nulla: i ban automatici già attivi vengono sospesi e tornano con la Protezione se non sono scaduti; i ban che hai aggiunto tu restano attivi
- **Metriche di sistema** — CPU, memoria, disco e rete

---

## Oltre il rilevamento

Cosa aggiunge InfraFence ai rilevatori qui sopra, ognuno con la sua pagina nella [documentazione](https://infrafence.com/it/documentazione):

- **Hardening, vulnerabilità e punteggio di sicurezza** — circa 40 controlli di hardening, con correzione in un clic per quelli sicuri; le vulnerabilità note (CVE) dei pacchetti installati in ordine di rischio reale: prima quelle già sfruttate dagli attaccanti (CISA KEV), poi per probabilità di sfruttamento (EPSS); un punteggio di sicurezza da 0 a 100. I controlli SSH leggono la configurazione che sshd usa davvero (`sshd -T`, o i file nell'ordine di sshd) e indicano il file e la riga che impostano ogni valore: un file in `sshd_config.d`, come `50-cloud-init.conf` di cloud-init, prevale su `sshd_config`. Le correzioni SSH non modificano mai `sshd_config`: vanno in un file letto per primo e vengono annullate se sshd usa ancora un altro valore. [Hardening e vulnerabilità](https://infrafence.com/it/documentazione/hardening-e-vulnerabilita)
- **Hardening di PHP** — trova le impostazioni PHP rischiose in ogni runtime e pool, e corregge quelle sicure. Le correzioni vanno in un file di InfraFence (`zz-infrafence-hardening.ini`), vengono verificate e annullate se un sito smette di rispondere; `cgi.fix_pathinfo` e `disable_functions` richiedono l'approvazione. L'agente sorveglia anche la configurazione di PHP e segnala un valore rischioso appena compare. È hardening e sorveglianza della configurazione: in PHP non viene caricato nulla, e non è una protezione che gira dentro le tue applicazioni. [Hardening di PHP](https://infrafence.com/it/documentazione/hardening-e-vulnerabilita#php-hardening)
- **Chiudi le porte esposte, blocca le destinazioni pericolose** (Pro · AutoMode) — ogni modifica viene verificata e annullata se rompe qualcosa. Il traffico in uscita non viene mai bloccato verso un indirizzo con una sessione SSH aperta; una connessione SSH senza accesso effettuato non protegge nessuno. Una destinazione con cui il server parla regolarmente (in 3 degli ultimi 7 giorni, come l'API di un cliente) non viene mai bloccata in automatico quando compare in una lista di minacce: il blocco attende la tua approvazione. Una porta di database o di amministrazione non viene mai chiusa finché uno dei suoi client abituali non è in whitelist: un indirizzo collegato in 3 degli ultimi 7 giorni (l'agente guarda le connessioni stabilite una volta al minuto, in sola lettura) oppure, su cPanel/WHM, un Additional MySQL Access Host, che conta dal primo minuto. L'apprendimento richiede qualche giorno: su un server nuovo metti in whitelist i server delle applicazioni e dei backup e parti in modalità monitoraggio. [Porte e blocco in uscita](https://infrafence.com/it/documentazione/porte-e-blocco-in-uscita)
- **Patch virtuali per le vulnerabilità sfruttate** (Pro · AutoMode) — una regola ModSecurity mirata protegge il software vulnerabile finché non installi l'aggiornamento; Apache con ModSecurity. Sono coperti Magento e Adobe Commerce (CosmicSting, CVE-2024-34102; SessionReaper, CVE-2025-54236), e le installazioni Magento trovate nelle web root compaiono con la loro release nell'inventario software, così la dashboard può verificarne anche le vulnerabilità. [Patch virtuali](https://infrafence.com/it/documentazione/patch-virtuali)
- **Modalità emergenza** — un pulsante rosso: per 24 ore InfraFence risponde da solo all'attacco, con lo stesso catalogo sicuro e gli stessi limiti di AutoMode (da Basic in su). [Modalità emergenza](https://infrafence.com/it/documentazione/modalita-emergenza)
- **Avvisi** via email, Slack, Discord, Telegram o webhook, più un riepilogo settimanale via email. [Avvisi](https://infrafence.com/it/documentazione/avvisi)
- **Analisi AI** — un'analisi immediata di ogni incidente su tutti i piani, calcolata nella dashboard; un'analisi con l'AI e correzioni sicure in un clic da Pro in su. [Eventi e attività](https://infrafence.com/it/documentazione/eventi-e-attivita)
- **Rete InfraFence e mappa degli attacchi** — condivisione facoltativa: vengono segnalati gli indirizzi che attaccano più clienti, e i dati della rete compaiono solo dove hanno contribuito 3 o più organizzazioni. [La rete InfraFence](https://infrafence.com/it/documentazione/rete-infrafence) · [Mappa degli attacchi](https://infrafence.com/it/documentazione/mappa-degli-attacchi)
- **Badge di monitoraggio** — il badge «Monitorato da InfraFence» rimanda a una pagina di trasparenza pubblica con l'ora dell'ultimo controllo, gli attacchi bloccati negli ultimi 30 giorni e le protezioni attive. Per dimostrare che il dominio è servito dal tuo server, l'agente mette un file di verifica, `/.well-known/infrafence-verification.txt`, nella document root del sito, e lo rimuove quando il badge viene disattivato. Un sito in un container dietro un reverse proxy (Coolify, Traefik, Caddy) non ha una document root sull'host: l'agente non vi scrive nulla e la dashboard verifica il dominio con un record DNS TXT, `_infrafence.<dominio>`. Non è un certificato. [Badge di monitoraggio](https://infrafence.com/it/funzionalita#trust-badge) · [Guarda un esempio di pagina di trasparenza](https://infrafence.com/it/trust/demo)
- **Protezione anche quando la dashboard non risponde** — ban, whitelist e blocchi per paese restano attivi, i nuovi attacchi vengono comunque bannati e gli eventi aspettano in coda. Gli eventi di attacco possono occupare al massimo quattro quinti della coda e vengono scartati per primi, così un'ondata di attacchi non fa mai uscire gli eventi di malware, quarantena, aggiornamento o dell'agente; quando la loro quota è piena, quelli dello stesso tipo e indirizzo nell'arco di un minuto vengono uniti in uno solo con `aggregated_count` e `aggregated_since`. Dalla 1.0.53, dopo 30 secondi senza dashboard gli eventi finiscono in un journal su disco (`/var/lib/infrafence/event-journal`, solo root), così un'interruzione di giorni o settimane, o un riavvio nel frattempo, non ne perde nessuno; quando la dashboard torna vengono inviati nel loro ordine originale, 100 alla volta, mentre i nuovi eventi urgenti passano per primi. Il journal occupa al massimo 256 MB e mai più del 5% dello spazio libero del suo disco; quando è pieno, gli eventi di attacco vengono uniti e poi vengono scartati i più vecchi, mai gli eventi di malware, quarantena, aggiornamento o dell'agente, e un evento di avviso riporta cosa è stato scartato e unito. [Quando la dashboard non è raggiungibile](https://infrafence.com/it/documentazione/dashboard-non-raggiungibile)
- **Accanto a CSF e agli altri strumenti** — InfraFence usa solo le proprie catene e non modifica mai i file di CSF né le regole di altri strumenti; dopo `csf -r` rimette le proprie regole in pochi secondi. [Coesistenza con altri strumenti di sicurezza](https://infrafence.com/it/documentazione/coesistenza) Accanto a Imunify360, che ricrea le sue regole ogni minuto e mette per prime le sue catene, InfraFence rimette davanti il proprio salto in pochi secondi (previsto: registrato una volta all'ora, mai un allarme) e scarta i suoi ban anche nella tabella raw, prima delle catene di Imunify360, così restano in vigore nel frattempo. Un ruleset salvato mentre l'agente è attivo (`netfilter-persistent save`, `service iptables save`, HestiaCP) si ripristina al boot: `infrafence-ipsets.service` crea gli ipset dell'agente, vuoti, prima del ripristino.
- **Plugin per cPanel & WHM** (disponibile) **, plugin per DirectAdmin** (disponibile) **ed estensione per Plesk** (disponibile), inclusi nei piani Basic, Pro e AutoMode e nella prova gratuita — stato della protezione, ban, rilevamenti, eventi e scansioni per sito dentro il pannello. [cPanel & WHM](https://infrafence.com/it/integrazioni/cpanel-whm) · [Pannelli di hosting](https://infrafence.com/it/documentazione/pannelli-di-hosting) · [Plugin WHM](https://infrafence.com/it/documentazione/plugin-whm)

---

## Sicuro sui server in produzione

- **Controlla prima di modificare** — `infrafence-agent preflight` è una scansione in sola lettura del server (firewall e altri strumenti di sicurezza, web server, pannelli di hosting, gestione della configurazione, operazioni sui pacchetti, risorse). L'installer la esegue prima di modificare qualsiasi cosa; l'agente all'avvio e ogni giorno.
- **I tuoi accessi SSH sono noti dal primo minuto** — all'avvio e una volta al giorno l'agente legge, in sola lettura e con limiti fissi, gli accessi SSH riusciti degli ultimi 30 giorni dai log di autenticazione (anche quelli ruotati e compressi), dal journal del servizio SSH e da `wtmp`. Quegli indirizzi, e ogni accesso visto dopo, non vengono mai bannati dall'agente (brute force, scansione delle porte, paese, liste di minacce, ban dalla dashboard o dalla rete InfraFence) e sono elencati nella dashboard. Un accesso più vecchio di quanto conservano i log non è noto: la garanzia resta la whitelist. Gli account di deploy e di automazione (un utente entrato da più di 10 reti in 30 giorni, o elencato nella dashboard) non proteggono nessun indirizzo. [Accessi SSH noti](https://infrafence.com/it/documentazione/ssh-e-forza-bruta#known-ssh-logins)
- **Un cliente appena entrato non viene bannato al primo sospetto** — un indirizzo con un accesso riuscito a cPanel, WHM, webmail (di cPanel), DirectAdmin, posta (Dovecot, SMTP autenticato in Exim e Postfix) o FTP negli ultimi 7 giorni viene segnalato ma non bannato per un programma di posta dimenticato con una vecchia password, una raffica di 404 o accessi SSH, database o al sito falliti; aspettano anche i ban di AutoMode e della rete. I dettagli dell'evento dicono `not_banned: customer_login`. Non è un lasciapassare: web shell, iniezione di codice o SQL, ricerca di file di configurazione e scanner vengono bannati subito, e la protezione finisce dopo accessi falliti in un giorno su 5 account mai entrati da quell'indirizzo, 300 accessi falliti in un'ora, o il terzo altro rilevamento in un giorno. Paesi bloccati, liste di minacce e le tue regole firewall valgono comunque. Contano solo i log che i clienti non possono scrivere; gli accessi ai server di posta e FTP che registrano tramite syslog si leggono dal journal di systemd. Plesk: accessi a posta e FTP, non ancora quelli al pannello.
- **I client dei tuoi database non vengono tagliati fuori** — su ogni server, dall'agente 1.0.43, il controllo dei database non banna mai i client che il tuo database autorizza per indirizzo (host degli account MySQL/MariaDB, `pg_hba.conf`) o gli Additional MySQL Access Hosts di WHM, dal primo minuto, né, dopo 3 giorni, un client abituale che tiene aperta una connessione, per quanti login falliscano; una connessione interrotta non conta mai per un ban. Metti in whitelist ogni altro client, come un'applicazione autorizzata solo da un grant `%`
- **Impostazioni prudenti** — le modifiche al web server e il blocco in entrata dalle liste di minacce restano disattivati finché non li attivi; gli aggiornamenti dell'agente sono su «Solo notifica» finché non scegli l'installazione automatica, che poi avviene solo nella tua finestra di aggiornamento (per esempio 02:00-05:00 nel tuo fuso orario; un aggiornamento chiesto con «Installa adesso» e una release di sicurezza vengono installati subito), e vengono installate solo release firmate con cosign.
- **IPv6 come IPv4** — dalla 1.0.49 ban, whitelist, liste di minacce, paesi bloccati, bot bloccati (porte web), porte chiuse, destinazioni bloccate e le tue regole firewall valgono anche su IPv6, nelle stesse catene in `ip6tables` (iptables-legacy o iptables-nft) con set propri (`infrafence-bans6`, `infrafence-allow6`, `infrafence-threat6`, `infrafence-geo-xx6`, `infrafence-webblock6`, `infrafence-egress6`). Neighbour discovery, "packet too big", loopback e sorgenti private passano sempre. **Una regola senza indirizzo sorgente che blocca vale per IPv4 e IPv6; una regola senza sorgente che consente resta solo IPv4**, così un aggiornamento non apre mai una porta su IPv6: per aprirla su IPv6 serve una regola con sorgente IPv6. Su IPv6 una regola che blocca tutti risparmia la whitelist e gli indirizzi con una sessione SSH aperta o un login SSH protetto dall'agente. Su un server senza IPv6 o con IPv6 disattivato non cambia nulla e nulla fallisce; lì un ban IPv6 viene rifiutato invece di risultare attivo. Senza un `ipset` utilizzabile da `ip6tables`, ban e destinazioni bloccate IPv6 sono una regola ciascuno, e liste di minacce e paesi valgono solo su IPv4.
- **Catene firewall dedicate** — ogni regola sta nelle catene `INFRAFENCE` dell'agente, richiamate da `INPUT` (e `DOCKER-USER`), ricostruite in modo atomico e ripristinate automaticamente entro pochi secondi se un altro strumento (ufw, firewalld, CSF) le rimuove. Se uno strumento riscrive le stesse regole a intervalli fissi, vengono ripristinate ogni volta ma riassunte una volta l'ora, non segnalate ogni minuto. Le tue regole esistenti non vengono mai modificate. Gli IP in whitelist vengono esclusi, mai aperti.
- **Disinstallazione pulita** — rimuove l'agente e tutto ciò che ha aggiunto: catene firewall, modifiche al web server, il servizio. Se un ruleset salvato contiene ancora le catene di InfraFence, lo indica insieme al comando per salvarlo di nuovo.

---

## Come funziona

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

L'agente **non banna mai** IP riservati o privati, gli indirizzi del server stesso, l'indirizzo della dashboard o gli IP in whitelist — anche se gli viene chiesto.

---

## Installazione

### Linux

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

| Opzione | Effetto |
|---|---|
| `--dry-run` | Controlla il server e mostra il piano; non modifica nulla. Non serve il token |
| `--no-ipset` | Non installa `ipset` (i ban funzionano comunque, fino a 500; il blocco per paese e dalle liste di minacce lo richiede) |
| `--fips` | Esegue l'agente in modalità FIPS 140-3 ([FIPS 140-3](#fips-140-3)); resta attiva nelle nuove esecuzioni e negli aggiornamenti, `--no-fips` la disattiva |
| `--skip-checksum` | **Non sicuro.** Installa anche quando il checksum o la firma della release non si possono scaricare (il binario non viene verificato affatto). Solo per una rete che blocca i file `.sha256` e `.sig` e nient'altro |
| `--uninstall` | Rimuove l'agente e tutto ciò che ha aggiunto |

L'agente viene scaricato solo da GitHub Releases, e l'installer si ferma se il checksum o la firma della release manca o non corrisponde. Il certificato radice di Let's Encrypt che può servire (ISRG Root X1) è incluso nello script, con un'impronta fissata, invece di essere scaricato. [Cosa fa l'installer](https://infrafence.com/it/documentazione/cosa-fa-l-installer)

**Requisiti:** x86-64 o ARM64, accesso root, `iptables`; systemd, upstart o sysvinit. L'installer usa `apt`, `dnf` o `yum` per le dipendenze mancanti e installa `ipset` solo quando il controllo del server dice che è sicuro.

**Testato prima di ogni release** su 15 distribuzioni: Ubuntu 20.04, 22.04, 24.04 e 26.04, Debian 12 e 13, Rocky Linux 8 e 9, AlmaLinux 8 e 9, CentOS Stream 9, Oracle Linux 9, Fedora 41 e 42, Amazon Linux 2023. Su ognuna gira il vero installer, rileva un attacco brute force SSH, lo banna nel firewall e si disinstalla in modo pulito. Le altre distribuzioni delle famiglie Debian e RHEL di solito funzionano: esegui prima l'installer con `--dry-run`. Vedi [Distribuzioni supportate](https://infrafence.com/it/documentazione/distribuzioni-supportate).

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

Immagine multi-architettura (amd64 + arm64) pubblicata con ogni release. Uno stack per Docker Swarm è in [docker-compose.swarm.yml](docker-compose.swarm.yml).

### Kubernetes

Crea una chiave di cluster nella dashboard (Impostazioni → Kubernetes), poi:

```bash
helm install infrafence-agent oci://ghcr.io/infrafence/charts/infrafence-agent \
  --namespace infrafence --create-namespace \
  --set apiKey="IFK-..." --set clusterName="production"
```

Ogni nodo si registra come un server. Tutti i valori, gli aggiornamenti e GitOps: [Kubernetes](https://infrafence.com/it/documentazione/kubernetes) nella documentazione, e il [README del chart](charts/infrafence-agent/README.md).

### Disinstallazione

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --uninstall
```

---

## Firewall OPNsense

La stessa dashboard protegge anche una rete dal firewall OPNsense che la precede. Il firewall si collega come un server, con il proprio token di installazione.

Il plugin `os-infrafence` installa l'agente sul firewall. Riempie solo le proprie tabelle pf (ban, feed di minacce, paesi bloccati) dietro regole di solo blocco sulle interfacce che scegli, non aggiunge mai una regola pass e non modifica mai le tue regole né `config.xml`. Legge il log del firewall, Suricata, gli accessi SSH, GUI e VPN, e controlla in sola lettura la configurazione del firewall. In Apprendimento segnala e non blocca nulla; non blocca mai indirizzi privati, gli indirizzi e le reti del firewall stesso, gateway, server DNS, peer VPN, la dashboard, gli indirizzi da cui hanno fatto accesso gli amministratori né la lista consentiti.

**Supportati:** OPNsense 26.1 e 26.7, amd64 e aarch64.

Nella dashboard apri **Server → Aggiungi server → OPNsense** per il token, poi sul firewall, come root (via SSH o da *Diagnostics → Command Prompt*):

```sh
fetch -o - https://pkg.infrafence.com/opnsense-install.sh | sh
```

Verifica la chiave del repository con l'impronta contenuta nello script, aggiunge il repository firmato di InfraFence e installa il plugin; gli aggiornamenti arrivano poi da *System → Firmware* come per ogni plugin. Apri *Services → InfraFence*, scegli le interfacce, incolla il token e collega. Disinstallando il plugin le sue tabelle vengono svuotate e i suoi alias rimossi. Dettagli: [OPNsense](https://infrafence.com/it/documentazione/opnsense).

---

## Configurazione

Quasi tutto si configura dalla dashboard e arriva ai server in circa un secondo: soglie di brute force, durata dei ban, modalità monitor, regole WAF, scelte sui bot, whitelist, paesi bloccati, pianificazione delle scansioni malware, ispezione DNS, modifiche al web server, blocco dalle liste di minacce, aggiornamenti automatici. Riferimento completo: [Configurazione](https://infrafence.com/it/documentazione/configurazione).

Sul server:

| Variabile d'ambiente | Effetto |
|---|---|
| `AUTH_LOG_PATH` | File di log SSH da leggere al posto del journal di systemd (predefinito: il journal sui sistemi con systemd, altrimenti `/var/log/auth.log` o `/var/log/secure`) |
| `WEB_LOG_PATH` | Access log web, separati da virgola (predefinito: rilevati da nginx, Apache, LiteSpeed, Caddy, HAProxy, Traefik, pannelli, Docker) |
| `MAIL_LOG_PATH`, `DB_LOG_PATH`, `FTP_LOG_PATH` | Sostituiscono i log di posta, database e FTP rilevati |
| `MODSEC_AUDIT_LOG` | Log di audit di ModSecurity |
| `GEOIP_DB_PATH` | Database dei paesi (formato MaxMind DB) da usare al posto di quello scaricato dalla dashboard in `/etc/infrafence/geoip-country.mmdb`; se impostato, non viene scaricato nulla |
| `INFRAFENCE_CONFIG` | File di configurazione dell'agente (predefinito `/etc/infrafence/config.json`) |

Impostale con `sudo systemctl edit infrafence-agent` (`[Service]` → `Environment=...`), poi riavvia il servizio.

**Etichette Docker** sui tuoi container: `infrafence.monitor` (`true`/`false`), `infrafence.log-path` (percorsi sull'host), `infrafence.domain` (domini). Dalla 1.0.35 l'agente elenca anche i domini dei container dietro un reverse proxy, in sola lettura, dalle etichette che legge il proxy stesso: `traefik.http.routers.<nome>.rule` di Traefik (`Host(...)`; `HostRegexp` viene ignorato) e gli indirizzi dei siti `caddy` / `caddy_<n>` di Caddy. Così Coolify (`coolify-proxy`, Traefik o Caddy) funziona senza aggiungere etichette. Vengono aggiornati ogni 2 minuti e inviati con l'heartbeat; l'agente non esegue mai nulla dentro il container del proxy.

**Traefik, Caddy, HAProxy e web server nei container.** Le stesse regole leggono anche l'access log di Traefik (JSON o il formato predefinito di Traefik), dal file impostato con `--accesslog.filepath` (trovato dal comando, dall'ambiente o dal file di configurazione statica del container e dai suoi mount) oppure dall'output del container; l'access log JSON di Caddy (`log { output file ... }` nel Caddyfile dell'host, o l'output di un container Caddy); il log HTTP di HAProxy (`option httplog`) in `/var/log/haproxy.log`; e l'output dei container nginx, Apache (httpd, WordPress) e LiteSpeed che pubblicano la porta 80/443, o che stanno dietro un proxy di cui non si legge il log. Dietro un container proxy il client viene preso da `X-Forwarded-For` solo per le richieste che arrivano dall'indirizzo del proxy stesso. Nei log JSON di Traefik e Caddy il client è l'indirizzo che si è connesso (`ClientAddr`, `remote_ip`); il client che il proxy ha preso da un header inoltrato (`ClientHost`, `client_ip`) viene usato solo per una connessione da un indirizzo di rete privata (un load balancer davanti) o da un edge di Cloudflare, e in quel caso solo l'indirizzo aggiunto da quel passaggio (l'ultimo a destra di `X-Forwarded-For`). Un indirizzo edge di Cloudflare non viene mai bannato: il visitatore viene preso da `CF-Connecting-IP`, e una richiesta senza questo header viene saltata. Tutto in sola lettura, tramite l'API di Docker; l'agente non modifica mai la configurazione di un proxy. Traefik non scrive access log per impostazione predefinita, nemmeno quello di Coolify: in quel caso l'agente scrive una volta nel log cosa aggiungere e lo segnala con l'heartbeat, così la dashboard lo mostra. In Coolify apri **Servers › il tuo server › Proxy › Configuration**, aggiungi queste righe al `command` del proxy, salva e riavvia il proxy:

```yaml
      - '--accesslog=true'
      - '--accesslog.format=json'
      - '--accesslog.filepath=/traefik/access.log'
      - '--accesslog.fields.headers.names.User-Agent=keep'
```

Sull'host il file è `/data/coolify/proxy/access.log` e Coolify non lo ruota: aggiungi una regola logrotate con `copytruncate`. Dietro Cloudflare aggiungi anche `--accesslog.fields.headers.names.Cf-Connecting-Ip=keep`. Altrove (Dokploy, Traefik standalone) bastano `--accesslog=true`, `--accesslog.format=json` e la riga dello User-Agent: l'agente legge l'output del container.

**Comandi:** `infrafence-agent preflight [--json]` (controllo del server in sola lettura), `infrafence-agent status [--json]` (stato locale, vedi sotto), `infrafence-agent version` (versione installata), `infrafence-agent check`, `infrafence-agent uninstall --clean`. Tutti i comandi: [Riferimento dei comandi](https://infrafence.com/it/documentazione/riferimento-comandi).

**Quando la dashboard non è raggiungibile** (dalla 1.0.53), l'agente continua a proteggere con l'ultima copia ricevuta, per quanto vecchia: ban, whitelist, paesi bloccati, modalità monitor, regole del firewall, impostazioni WAF, policy sui bot, firme malware e pianificazione delle scansioni, i feed di minacce, le liste di bot, il database dei paesi e le regole YARA. Ognuna è conservata su disco (0600, sostituita in modo atomico), ricaricata all'avvio senza rete e sostituita solo da una copia più recente, mai scartata perché vecchia. Gli eventi vengono messi in coda e inviati quando la dashboard torna; i ban fatti nel frattempo vengono segnalati in quel momento. `sudo infrafence-agent status` mostra se la dashboard è raggiungibile (o da quando non lo è), l'ultima sincronizzazione e l'ultimo heartbeat, i ban (propri e dalla dashboard), la whitelist, i paesi, la coda degli eventi e l'età di ogni lista; `--json` dà le stesse informazioni in JSON. Codice di uscita: 0 tutto in ordine, 1 offline o degradato (una lista non aggiornata, protezione disattivata, agente non in esecuzione), 2 nessun file di stato. L'agente lo scrive ogni 30 secondi in `/var/lib/infrafence/status.json` (OPNsense: `/var/db/infrafence/status.json`). Dopo 15 minuti senza dashboard registra un `WARNING` nel journal, un promemoria al massimo ogni 6 ore e, al ripristino, una riga con la durata dell'interruzione e ciò che è stato fatto in locale. Due chiavi facoltative in `/etc/infrafence/config.json` (OPNsense: `/usr/local/etc/infrafence/config.json`), lette all'avvio:

| Chiave | Effetto |
|---|---|
| `offline_alert_after_minutes` | Minuti senza dashboard prima dell'avviso (predefinito 15, da 1 a 10080) |
| `offline_alert_command` | Percorso assoluto di un eseguibile lanciato all'avviso, a ogni promemoria e al ripristino: niente shell, niente argomenti, limite di 30 secondi. Deve essere un file regolare di proprietà di root e non scrivibile da nessun altro, altrimenti viene rifiutato (e registrato nel log). Il suo ambiente: `INFRAFENCE_EVENT` (`offline`, `offline_reminder`, `online`), `INFRAFENCE_AGENT_ID`, `INFRAFENCE_HOSTNAME`, `INFRAFENCE_OFFLINE_SINCE`, `INFRAFENCE_OFFLINE_SECONDS`, `INFRAFENCE_LOCAL_BANS`, `INFRAFENCE_EVENTS_QUEUED`, `INFRAFENCE_EVENTS_DROPPED`; mai il token dell'agente. Predefinito: nessuno |

Dettagli: [docs/offline.md](docs/offline.md).

**Server air-gapped** (dalla 1.0.54 su Linux, dalla 1.0.55 sui firewall OPNsense): `install.sh --standalone --binary <file> [--policy <file>]` installa senza token né rete (modalità monitor finché non imposti una policy). Con `"standalone": true` e una `policy` locale in `config.json` l'agent non contatta mai la dashboard, GitHub né alcun fornitore di liste; gli eventi vanno nel journal e a un `alert_command` facoltativo. Liste, firme, regole YARA, database dei paesi e aggiornamenti dell'agent arrivano come bundle offline firmati Ed25519: `sudo infrafence-agent bundle verify|import <file>.ifbundle` verifica tutto prima di cambiare qualcosa e rifiuta i downgrade. Sugli agent standalone l'importazione delle liste richiede una licenza offline firmata (`infrafence-agent license install|show`); senza, protezione e aggiornamenti del binario continuano. `infrafence-agent policy check` verifica una policy. Su OPNsense, `opnsense-install.sh --standalone --repo <copia del repository> [--policy <file>]` installa da una copia locale firmata del repository dei pacchetti, la policy finisce nelle tabelle pf del firewall e i bundle portano il pacchetto dell'agent (`bundle build --pkg`, il pacchetto della release con la sua firma, verificata prima che pkg lo legga), installato con pkg e ripristinato se il nuovo agent non parte. Dettagli: [docs/airgapped.md](docs/airgapped.md).

**Mesh tra agenti** (dalla 1.0.54, disattivata di default): gli agenti sulla stessa rete si scambiano i ban direttamente, senza dashboard, così un attaccante bannato su un server viene bannato sugli altri in pochi secondi, anche durante un'interruzione della dashboard o in un sito isolato (air-gapped). Ogni agente elenca i suoi peer (`host:porta`, nessuna scoperta automatica) e un file di chiave condivisa nella sezione `mesh` di `/etc/infrafence/config.json`; la chiave si crea con `sudo infrafence-agent mesh keygen --out /etc/infrafence/mesh.key` e si copia su ogni peer (root, permessi 0600). I peer comunicano sulla **porta TCP 27946** (da aprire solo tra di loro; l'agente non la apre mai). Ogni messaggio è autenticato con HMAC-SHA256, con una finestra di ±120 secondi sull'orologio e protezione dai replay; possono collegarsi solo gli indirizzi dei peer configurati. Un ban ricevuto da un peer passa per gli stessi controlli e la stessa procedura dei ban dell'agente (whitelist, indirizzi privati e propri, indirizzi della dashboard e dei peer, login SSH e dei clienti recenti, i resolver DNS, i server NTP, i gateway e le connessioni in uscita del server, CDN, uscite VPN condivise, crawler verificati, modalità monitor), con limiti per peer e totali e una durata massima di 24 ore, e viene segnalato come `mesh:<motivo>`. `sudo infrafence-agent mesh status [--json]` mostra i peer, l'ultimo contatto e i conteggi di inviati/ricevuti/rifiutati. La mesh è una funzione Enterprise: dalla release successiva alla 1.0.54 parte solo con una licenza installata che include `mesh` (`sudo infrafence-agent license install <file>`), e una licenza scaduta non ferma mai una mesh già attiva, mostra solo un avviso. Dettagli: [docs/mesh.md](docs/mesh.md).

**Pannelli di hosting (cPanel/WHM, Plesk, DirectAdmin):** i plugin dei pannelli eseguono `infrafence-agent panel <command> --json` come root e leggono un oggetto JSON da stdout (`{"ok": true, ...}` oppure `{"ok": false, "error": "<code>", "message": "..."}`, stato di uscita 0 solo se ok). Comandi: `status`, `bans [--limit N]`, `unban <ip>`, `allow <ip> [--note ...]`, `allowlist`, `disallow <ip>`, `findings [--limit N]`, `events [--limit N] [--since 24h]`, `coexistence`, `sites`, `scan <document root>`, `map [--hours 24|168]`, `score`, `ssh-logins [--limit N]`, `db-clients`; quelli che modificano qualcosa richiedono `--actor <utente del pannello>` e vengono riportati alla dashboard come eventi con origine `panel`. Il comando parla con l'agente in esecuzione tramite `/run/infrafence/panel.sock` (solo root, permessi 0600, nessuna porta di rete); se l'agente non è in esecuzione risponde comunque, con `"agent_running": false`. I plugin sono per i piani Basic, Pro e AutoMode (agente 1.0.34 o successivo): `status` risponde sempre, con `"entitled"` ed `"entitlement"` (`ok`, `plan_required`, `unpaid`, `unknown`); ogni altro comando risponde solo con quell'errore, senza dati, quando l'organizzazione non ne ha diritto (un piano senza i plugin, la protezione disattivata dopo 24 ore di rifiuto, o un piano non ancora noto). Il piano dell'ultima sincronizzazione riuscita resta salvato tra i riavvii, così un'interruzione della dashboard non svuota il plugin. `map` (gli attacchi a questo server per paese e categoria) e `score` (il suo punteggio di sicurezza e l'andamento di 30 giorni) arrivano dalla dashboard, richiedono l'agente 1.0.33 o successivo e l'agente li tiene in cache: al massimo una richiesta ogni 5 minuti per la mappa e ogni 15 minuti per il punteggio, con `"stale": true` quando la dashboard non è raggiungibile. Tutti i campi di ogni risposta: [docs/panel-json.md](docs/panel-json.md) (in inglese).

**Aperto o risolto:** ogni evento di problema che l'agente riporta (una porta di database esposta, un file di sistema modificato, un'impostazione PHP rischiosa, malware...) ha `details.subject` (`port:tcp/3306`, `file:/etc/passwd`...). Dalla 1.0.34, `panel events` e `panel findings` indicano se ogni problema è ancora `open` o `resolved` (`subject`, `state`, `resolved_at`, `resolved_how`): risolto nella dashboard, o sistemato dall'agente stesso (una porta chiusa dal suo firewall, una correzione applicata e verificata, un file messo in quarantena, un pacchetto aggiornato). Una porta di database che il firewall dell'agente chiude non viene più segnalata come esposta quando l'agente si riavvia. Dettagli: [docs/panel-json.md](docs/panel-json.md#problems-and-resolution) (in inglese).

**Chi raggiunge il server, dettagli degli eventi:** dalla 1.0.41, `panel ssh-logins [--limit N]` elenca gli indirizzi con un accesso SSH negli ultimi 30 giorni (utenti, primo e ultimo accesso, numero, letti dai log e/o visti in diretta, paese quando il database dei paesi dell'agente lo conosce) e `panel db-clients` i client abituali delle porte di database, cache e amministrazione (visti in 3 o più degli ultimi 7 giorni, prima e ultima volta) e quelli dichiarati (gli Additional MySQL Access Hosts di cPanel); per ognuno dice se è ora nella allow list di questo server (`allowed`). Ogni accesso SSH dice anche se la protezione degli accessi protegge l'indirizzo (`protected`) e, se no, perché (`not_protected`: vi hanno fatto accesso solo utenti di servizio SSH). Entrambi rispondono dal server, dagli elenchi che l'agente tiene già, senza chiedere nulla alla dashboard. `panel events` dà anche, per ogni evento, i `details` che i plugin mostrano: casella, protocollo, metodo di accesso e tentativi di un attacco alla posta, la CVE, il tipo di attacco, il set di regole e il sito di un blocco WAF, il database e gli indirizzi di un database esposto (`bind_address`). Dettagli: [docs/panel-json.md](docs/panel-json.md#ssh-logins) (in inglese).

**Versione del plugin:** il plugin del pannello si aggiorna dalla dashboard (Plugin dei pannelli), non insieme all'agente. Dalla 1.0.35 l'agente legge la versione del plugin WHM installato (solo lettura: `/usr/local/share/infrafence-whm/VERSION`, altrimenti il pacchetto `infrafence-whm`; all'avvio, al massimo una volta l'ora e di nuovo appena il file VERSION cambia) e la invia con l'heartbeat (`panel_plugin`). `panel status` la mostra come `plugin_installed`, accanto a `plugin_latest`, l'ultima versione che la dashboard invia nella sincronizzazione, così il plugin può dire quando è disponibile un aggiornamento. Dalla 1.0.50 fa lo stesso per il plugin di DirectAdmin (`/usr/local/directadmin/plugins/infrafence/VERSION`, senza pacchetto) e dalla 1.0.58 per l'estensione Plesk (`/usr/local/psa/admin/plib/modules/infrafence/VERSION`). Dettagli: [docs/panel-json.md](docs/panel-json.md#status).

---

## Non ancora disponibile

Elenco onesto di ciò che oggi non c'è:

- **Schemi di rilevamento SSH per server** dalla dashboard

Ci stiamo lavorando; il [changelog](CHANGELOG.md) dice quando arrivano.

---

## Architettura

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

L'agente è un unico binario Go statico (~9 MB, senza dipendenze), in esecuzione come servizio systemd (o upstart/sysvinit) o come container Docker. Sul server demo usa circa 25 MB di memoria e meno dell'1% di CPU.

---

## Sicurezza e fiducia

| | Dettaglio |
|---|---|
| **Codice consultabile** | L'agente è distribuito con licenza BSL 1.1: gratuito in produzione sui tuoi server e su quelli dei tuoi clienti, completamente trasparente, e puoi verificare ogni riga prima di installarlo. |
| **Cosa legge** | Log di sistema e del web server, i file dei siti per la scansione malware (compresi `.env` e file di configurazione), articoli e utenti di WordPress per la scansione WordPress, e il traffico DNS e le connessioni di rete del server. |
| **Cosa invia** | Solo eventi di sicurezza: IP dell'attaccante, tipo, ora e i dettagli necessari per capirli — per un attacco web la singola riga di log che l'ha fatto scattare, per un malware il percorso del file e il testo trovato. Log e file completi non lasciano mai il tuo server. Nessuna telemetria, nessuna condivisione con terzi. |
| **Firewall** | Le sue catene `INFRAFENCE`; le tue regole esistenti non vengono mai modificate. |
| **Binari firmati** | Ogni release è compilata da GitHub Actions con firme [Cosign](https://github.com/sigstore/cosign) e [attestazione di provenienza](https://github.com/infrafence/infrafence-agent/attestations). |
| **Disinstallazione pulita** | `install.sh --uninstall` rimuove l'agente e tutto ciò che ha aggiunto. |
| **FIPS 140-3** | L'agente usa un modulo crittografico convalidato FIPS 140-3 (il Go Cryptographic Module v1.26.0, certificato CMVP #5581); la modalità FIPS è facoltativa. Vedi sotto. |

Dettagli in [SECURITY.md](SECURITY.md).

### FIPS 140-3

Le build di release (Linux amd64 e arm64, le build e l'immagine per Kubernetes e la build FreeBSD/OPNsense) sono compilate con il **Go Cryptographic Module v1.26.0** congelato (snapshot `v1.26.0-cd900eea`, Go 1.27.5 o successivo), certificato NIST CMVP [#5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581): l'agente usa un modulo crittografico convalidato FIPS 140-3. La modalità FIPS è **disattivata per impostazione predefinita**, quindi l'agente si comporta come prima; per attivarla:

| Installazione | Opzione |
|---|---|
| Linux (`install.sh`) | `--fips` (un drop-in systemd, `infrafence-agent.service.d/fips.conf`, con `GODEBUG=fips140=on`; resta nelle nuove esecuzioni e negli aggiornamenti dell'agente; `--no-fips` lo rimuove) |
| Docker / Compose / Swarm | `-e INFRAFENCE_FIPS=true` |
| Helm | `--set fips.enabled=true` |
| OPNsense | `infrafence_fips="YES"` in `/usr/local/etc/rc.conf.d/infrafence`, poi riavvia il servizio |

In modalità FIPS il TLS usa solo versioni, cipher suite, scambi di chiavi e certificati approvati FIPS (TLS 1.2 e 1.3 con AES-GCM, curve NIST e ibridi ML-KEM), e la crittografia dell'agente esegue gli autotest del modulo e usa algoritmi approvati. All'avvio l'agente registra nel log la modalità e la versione del modulo (`[fips] FIPS 140-3 mode on; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)`). La convalida riguarda il modulo crittografico, non l'agente né InfraFence come prodotto. Altro in [docs/fips.md](docs/fips.md).

---

## Contribuire

I contributi sono benvenuti. [Apri una segnalazione](https://github.com/infrafence/infrafence-agent/issues) prima di modifiche importanti.

```bash
go build -o infrafence-agent ./cmd/infrafence-agent
go test ./...
bash scripts/firewall-integration.sh   # real firewall tests in Docker
```

## Licenza

L'agente è source-available con la [Business Source License 1.1](LICENSE) (licenziante: ComCart S.r.l.). L'uso in produzione con la dashboard InfraFence è gratuito su qualsiasi numero di server, compresi quelli dei tuoi clienti, purché non lo usi per creare un prodotto concorrente. Dalla versione 1.0.56 le funzioni Enterprise (funzionamento standalone/offline o air-gapped, bundle offline, mesh tra agenti e gestione da una dashboard on-premise) richiedono, in produzione, una licenza commerciale emessa da ComCart S.r.l. in base a un contratto con te; non è consentito rimuovere o aggirare il controllo della licenza per usarle. Valutazione, test e sviluppo restano gratuiti. Quattro anni dopo ogni rilascio, quella versione diventa disponibile con licenza Apache 2.0.

<p align="center">
  <a href="https://infrafence.com">infrafence.com</a>
</p>
