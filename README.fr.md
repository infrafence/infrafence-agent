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

<h3 align="center">Stoppez l'attaque. Corrigez ce qui l'a laissée entrer.</h3>

<p align="center">
  InfraFence bloque les attaques contre vos serveurs Linux au moment où elles arrivent, en entrée comme en sortie. Puis il durcit la configuration, applique les correctifs, vérifie le résultat et annule toute correction qui casse quelque chose.<br>
  Force brute SSH, attaques web, bots, malwares, menaces DNS et sortantes, intégrité des fichiers, Docker — avec des réglages sûrs par défaut, piloté depuis un seul tableau de bord.
</p>

<p align="center">
  <a href="https://github.com/infrafence/infrafence-agent/releases"><img src="https://img.shields.io/github/v/release/infrafence/infrafence-agent?label=version&color=brightgreen" alt="Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSL%201.1-blue.svg" alt="License: BSL 1.1"></a>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white" alt="Go"></a>
  <a href="https://github.com/infrafence/infrafence-agent"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20OPNsense-orange?logo=linux&logoColor=white" alt="Platform"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/infrafence/infrafence-agent"><img src="https://api.securityscorecards.dev/projects/github.com/infrafence/infrafence-agent/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="https://infrafence.com/fr/">Site web</a> ·
  <a href="https://infrafence.com/fr/pricing">Tarifs</a> ·
  <a href="https://infrafence.com/fr/documentation">Documentation</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://github.com/infrafence/infrafence-agent/issues">Tickets</a>
</p>

---

## Pourquoi InfraFence

- **Il voit ce qui sort du serveur.** Il signale les connexions sortantes vers des IP malveillantes connues et lit chaque requête DNS au niveau des paquets, rattachée au programme qui l'a faite : tunnels DNS et domaines aléatoires (DGA) arrivent avec le nom du processus et son pid.
- **Il sait qui était connecté.** Chaque session SSH reçoit un score de risque de 0 à 100, qui monte si le WAF, l'intégrité des fichiers, les malwares, un scan de ports, le trafic sortant ou le DNS se déclenchent pendant qu'elle est ouverte.
- **Des corrections qui ne cassent pas la production.** Après chaque changement (fermeture d'un port, blocage du trafic sortant, correctif de durcissement, patch virtuel), il vérifie SSH et les sites surveillés, et annule le changement s'ils ne répondent plus.
- **Une IA qui n'agit que dans des limites fixes.** AutoMode choisit dans un catalogue fixe d'actions, n'exécute jamais ses propres commandes et ne bloque jamais vos propres adresses ni vos connexions SSH. Les actions qui ne sont pas automatiques (par exemple fermer un port MySQL ou PostgreSQL qui n'est pas attaqué, certaines corrections PHP, un patch virtuel hors de la règle automatique) attendent une approbation dans le tableau de bord, et seul un propriétaire ou un administrateur connecté avec l'authentification à deux facteurs peut en décider. [Ce qui demande votre approbation](https://infrafence.com/fr/documentation/automode#what-needs-your-approval)

Starter est gratuit pour un serveur, offres payantes à partir de 8,90 € par serveur et par mois : [voir les tarifs](https://infrafence.com/fr/pricing).

## Démarrage rapide

Créez un jeton d'installation dans le tableau de bord (Serveurs → Ajouter un serveur), puis sur le serveur, en root :

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

Vous voulez d'abord voir ce qu'il ferait ? Ajoutez `--dry-run` (sans token) : il télécharge l'agent, vérifie le serveur en lecture seule, affiche le plan et ne modifie rien.

Un pare-feu OPNsense ? Voir [Pare-feu OPNsense](#pare-feu-opnsense).

> **[Obtenez votre jeton sur infrafence.com](https://infrafence.com/add-server)** — l'offre Starter est gratuite et inclut 1 serveur avec protection complète.

## Audit de sécurité gratuit

Sans compte. Sur le serveur, en root :

```bash
curl -fsSL https://infrafence.com/audit.sh | sh
```

Il télécharge l'agent, vérifie sa somme de contrôle et la signature de la release (avec `openssl`, comme `install.sh` : sans `openssl` il s'arrête avant de télécharger quoi que ce soit), lance un audit ponctuel en lecture seule (une minute au plus, en basse priorité) et supprime le binaire. Il n'installe rien et ne change rien : aucun service, aucune règle de pare-feu, aucun paquet, aucun fichier de configuration.

- **Ce qu'il lit :** la configuration SSH, les ports en écoute (bases de données, Redis, API Docker… ouverts à internet), les mises à jour en attente d'après le cache du gestionnaire de paquets, le pare-feu et la protection contre la force brute en place, les comptes en UID 0 ou sans mot de passe, les fichiers système modifiables par tous, les réglages PHP risqués, ainsi que les connexions SSH échouées et les attaques web des dernières 24 heures dans les journaux.
- **Ce qu'il envoie :** des identifiants de contrôles et des faits courts (par exemple `ssh.password_auth: yes`), des comptages et les adresses qui ont attaqué le serveur. Les adresses des attaquants sont celles des journaux du serveur : si des connexions échouées ou des requêtes suspectes venaient de votre propre bureau, ou passaient par un CDN ou un proxy devant le serveur, cette adresse peut figurer dans la liste (le dashboard écarte l'adresse depuis laquelle le rapport est envoyé). Jamais le nom d'hôte, les adresses du serveur, les noms d'utilisateur autres que root, le contenu de fichiers ni de secrets. Chaque champ est affiché avant l'envoi et, dans un terminal, il attend 5 secondes avant d'envoyer (Ctrl+C annule, rien n'est envoyé) ; vous recevez un lien privé vers le résultat, valable 7 jours.
- **Ne rien envoyer :** ajoutez `--no-upload` et le rapport est seulement affiché dans le terminal :

```bash
curl -fsSL https://infrafence.com/audit.sh | sh -s -- --no-upload
```

---

## Ce qu'il détecte

### SSH et force brute
15 motifs de détection dans le log SSH : mauvais mots de passe, utilisateurs inexistants, échecs PAM, scans avant authentification, incompatibilités de protocole, échanges de clés interrompus. Les attaquants sont bannis au niveau du pare-feu pour des durées croissantes — 24 heures, 7 jours, 30 jours, puis définitivement — ou pour la durée choisie dans le tableau de bord. Une adresse partagée par beaucoup de personnes à la fois (une sortie Cloudflare WARP, `104.28.0.0/16`) est quand même bannie si elle attaque, mais un bannissement automatique dure 1 heure, puis 3, puis 6 au plus : quelques minutes plus tard, la même adresse est celle d'un vrai visiteur.

### Web Application Firewall
Lit les logs d'accès de vos serveurs web et attribue un score à chaque IP visiteuse :

| Type d'attaque | Score | Mode |
|---|:---:|---|
| RCE / Web shell / Shellshock | +50 | Par score |
| UA de scanner (sqlmap, nikto, nmap, nuclei…) | +50 | Par score |
| Injection SQL / SSRF / Exploits web | +40 | Par score |
| Piège honeypot (chemins leurres définis comme règles personnalisées) | +40 | Par score |
| Path traversal / Injection d'en-têtes | +30 | Par score |
| Force brute WordPress | +30 | Seuil (10 requêtes / 2 min) |
| Force brute sur la connexion Medusa (`/auth/user/emailpass`, `/auth/customer/emailpass`) | +30 | Seuil (10 échecs / 2 min) |
| XSS / Recherche de `.env` / XMLRPC | +25 | Par score |
| Recherche de fichiers de configuration | +20 | Par score |
| Rafale de 404 | +15 | Seuil (15 requêtes / 5 min) |
| Flood HTTP (`http_flood`) | — | Bannissement direct (600 requêtes / 1 min depuis une adresse, tous les sites ensemble) |

Le **flood HTTP** ne compte pas de points : une adresse qui envoie 600 requêtes ou plus en une minute (10 par seconde ; les fichiers statiques ne comptent pas), sur tous les journaux d'accès ensemble (chaque vhost, les domlogs cPanel y compris HTTPS, nginx, Apache, LiteSpeed), est bannie aussitôt pour 30 minutes, 6 heures si elle recommence dans les 24 heures qui suivent le bannissement précédent, puis 24 heures. Le seuil (requêtes par minute, de 120 à 10 000) et le mode (désactivé, détection seule) se règlent dans le tableau de bord ; en Apprentissage il est seulement signalé. Jamais bannis : les adresses en liste blanche, privées et CGNAT, celles du serveur, les robots des moteurs de recherche vérifiés (DNS inverse confirmé) et les nœuds CDN (Cloudflare, Fastly, Akamai, Sucuri, Imperva, CloudFront, QUIC.cloud) : un flood depuis un nœud CDN est signalé une fois, car le site journalise le CDN au lieu du visiteur (activez `mod_remoteip` ou `real_ip`).

Le score baisse de 5 points par minute. Niveaux d'action : **observer** (30) → **ralentir** (60) → **bloquer** (80) → **bannissement pare-feu** (100). Dans le tableau de bord, vous voyez chaque règle intégrée, modifiez poids, seuils et mode par type, désactivez des motifs précis et ajoutez vos propres règles (URL, User-Agent ou Referer, texte ou regex). Chaque version publie le catalogue des règles intégrées sous forme de `waf-catalog.json`.

### Gestion des bots
Environ 1 500 bots connus, issus de listes publiques mises à jour chaque jour ([crawler-user-agents](https://github.com/monperrus/crawler-user-agents), [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt), toutes deux sous MIT) — moteurs de recherche, crawlers d'IA, assistants IA, outils SEO, scanners, supervision, aperçus de liens et plus. Les faux bots de moteurs de recherche sont démasqués par DNS inverse confirmé : une requête qui se dit Googlebot ou Bingbot sans venir de Google ou de Bing est notée comme toute autre requête malveillante et bannie si elle continue, tandis que les vrais crawlers de Google, Bing, Yahoo, DuckDuckGo et Apple ne sont jamais bannis par une règle de blocage des bots. Pour chaque catégorie, ou bot précis, choisissez dans le tableau de bord : **autoriser**, **journaliser seulement** ou **bloquer**. Les **crawlers d'IA** (ceux qui copient les sites pour entraîner des modèles ou créer un index) et les **assistants IA** (Claude, ChatGPT, Codex, Cursor et les autres outils que les gens utilisent eux-mêmes, dans le navigateur, en ligne de commande ou via un connecteur) forment deux catégories distinctes : bloquer les premiers ne touche pas les seconds.

Un bot bloqué est refusé, son adresse n'est pas bannie : nginx ou Apache refusent ses requêtes si vous autorisez les modifications du serveur web ; sinon, l'adresse n'a plus accès aux ports 80 et 443 de ce serveur pendant une heure, tandis que le courrier, SSH, FTP et le panneau de contrôle lui restent ouverts. Une requête que le serveur web a journalisée avec un utilisateur authentifié n'est jamais un motif de blocage, et le nom d'un bot ne compte que comme mot entier.

### Scanner de malwares
- **Analyse par signatures** — 28 motifs intégrés pour web shells, backdoors, mineurs de cryptomonnaie et kits de phishing
- **Moteur YARA** — règles communautaires contre les menaces web issues de [YARA Forge](https://github.com/YARAHQ/yara-forge), mises à jour chaque jour, uniquement depuis des sources dont la licence autorise l'usage commercial (signature-base, ReversingLabs). Nécessite l'outil `yara` (4.0 ou ultérieure), installable en un clic depuis le tableau de bord
- **Chaque détection** explique pourquoi elle a été signalée, sa gravité et le SHA-256 du fichier, avec des liens pour le vérifier dans les bases publiques de malwares
- **Reconnaissance des frameworks** — WordPress, Laravel, Django, Symfony, CakePHP, CodeIgniter, Node/Express, Rails, Joomla, Drupal
- **Contrôles de sécurité des frameworks** — `.env` exposé, mode DEBUG, APP_KEY, permissions trop ouvertes, Telescope, wp-config
- **Heuristiques** — entropie de Shannon, anomalies de date dans les dossiers d'upload
- **Avec des limites, sans angles morts** — dans les dossiers de cache, de build, de logs et de gestion de versions (`cache`, `storage`, `dist`, `.git`...), seuls les fichiers que PHP exécute sont lus ; dans `vendor` et `node_modules` installés par Composer ou npm, seuls les fichiers PHP modifiés après l'installation, et tous les fichiers PHP s'il n'y a pas de trace de l'installation ou si elle date de moins de 2 jours (au plus 2 000 fichiers par site et par analyse, l'analyse suivante reprenant à partir de là). Les fichiers de plus de 2 MiB sont vérifiés sur leur premier et leur dernier MiB ; les fichiers PHP sont lus en entier jusqu'à 4 MiB, et un fichier plus gros est vérifié sur ses 2 premiers et ses 2 derniers MiB et signalé comme `LARGE_PHP_FILE` (gravité faible). Les plugins de sécurité (Wordfence, Sucuri...) ne passent que par la recherche de hash et les heuristiques dans leur propre dossier, `wp-content/plugins/<name>` ou un `components/<name>` de Joomla
- **Intégrité du système** — binaires système modifiés (`dpkg -V` / `rpm -Va`), indicateurs de rootkit
- **Analyse des identifiants** — fichiers `.env` exposés, permissions des clés SSH, `.git` dans le dossier web, identifiants cloud
- **Analyse de la base WordPress** — scripts injectés dans les articles et options, administrateurs non autorisés
- **Détection des processus** — mineurs en cours d'exécution, reverse shells, scripts suspects lancés depuis `/tmp`
- **Quarantaine et ignorer** — en un clic, déplacez un fichier malveillant vers `/var/lib/infrafence/quarantine/` (restaurable) ou marquez un faux positif, que les analyses suivantes ignorent
- **Analyses planifiées** toutes les 3, 6, 12 ou 24 heures, plus « Analyser maintenant » depuis le tableau de bord
- **Contrôle en temps réel** — vérifie toutes les 30 secondes les dossiers d'upload à la recherche de nouveaux fichiers PHP
- **La racine de chaque site** — cPanel, HestiaCP/VestaCP, Plesk (`httpdocs`, sous-domaines, domaines supplémentaires) et chaque hôte virtuel actif de la configuration d'Apache (en suivant `Include`/`IncludeOptional`, aussi `/etc/apache2/conf/httpd.conf` de cPanel), nginx et OpenLiteSpeed/LiteSpeed, en lecture seule et bornée
- **Chemins et exclusions par serveur** — dossiers supplémentaires et dossiers ou motifs jamais analysés, depuis le tableau de bord ; chaque analyse a son identifiant, une limite de durée (6 heures par défaut, puis elle se termine en `timed_out` avec les dossiers déjà faits) et se manifeste toutes les 10 minutes
- **Moins de faux positifs** — sommes de contrôle WordPress pour les fichiers du cœur seulement (pas `wp-content/`) ; les fichiers de polices PDF (TCPDF/FPDF) et les `index.php` vides ne sont pas signalés comme PHP dans les téléversements, mais les signatures et YARA les lisent toujours
- **Versions de PHP qui servent les sites** — l'inventaire logiciel liste chaque pool PHP-FPM, mod_php et CGI avec les sites associés, en plus de la version en ligne de commande

### WAF en ligne ModSecurity (optionnel)
- Uniquement si vous autorisez les modifications du serveur web dans les réglages du tableau de bord — désactivé par défaut
- Jamais sur les serveurs dont la configuration est gérée par un panneau d'hébergement ou un outil de gestion de configuration
- Pour Apache avec mod_security2 : 13 règles (injection SQL, XSS, RCE, SSRF, path traversal, Shellshock, Log4Shell, Spring4Shell, blocage des scanners), blocage dès la première requête
- Sûr : si le test de configuration d'Apache échoue, la modification est annulée
- Un blocage par un correctif virtuel, ou par une règle étiquetée avec une CVE, est signalé avec cette CVE (`cve`, et `cves` s'il y en a plusieurs), pour que le tableau de bord sache quelles vulnérabilités sont attaquées
- Un audit log ModSecurity existant est lu aussi : les correspondances OWASP CRS et Comodo WAF (cPanel) sont signalées par type d'attaque (injection SQL, XSS, RCE, path traversal...) ; une règle Comodo dont le message ne nomme aucune attaque connue reste `unknown`. Seules les requêtes arrêtées par ModSecurity comptent comme des blocages : une attaque seulement journalisée est signalée en `info`, et une règle qui ne fait que suivre le trafic n'est pas signalée

### Menaces sortantes et DNS
- **Connexions sortantes** vers des IP figurant dans des listes publiques de threat intelligence, téléchargées par chaque serveur une fois par jour (réseaux connus pour avoir été détournés, liste des hôtes compromis d'Emerging Threats)
- **Inspection DNS** — chaque requête et réponse DNS est lue au niveau des paquets (UDP 53, lecture seule, avec un filtre exécuté dans le noyau) et rattachée au programme qui l'a émise : requêtes vers des serveurs DNS inattendus ou malveillants, domaines pointant vers des IP malveillantes connues, tunnels DNS et malwares qui génèrent des domaines aléatoires (DGA)
- Le service DNS du serveur et les requêtes des antivirus et antispam sont reconnus et non signalés
- Le blocage en entrée des réseaux listés est désactivé par défaut et s'active depuis le tableau de bord (nécessite `ipset`)

### Intégrité des fichiers et persistance
Empreintes SHA-256 de référence, avec alerte à chaque modification :
- Fichiers système essentiels — `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` (+ `sudoers.d/*`), `/etc/ssh/sshd_config`, `/etc/hosts`, `/etc/resolv.conf`
- Tâches planifiées — `/etc/crontab`, `/etc/cron.d/*`, crontabs de chaque utilisateur
- Persistance SSH — `authorized_keys` de root et de chaque utilisateur dans `/home/*`
- `/etc/ld.so.preload` et unités systemd (`/etc/systemd/system/*.service`, `*.timer`)

### Risque des sessions SSH
Suit chaque session SSH du début à la fin — méthode d'authentification, réputation de l'IP source, heure de connexion, commandes privilégiées (`sudo`, `useradd`, `passwd`, `crontab`, `su`) — et lui attribue un score de 0 à 100 à sa fermeture. **Corrélation Sigma** : si un autre détecteur (WAF, intégrité, malware, scan de ports, sortant, DNS) se déclenche pendant qu'une session est ouverte, le risque de cette session augmente. **Automatisations récurrentes** : la même clé depuis la même adresse à intervalle régulier (un panneau de déploiement comme Coolify qui se connecte en root toutes les quelques minutes, une tâche de sauvegarde) est reconnue ; ses sessions sont toujours enregistrées, notées sur leurs seules commandes (facteur `recurring_automation`, gravité info). Une nouvelle clé ou une nouvelle adresse garde la notation normale.

### Et aussi
- **Scans de ports** — chaque tentative de connexion entrante est vue (TCP SYN, filtre en lecture seule dans le noyau) : 15 ports ou plus depuis une adresse en 10 minutes, ou 30 ou plus depuis au moins 3 adresses d'un même réseau, c'est un scan de ports. Seuls comptent les ports auxquels rien n'a répondu : jamais les services ouverts, ni les connexions de données d'un client FTP en mode passif (FileZilla) vers la plage passive de Pure-FTPd, ProFTPD ou vsftpd, lue dans leur configuration (cPanel compris) ; le même client qui essaie d'autres ports est toujours signalé. Le bannissement des scanners de ports est désactivé par défaut ; quand il est activé, seule une adresse qui a aussi établi des connexions complètes vers 3 ports ouverts ou plus du serveur est bannie (une sonde sur un port fermé n'est qu'un seul paquet, et son adresse source peut être falsifiée). Les autres sont signalées avec `unauthenticated_source: true`, et avec `not_banned: unverified_source` quand le bannissement est activé ; `handshake_ports` dans l'événement indique vers combien de ports ouverts l'adresse a établi une connexion complète
- **Mail, bases de données et FTP** — détection de force brute pour Postfix, Exim (`exim_mainlog` de cPanel, `exim4/mainlog` de Debian), Dovecot, Roundcube, MySQL, PostgreSQL, MongoDB, Pure-FTPd, ProFTPD et vsftpd. Les événements mail disent ce que dit la ligne de journal : la boîte visée, le protocole (SMTP, submission, IMAP, POP3, ManageSieve, Roundcube), la méthode de connexion, les tentatives depuis l'adresse et, pour les tests de relais, le destinataire et son domaine. Une connexion mail échouée est un `warning` ; à partir du cinquième échec depuis la même adresse en 5 minutes, l'événement est `critical` et l'adresse est bannie. Sans journal mail de syslog (`/var/log/mail.log`, `/var/log/maillog`), comme sur Debian 12+ et Fedora sans rsyslog, Postfix et Dovecot sont lus dans le journal systemd. Sur tous les serveurs, avec ou sans panneau d'hébergement, les bannissements des bases de données ne comptent que les connexions échouées : une connexion coupée (MySQL `Aborted connection`, PostgreSQL `could not receive data from client`) est signalée au plus une fois toutes les 5 minutes par adresse, jamais bannie. Ne sont jamais bannis pour des connexions échouées à la base, pas non plus pour leur pays : dès la première minute, les clients que la base de données elle-même autorise (les adresses et plages des hôtes des comptes MySQL/MariaDB, comptes verrouillés ou expirés compris, et de `pg_hba.conf`), sur cPanel/WHM les Additional MySQL Access Hosts, et la liste blanche ; après 3 des 7 derniers jours, les clients habituels qui gardent une connexion ouverte 2 minutes ou plus (un pool de connexions, une réplique ; ports publiés par Docker compris). Tous les autres, comme une application autorisée seulement par un grant `%`, ont besoin de la liste blanche. Une application avec un mauvais mot de passe est signalée comme `not_banned`
- **Bases de données exposées** — MySQL/MariaDB, PostgreSQL, Redis et MongoDB à l'écoute sur toutes les adresses (`0.0.0.0`, `[::]`) ou sur une adresse publique, lus dans la table des sockets du noyau au démarrage et toutes les 10 minutes ; l'événement indique l'adresse et n'est renvoyé que lorsqu'elle change
- **Compatible Docker** — trouve les logs des conteneurs web et protège les ports publiés (`DOCKER-USER`)
- **Blocage par pays** depuis le tableau de bord (nécessite `ipset`). L'agent télécharge la base des pays depuis votre tableau de bord ([DB-IP](https://db-ip.com) IP to Country Lite, CC BY 4.0) uniquement tant qu'un pays est bloqué, au plus une fois par jour. La liste autorisée, les adresses du serveur lui-même et les sessions SSH authentifiées au moment du blocage d'un pays ne sont jamais bloquées (une connexion qui tente encore de s'authentifier, comme une attaque par force brute, ne compte pas). [Blocage par pays](https://infrafence.com/fr/documentation/blocage-par-pays)
- **Panneaux d'hébergement reconnus** (24, par ex. cPanel/WHM, Plesk, DirectAdmin, CyberPanel, HestiaCP, Coolify, Easypanel) et **LiteSpeed / OpenLiteSpeed** — InfraFence ne modifie jamais une configuration gérée par un panneau ou par LiteSpeed
- **Mode surveillance** — détecte tout, ne bloque rien : les bannissements automatiques déjà en place sont suspendus et reviennent avec la Protection s'ils n'ont pas expiré ; ceux que vous avez ajoutés vous-même restent actifs
- **Métriques système** — CPU, mémoire, disque et réseau

---

## Au-delà de la détection

Ce qu'InfraFence ajoute aux détecteurs ci-dessus, chacun avec sa page dans la [documentation](https://infrafence.com/fr/documentation) :

- **Durcissement, vulnérabilités et score de sécurité** — une quarantaine de contrôles de durcissement, avec correction en un clic pour ceux qui sont sûrs ; les vulnérabilités connues (CVE) des paquets installés par risque réel : d'abord celles déjà exploitées (CISA KEV), puis par probabilité d'exploitation (EPSS) ; un score de sécurité de 0 à 100. Les contrôles SSH lisent la configuration que sshd utilise réellement (`sshd -T`, ou les fichiers dans l'ordre de sshd) et indiquent le fichier et la ligne qui fixent chaque valeur : un fichier de `sshd_config.d`, comme `50-cloud-init.conf` de cloud-init, l'emporte sur `sshd_config`. Les corrections SSH ne modifient jamais `sshd_config` : elles vont dans un fichier lu en premier et sont annulées si sshd utilise encore une autre valeur. [Durcissement et vulnérabilités](https://infrafence.com/fr/documentation/durcissement-et-vulnerabilites)
- **Durcissement de PHP** — repère les paramètres PHP risqués dans chaque runtime et pool, et corrige ceux qui sont sûrs. Les correctifs vont dans un fichier qui appartient à InfraFence (`zz-infrafence-hardening.ini`), sont vérifiés et annulés si un site cesse de répondre ; `cgi.fix_pathinfo` et `disable_functions` demandent une approbation. L'agent surveille aussi la configuration de PHP et signale une valeur risquée dès qu'elle apparaît. C'est du durcissement et de la surveillance de configuration : rien n'est chargé dans PHP, et ce n'est pas une protection qui tourne à l'intérieur de vos applications. [Durcissement de PHP](https://infrafence.com/fr/documentation/durcissement-et-vulnerabilites#php-hardening)
- **Fermer les ports exposés, bloquer les destinations dangereuses** (Pro · AutoMode) — chaque changement est vérifié et annulé s'il casse quelque chose. Le trafic sortant n'est jamais bloqué vers une adresse connectée en SSH avec une session authentifiée ; une connexion SSH non authentifiée ne protège personne. Une destination avec laquelle le serveur communique régulièrement (3 des 7 derniers jours, comme l'API d'un client) n'est jamais bloquée automatiquement lorsqu'elle apparaît dans une liste de menaces : le blocage attend votre approbation. Un port de base de données ou d'administration n'est jamais fermé tant qu'un de ses clients habituels n'est pas dans votre whitelist : une adresse connectée 3 des 7 derniers jours (l'agent regarde les connexions établies une fois par minute, en lecture seule) ou, sur cPanel/WHM, un Additional MySQL Access Host, qui compte dès la première minute. L'apprentissage prend quelques jours : sur un nouveau serveur, mettez en whitelist vos serveurs d'applications et de sauvegarde et commencez en mode surveillance. [Ports et blocage sortant](https://infrafence.com/fr/documentation/ports-et-blocage-sortant)
- **Correctifs virtuels pour les vulnérabilités exploitées** (Pro · AutoMode) — une règle ModSecurity ciblée protège le logiciel vulnérable jusqu'à ce que vous installiez la mise à jour ; Apache avec ModSecurity. Magento et Adobe Commerce sont couverts (CosmicSting, CVE-2024-34102 ; SessionReaper, CVE-2025-54236), et les installations Magento trouvées dans les racines web figurent avec leur version dans l'inventaire logiciel, pour que le tableau de bord vérifie aussi leurs vulnérabilités. [Correctifs virtuels](https://infrafence.com/fr/documentation/correctifs-virtuels)
- **Mode urgence** — un bouton rouge : pendant 24 heures, InfraFence répond seul à l'attaque, avec le même catalogue sûr et les mêmes limites qu'AutoMode (à partir de Basic). [Mode urgence](https://infrafence.com/fr/documentation/mode-urgence)
- **Alertes** par e-mail, Slack, Discord, Telegram ou webhook, plus un résumé hebdomadaire par e-mail. [Alertes](https://infrafence.com/fr/documentation/alertes)
- **Analyse par IA** — une analyse instantanée de chaque incident sur toutes les offres, calculée dans le tableau de bord ; une analyse par IA avec des corrections sûres en un clic à partir de Pro. [Événements et activité](https://infrafence.com/fr/documentation/evenements-et-activite)
- **Réseau InfraFence et carte des attaques** — partage facultatif : les adresses qui attaquent plusieurs clients sont signalées, et les chiffres du réseau ne s'affichent que là où 3 organisations ou plus ont contribué. [Le réseau InfraFence](https://infrafence.com/fr/documentation/reseau-infrafence) · [Carte des attaques](https://infrafence.com/fr/documentation/carte-des-attaques)
- **Badge de surveillance** — le badge « Surveillé par InfraFence » renvoie vers une page de transparence publique avec l'heure de la dernière vérification, les attaques bloquées ces 30 derniers jours et les protections actives. Pour prouver que le domaine est servi par votre serveur, l'agent place un fichier de vérification, `/.well-known/infrafence-verification.txt`, à la racine du site, et le supprime quand le badge est désactivé. Un site dans un conteneur derrière un reverse proxy (Coolify, Traefik, Caddy) n'a pas de racine sur l'hôte : l'agent n'y écrit rien et le tableau de bord vérifie le domaine avec un enregistrement DNS TXT, `_infrafence.<domaine>`. Ce n'est pas un certificat. [Badge de surveillance](https://infrafence.com/fr/features#trust-badge) · [Voir un exemple de page de transparence](https://infrafence.com/fr/trust/demo)
- **Protection même quand le tableau de bord est injoignable** — les bannissements, la liste blanche et les blocages par pays restent en vigueur, les nouvelles attaques sont toujours bannies et les événements attendent dans une file. Les événements d'attaque peuvent en occuper au plus les quatre cinquièmes et sont abandonnés en premier, si bien qu'un afflux ne chasse jamais les événements de malware, de quarantaine, de mise à jour ou de l'agent ; quand leur part est pleine, ceux d'un même type et d'une même adresse dans la même minute sont fusionnés en un seul avec `aggregated_count` et `aggregated_since`. Depuis la 1.0.53, après 30 secondes sans le tableau de bord, les événements vont dans un journal sur disque (`/var/lib/infrafence/event-journal`, root uniquement), si bien qu'une coupure de plusieurs jours ou semaines, ou un redémarrage entre-temps, n'en perd aucun ; quand le tableau de bord revient, ils sont envoyés dans leur ordre d'origine, 100 à la fois, tandis que les nouveaux événements urgents passent en premier. Le journal occupe au plus 256 Mo et jamais plus de 5 % de l'espace libre de son disque ; quand il est plein, les événements d'attaque sont fusionnés puis les plus anciens abandonnés, jamais les événements de malware, de quarantaine, de mise à jour ou de l'agent, et un événement d'avertissement indique ce qui a été abandonné et fusionné. [Quand le tableau de bord est injoignable](https://infrafence.com/fr/documentation/tableau-de-bord-injoignable)
- **À côté de CSF et des autres outils** — InfraFence s'en tient à ses propres chaînes et ne modifie jamais les fichiers de CSF ni les règles d'un autre outil ; après un `csf -r`, il remet ses propres règles en quelques secondes. [Coexistence avec d'autres outils de sécurité](https://infrafence.com/fr/documentation/coexistence) À côté d'Imunify360, qui recrée ses règles chaque minute et place ses propres chaînes en premier, InfraFence remet son saut devant en quelques secondes (attendu : consigné une fois par heure, jamais une alerte) et rejette aussi ses bannissements dans la table raw, avant les chaînes d'Imunify360 : ils tiennent entre-temps. Un ruleset sauvegardé pendant que l'agent tourne (`netfilter-persistent save`, `service iptables save`, HestiaCP) se restaure au démarrage : `infrafence-ipsets.service` crée les ipsets de l'agent, vides, avant la restauration.
- **Plugin pour cPanel & WHM** (disponible) **, plugin pour DirectAdmin** (disponible) **et extension pour Plesk** (disponible), inclus dans les offres Basic, Pro et AutoMode et dans l'essai gratuit — état de la protection, bannissements, détections, événements et analyses par site dans le panneau. [cPanel & WHM](https://infrafence.com/fr/integrations/cpanel-whm) · [Panneaux d'hébergement](https://infrafence.com/fr/documentation/panneaux-d-hebergement) · [Plugin WHM](https://infrafence.com/fr/documentation/plugin-whm)

---

## Sûr sur les serveurs de production

- **Vérifie avant de modifier** — `infrafence-agent preflight` est une vérification du serveur en lecture seule (pare-feu et autres outils de sécurité, serveurs web, panneaux d'hébergement, gestion de configuration, opérations sur les paquets, ressources). L'installateur la lance avant toute modification ; l'agent, au démarrage et chaque jour.
- **Vos accès SSH sont connus dès la première minute** — au démarrage et une fois par jour, l'agent lit, en lecture seule et dans des limites fixes, les connexions SSH réussies des 30 derniers jours dans les journaux d'authentification (y compris ceux en rotation et compressés), le journal du service SSH et `wtmp`. Ces adresses, et chaque connexion vue ensuite, ne sont jamais bannies par l'agent (force brute, scan de ports, pays, listes de menaces, bannissements du tableau de bord ou du réseau InfraFence) et sont listées dans le tableau de bord. Une connexion plus ancienne que ce que gardent les journaux est inconnue : la liste blanche reste la garantie. Les comptes de déploiement et d'automatisation (un utilisateur connecté depuis plus de 10 réseaux en 30 jours, ou listé dans le tableau de bord) ne protègent aucune adresse. [Connexions SSH connues](https://infrafence.com/fr/documentation/ssh-et-force-brute#known-ssh-logins)
- **Un client qui vient de se connecter n'est pas banni au premier soupçon** — une adresse avec une connexion réussie à cPanel, WHM, au webmail (celui de cPanel), à DirectAdmin, à la messagerie (Dovecot, SMTP authentifié dans Exim et Postfix) ou au FTP dans les 7 derniers jours est signalée mais pas bannie pour un logiciel de messagerie oublié avec un ancien mot de passe, une rafale de 404 ou des connexions échouées en SSH, à la base de données ou au site ; les bannissements d'AutoMode et du réseau attendent aussi. Les détails de l'événement indiquent `not_banned: customer_login`. Ce n'est pas un laissez-passer : web shell, injection de code ou SQL, recherche de fichiers de configuration et scanners sont bannis aussitôt, et la protection prend fin après des connexions échouées en une journée sur 5 comptes jamais connectés depuis cette adresse, 300 connexions échouées en une heure, ou la troisième autre détection en une journée. Les pays bloqués, les listes de menaces et vos règles de pare-feu s'appliquent toujours. Seuls comptent les journaux que vos clients ne peuvent pas écrire ; les connexions aux serveurs de messagerie et FTP qui passent par syslog sont lues dans le journal systemd. Plesk : connexions à la messagerie et au FTP, pas encore celles au panneau.
- **Les clients de vos bases de données ne sont pas coupés** — sur tous les serveurs, depuis l'agent 1.0.43, la surveillance des bases de données ne bannit jamais les clients que votre base autorise par adresse (hôtes des comptes MySQL/MariaDB, `pg_hba.conf`) ni les Additional MySQL Access Hosts de WHM, dès la première minute, ni, après 3 jours, un client habituel qui garde une connexion ouverte, quel que soit le nombre de connexions échouées ; une connexion coupée ne compte jamais pour un bannissement. Ajoutez à la liste blanche tout autre client, comme une application autorisée seulement par un grant `%`
- **Réglages prudents par défaut** — les modifications du serveur web et le blocage en entrée par listes de menaces restent désactivés jusqu'à ce que vous les activiez ; les mises à jour de l'agent sont sur « Prévenir seulement » jusqu'à ce que vous choisissiez l'installation automatique, qui n'a lieu ensuite que dans votre plage de mise à jour (par ex. 02:00-05:00 dans votre fuseau horaire ; une mise à jour demandée avec « Installer maintenant » et une version de sécurité sont installées tout de suite), et seules des versions signées avec cosign sont installées.
- **IPv6 comme IPv4** — depuis la 1.0.49 les bannissements, la liste blanche, les listes de menaces, les pays bloqués, les bots bloqués (ports web), les ports fermés, les destinations bloquées et vos règles de pare-feu s'appliquent aussi en IPv6, dans les mêmes chaînes d'`ip6tables` (iptables-legacy ou iptables-nft) avec leurs propres sets (`infrafence-bans6`, `infrafence-allow6`, `infrafence-threat6`, `infrafence-geo-xx6`, `infrafence-webblock6`, `infrafence-egress6`). Neighbour discovery, « packet too big », loopback et sources privées passent toujours. **Une règle sans adresse source qui bloque vaut pour IPv4 et IPv6 ; une règle sans source qui autorise reste IPv4 uniquement**, ainsi une mise à jour n'ouvre jamais un port en IPv6 : pour l'ouvrir en IPv6, donnez à la règle une source IPv6. En IPv6 une règle qui bloque tout le monde épargne la liste blanche et les adresses avec une session SSH ouverte ou une connexion SSH que l'agent protège. Sur un serveur sans IPv6 ou avec IPv6 désactivé rien ne change et rien n'échoue ; un bannissement IPv6 y est refusé au lieu d'apparaître actif. Sans `ipset` utilisable par `ip6tables`, bannissements et destinations bloquées IPv6 sont une règle chacun, et listes de menaces et pays ne s'appliquent qu'en IPv4.
- **Chaînes de pare-feu dédiées** — chaque règle vit dans les chaînes `INFRAFENCE` de l'agent, appelées depuis `INPUT` (et `DOCKER-USER`), reconstruites de façon atomique et restaurées automatiquement en quelques secondes si un autre outil (ufw, firewalld, CSF) les supprime. Si un outil réécrit les mêmes règles à intervalle fixe, elles sont restaurées à chaque fois mais résumées une fois par heure, pas signalées chaque minute. Vos règles existantes ne sont jamais modifiées. Les IP en liste blanche sont exemptées, jamais ouvertes.
- **Désinstallation propre** — supprime l'agent et tout ce qu'il a ajouté : chaînes de pare-feu, modifications du serveur web, le service. Si un ruleset sauvegardé contient encore les chaînes d'InfraFence, il le signale avec la commande pour le sauvegarder à nouveau.

---

## Fonctionnement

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

L'agent **ne bannit jamais** les IP réservées ou privées, les adresses du serveur lui-même, l'adresse du tableau de bord ou les IP en liste blanche — même si on le lui demande.

---

## Installation

### Linux

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

| Option | Effet |
|---|---|
| `--dry-run` | Vérifie le serveur et affiche le plan ; ne modifie rien. Pas besoin de token |
| `--no-ipset` | N'installe pas `ipset` (les bannissements fonctionnent toujours, jusqu'à 500 ; le blocage par pays et par listes de menaces en a besoin) |
| `--fips` | Exécute l'agent en mode FIPS 140-3 ([FIPS 140-3](#fips-140-3)) ; conservé lors des réexécutions et des mises à jour, `--no-fips` le désactive |
| `--skip-checksum` | **Dangereux.** Installe même quand la somme de contrôle ou la signature de la release ne peuvent pas être téléchargées (le binaire n'est pas vérifié du tout). Uniquement pour un réseau qui bloque les fichiers `.sha256` et `.sig` et rien d'autre |
| `--uninstall` | Supprime l'agent et tout ce qu'il a ajouté |

L'agent est téléchargé uniquement depuis GitHub Releases, et l'installateur s'arrête si la somme de contrôle ou la signature de la version manque ou ne correspond pas. Le certificat racine de Let's Encrypt dont il peut avoir besoin (ISRG Root X1) est intégré au script, avec une empreinte fixée, au lieu d'être téléchargé. [Ce que fait l'installateur](https://infrafence.com/fr/documentation/ce-que-fait-l-installateur)

**Prérequis :** x86-64 ou ARM64, accès root, `iptables` ; systemd, upstart ou sysvinit. L'installateur utilise `apt`, `dnf` ou `yum` pour les dépendances manquantes et n'installe `ipset` que lorsque la vérification du serveur indique que c'est sans risque.

**Testé avant chaque version** sur 15 distributions : Ubuntu 20.04, 22.04, 24.04 et 26.04, Debian 12 et 13, Rocky Linux 8 et 9, AlmaLinux 8 et 9, CentOS Stream 9, Oracle Linux 9, Fedora 41 et 42, Amazon Linux 2023. Sur chacune, le vrai installateur s'exécute, détecte une attaque par force brute SSH, la bannit au pare-feu et se désinstalle proprement. Les autres distributions des familles Debian et RHEL fonctionnent en général : lancez d'abord l'installateur avec `--dry-run`. Voir [Distributions prises en charge](https://infrafence.com/fr/documentation/distributions-prises-en-charge).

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

Image multi-architecture (amd64 + arm64) publiée à chaque version. Une stack pour Docker Swarm se trouve dans [docker-compose.swarm.yml](docker-compose.swarm.yml).

### Kubernetes

Créez une clé de cluster dans le tableau de bord (Paramètres → Kubernetes), puis :

```bash
helm install infrafence-agent oci://ghcr.io/infrafence/charts/infrafence-agent \
  --namespace infrafence --create-namespace \
  --set apiKey="IFK-..." --set clusterName="production"
```

Chaque nœud s'enregistre comme un serveur. Toutes les valeurs, les mises à jour et GitOps : [Kubernetes](https://infrafence.com/fr/documentation/kubernetes) dans la documentation, et le [README du chart](charts/infrafence-agent/README.md).

### Désinstallation

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --uninstall
```

---

## Pare-feu OPNsense

Le même tableau de bord protège aussi un réseau depuis le pare-feu OPNsense placé devant lui. Le pare-feu se connecte comme un serveur, avec son propre jeton d'installation.

Le plugin `os-infrafence` installe l'agent sur le pare-feu. Il ne remplit que ses propres tables pf (bannissements, flux de menaces, pays bloqués), derrière des règles qui ne font que bloquer, sur les interfaces de votre choix ; il n'ajoute jamais de règle pass et ne modifie jamais vos règles ni `config.xml`. Il lit le journal du pare-feu, Suricata, les connexions SSH, à la GUI et VPN, et vérifie la configuration du pare-feu en lecture seule. En Apprentissage il signale et ne bloque rien ; il ne bloque jamais les adresses privées, les adresses et réseaux du pare-feu lui-même, les passerelles, les serveurs DNS, les pairs VPN, le tableau de bord, les adresses depuis lesquelles les administrateurs se sont connectés ni la liste autorisée.

**Pris en charge :** OPNsense 26.1 et 26.7, amd64 et aarch64.

Dans le tableau de bord, ouvrez **Serveurs → Ajouter un serveur → OPNsense** pour obtenir un jeton, puis sur le pare-feu, en root (via SSH ou depuis *Diagnostics → Command Prompt*) :

```sh
fetch -o - https://pkg.infrafence.com/opnsense-install.sh | sh
```

Il vérifie la clé du dépôt avec l'empreinte intégrée au script, ajoute le dépôt signé d'InfraFence et installe le plugin ; les mises à jour arrivent ensuite par *System → Firmware*, comme pour tout plugin. Ouvrez *Services → InfraFence*, choisissez les interfaces, collez le jeton et connectez. La désinstallation du plugin vide ses tables et supprime ses alias. Détails : [OPNsense](https://infrafence.com/fr/documentation/opnsense).

---

## Configuration

Presque tout se règle depuis le tableau de bord et arrive sur les serveurs en une seconde environ : seuils de force brute, durée des bannissements, mode surveillance, règles WAF, choix sur les bots, liste blanche, pays bloqués, planification des analyses de malwares, inspection DNS, modifications du serveur web, blocage par listes de menaces, mises à jour automatiques. Référence complète : [Configuration](https://infrafence.com/fr/documentation/configuration).

Sur le serveur :

| Variable d'environnement | Effet |
|---|---|
| `AUTH_LOG_PATH` | Fichier de log SSH à lire à la place du journal systemd (par défaut : le journal sur les systèmes avec systemd, sinon `/var/log/auth.log` ou `/var/log/secure`) |
| `WEB_LOG_PATH` | Logs d'accès web, séparés par des virgules (par défaut : détectés depuis nginx, Apache, LiteSpeed, Caddy, HAProxy, Traefik, panneaux, Docker) |
| `MAIL_LOG_PATH`, `DB_LOG_PATH`, `FTP_LOG_PATH` | Remplacent les logs mail, base de données et FTP détectés |
| `MODSEC_AUDIT_LOG` | Log d'audit ModSecurity |
| `GEOIP_DB_PATH` | Base des pays (format MaxMind DB) à utiliser à la place de celle téléchargée depuis le tableau de bord dans `/etc/infrafence/geoip-country.mmdb` ; si elle est définie, rien n'est téléchargé |
| `INFRAFENCE_CONFIG` | Fichier de configuration de l'agent (par défaut `/etc/infrafence/config.json`) |

Définissez-les avec `sudo systemctl edit infrafence-agent` (`[Service]` → `Environment=...`), puis redémarrez le service.

**Labels Docker** sur vos conteneurs : `infrafence.monitor` (`true`/`false`), `infrafence.log-path` (chemins sur l'hôte), `infrafence.domain` (domaines). Depuis la 1.0.35, l'agent liste aussi les domaines des conteneurs derrière un reverse proxy, en lecture seule, à partir des labels que lit le proxy lui-même : `traefik.http.routers.<nom>.rule` de Traefik (`Host(...)` ; `HostRegexp` est ignoré) et les adresses de site `caddy` / `caddy_<n>` de Caddy. Coolify (`coolify-proxy`, Traefik ou Caddy) fonctionne ainsi sans label à ajouter. Ils sont actualisés toutes les 2 minutes et envoyés avec le heartbeat ; l'agent n'exécute jamais rien dans le conteneur du proxy.

**Traefik, Caddy, HAProxy et serveurs web en conteneur.** Les mêmes règles lisent aussi le log d'accès de Traefik (JSON ou le format par défaut de Traefik), depuis le fichier défini par `--accesslog.filepath` (trouvé à partir de la commande, de l'environnement ou du fichier de configuration statique du conteneur et de ses montages) ou depuis la sortie du conteneur ; le log d'accès JSON de Caddy (`log { output file ... }` dans le Caddyfile de l'hôte, ou la sortie d'un conteneur Caddy) ; le log HTTP de HAProxy (`option httplog`) dans `/var/log/haproxy.log` ; et la sortie des conteneurs nginx, Apache (httpd, WordPress) et LiteSpeed qui publient le port 80/443, ou qui sont derrière un proxy dont le log n'est pas lu. Derrière un conteneur proxy, le client est pris dans `X-Forwarded-For` uniquement pour les requêtes venant de l'adresse du proxy lui-même. Dans les logs JSON de Traefik et de Caddy, le client est l'adresse qui s'est connectée (`ClientAddr`, `remote_ip`) ; le client que le proxy a pris dans un en-tête transmis (`ClientHost`, `client_ip`) n'est utilisé que pour une connexion venant d'une adresse de réseau privé (un répartiteur de charge placé devant) ou d'un edge Cloudflare, et alors seulement l'adresse ajoutée par ce saut (la plus à droite de `X-Forwarded-For`). Une adresse edge de Cloudflare n'est jamais bannie : le visiteur est pris dans `CF-Connecting-IP`, et une requête sans cet en-tête est ignorée. Tout est en lecture seule, via l'API Docker ; l'agent ne modifie jamais la configuration d'un proxy. Traefik n'écrit pas de log d'accès par défaut, celui de Coolify non plus : l'agent indique alors une fois dans son log quoi ajouter et le signale avec le heartbeat, pour que le tableau de bord l'affiche. Dans Coolify, ouvrez **Servers › votre serveur › Proxy › Configuration**, ajoutez ces lignes au `command` du proxy, enregistrez et redémarrez le proxy :

```yaml
      - '--accesslog=true'
      - '--accesslog.format=json'
      - '--accesslog.filepath=/traefik/access.log'
      - '--accesslog.fields.headers.names.User-Agent=keep'
```

Sur l'hôte, le fichier est `/data/coolify/proxy/access.log` et Coolify ne le fait pas tourner : ajoutez une règle logrotate avec `copytruncate`. Derrière Cloudflare, ajoutez aussi `--accesslog.fields.headers.names.Cf-Connecting-Ip=keep`. Ailleurs (Dokploy, Traefik seul), `--accesslog=true`, `--accesslog.format=json` et la ligne User-Agent suffisent : l'agent lit la sortie du conteneur.

**Commandes :** `infrafence-agent preflight [--json]` (vérification du serveur en lecture seule), `infrafence-agent status [--json]` (état local, voir ci-dessous), `infrafence-agent version` (version installée), `infrafence-agent check`, `infrafence-agent uninstall --clean`. Toutes les commandes : [Référence des commandes](https://infrafence.com/fr/documentation/reference-des-commandes).

**Quand le tableau de bord est injoignable** (depuis la 1.0.53), l'agent continue de protéger avec la dernière copie reçue, aussi ancienne soit-elle : bannissements, liste blanche, pays bloqués, mode surveillance, règles de pare-feu, réglages WAF, politique des bots, signatures de malwares et planification des analyses, flux de menaces, listes de bots, base de données des pays et règles YARA. Chacune est conservée sur disque (0600, remplacée de façon atomique), rechargée au démarrage sans réseau et remplacée seulement par une copie plus récente, jamais abandonnée à cause de son âge. Les événements sont mis en file et envoyés au retour du tableau de bord ; les bannissements faits entre-temps sont alors signalés. `sudo infrafence-agent status` affiche si le tableau de bord est joignable (ou depuis quand il ne l'est plus), la dernière synchronisation et le dernier heartbeat, les bannissements (propres et venant du tableau de bord), la liste blanche, les pays, la file d'événements et l'âge de chaque liste ; `--json` donne la même chose en JSON. Code de sortie : 0 tout va bien, 1 hors ligne ou dégradé (une liste périmée, la protection désactivée, l'agent arrêté), 2 aucun fichier d'état. L'agent l'écrit toutes les 30 secondes dans `/var/lib/infrafence/status.json` (OPNsense : `/var/db/infrafence/status.json`). Après 15 minutes sans le tableau de bord, il écrit un `WARNING` dans le journal, un rappel toutes les 6 heures au plus et, au rétablissement, une ligne avec la durée de la coupure et ce qui a été fait localement. Deux clés facultatives dans `/etc/infrafence/config.json` (OPNsense : `/usr/local/etc/infrafence/config.json`), lues au démarrage :

| Clé | Effet |
|---|---|
| `offline_alert_after_minutes` | Minutes sans le tableau de bord avant l'avertissement (15 par défaut, de 1 à 10080) |
| `offline_alert_command` | Chemin absolu d'un exécutable lancé à l'avertissement, à chaque rappel et au rétablissement : pas de shell, pas d'arguments, limite de 30 secondes. Il doit s'agir d'un fichier ordinaire appartenant à root et modifiable par personne d'autre, sinon il est refusé (et journalisé). Son environnement : `INFRAFENCE_EVENT` (`offline`, `offline_reminder`, `online`), `INFRAFENCE_AGENT_ID`, `INFRAFENCE_HOSTNAME`, `INFRAFENCE_OFFLINE_SINCE`, `INFRAFENCE_OFFLINE_SECONDS`, `INFRAFENCE_LOCAL_BANS`, `INFRAFENCE_EVENTS_QUEUED`, `INFRAFENCE_EVENTS_DROPPED` ; jamais le token de l'agent. Par défaut : aucun |

Détails : [docs/offline.md](docs/offline.md).

**Serveurs isolés (air-gapped)** (à partir de la 1.0.54 sous Linux, de la 1.0.55 sur les pare-feu OPNsense) : `install.sh --standalone --binary <fichier> [--policy <fichier>]` installe sans jeton ni réseau (mode surveillance tant qu'aucune politique n'est définie). Avec `"standalone": true` et une `policy` locale dans `config.json`, l'agent ne contacte jamais le tableau de bord, GitHub ni aucun fournisseur de listes ; les événements vont dans le journal et vers une `alert_command` facultative. Listes, signatures, règles YARA, base de pays et mises à jour de l'agent arrivent sous forme de bundles hors ligne signés Ed25519 : `sudo infrafence-agent bundle verify|import <fichier>.ifbundle` vérifie tout avant de modifier quoi que ce soit et refuse les retours en arrière. Sur les agents standalone, l'import des listes exige une licence hors ligne signée (`infrafence-agent license install|show`) ; sans elle, la protection et les mises à jour du binaire continuent. `infrafence-agent policy check` vérifie une politique. Sur OPNsense, `opnsense-install.sh --standalone --repo <copie du dépôt> [--policy <fichier>]` installe depuis une copie locale signée du dépôt de paquets, la politique s'applique dans les tables pf du pare-feu et les bundles transportent le paquet de l'agent (`bundle build --pkg`, le paquet de la release avec sa signature, vérifiée avant que pkg ne le lise), installé avec pkg et restauré si le nouvel agent ne démarre pas. Détails : [docs/airgapped.md](docs/airgapped.md).

**Maillage entre agents** (depuis la 1.0.54, désactivé par défaut) : les agents d'un même réseau partagent leurs bannissements directement, sans le tableau de bord, si bien qu'un attaquant banni sur un serveur l'est sur les autres en quelques secondes, y compris pendant une panne du tableau de bord ou sur un site isolé (air-gapped). Chaque agent indique ses pairs (`hôte:port`, pas de découverte automatique) et un fichier de clé partagée dans la section `mesh` de `/etc/infrafence/config.json` ; la clé se crée avec `sudo infrafence-agent mesh keygen --out /etc/infrafence/mesh.key` et se copie sur chaque pair (root, mode 0600). Les pairs communiquent sur le **port TCP 27946** (à n'ouvrir qu'entre eux ; l'agent ne l'ouvre jamais). Chaque message est authentifié par HMAC-SHA256, avec une fenêtre d'horloge de ±120 secondes et une protection contre le rejeu ; seules les adresses des pairs configurés peuvent se connecter. Un bannissement reçu d'un pair passe par les mêmes contrôles et le même chemin que ceux de l'agent (liste blanche, adresses privées et propres, celles du tableau de bord et des pairs, connexions SSH et clients récentes, les résolveurs DNS, serveurs NTP, passerelles et connexions sortantes du serveur, CDN, sorties VPN partagées, robots vérifiés, mode surveillance), avec des limites par pair et au total et 24 heures au plus, et il est signalé comme `mesh:<motif>`. `sudo infrafence-agent mesh status [--json]` affiche les pairs, le dernier contact et les compteurs envoyés/reçus/refusés. Le maillage est une fonction Enterprise : à partir de la version qui suit la 1.0.54, il ne démarre qu'avec une licence installée incluant `mesh` (`sudo infrafence-agent license install <fichier>`), et une licence expirée n'arrête jamais un maillage en marche, elle ne fait qu'avertir. Détails : [docs/mesh.md](docs/mesh.md).

**Panneaux d'hébergement (cPanel/WHM, Plesk, DirectAdmin) :** les plugins des panneaux exécutent `infrafence-agent panel <command> --json` en root et lisent un objet JSON sur stdout (`{"ok": true, ...}` ou `{"ok": false, "error": "<code>", "message": "..."}`, code de sortie 0 seulement si ok). Commandes : `status`, `bans [--limit N]`, `unban <ip>`, `allow <ip> [--note ...]`, `allowlist`, `disallow <ip>`, `findings [--limit N]`, `events [--limit N] [--since 24h]`, `coexistence`, `sites`, `scan <document root>`, `map [--hours 24|168]`, `score`, `ssh-logins [--limit N]`, `db-clients` ; celles qui modifient quelque chose exigent `--actor <utilisateur du panneau>` et sont remontées au tableau de bord comme événements de source `panel`. La commande parle à l'agent en cours d'exécution via `/run/infrafence/panel.sock` (root uniquement, mode 0600, aucun port réseau) ; sans agent en cours d'exécution, elle répond quand même, avec `"agent_running": false`. Les plugins sont inclus dans les offres Basic, Pro et AutoMode (agent 1.0.34 ou plus récent) : `status` répond toujours, avec `"entitled"` et `"entitlement"` (`ok`, `plan_required`, `unpaid`, `unknown`) ; toute autre commande ne répond que cette erreur, sans aucune donnée, quand l'organisation n'y a pas droit (une offre sans les plugins, la protection désactivée après 24 heures de refus, ou une offre pas encore connue). L'offre de la dernière synchronisation réussie est conservée entre les redémarrages : une panne du tableau de bord ne vide pas le plugin. `map` (les attaques contre ce serveur par pays et par catégorie) et `score` (son score de sécurité et sa tendance sur 30 jours) viennent du tableau de bord, demandent l'agent 1.0.33 ou plus récent et sont mis en cache par l'agent : au plus une requête toutes les 5 minutes pour la carte et toutes les 15 minutes pour le score, avec `"stale": true` quand le tableau de bord est injoignable. Tous les champs de chaque réponse : [docs/panel-json.md](docs/panel-json.md) (en anglais).

**Ouvert ou résolu :** chaque événement de problème que l'agent remonte (un port de base de données exposé, un fichier système modifié, un réglage PHP risqué, un malware...) porte `details.subject` (`port:tcp/3306`, `file:/etc/passwd`...). Depuis la 1.0.34, `panel events` et `panel findings` indiquent si chaque problème est encore `open` ou `resolved` (`subject`, `state`, `resolved_at`, `resolved_how`) : résolu dans le tableau de bord, ou corrigé par l'agent lui-même (un port fermé par son pare-feu, un correctif appliqué et vérifié, un fichier mis en quarantaine, un paquet mis à jour). Un port de base de données que le pare-feu de l'agent ferme n'est plus signalé comme exposé au redémarrage de l'agent. Détails : [docs/panel-json.md](docs/panel-json.md#problems-and-resolution) (en anglais).

**Qui atteint le serveur, détails des événements :** depuis la 1.0.41, `panel ssh-logins [--limit N]` liste les adresses avec une connexion SSH dans les 30 derniers jours (utilisateurs, première et dernière connexion, nombre, lues dans les journaux et/ou vues en direct, pays quand la base de pays de l'agent le connaît) et `panel db-clients` les clients habituels des ports de base de données, de cache et d'administration (vus sur 3 des 7 derniers jours ou plus, première et dernière fois) et les clients déclarés (les Additional MySQL Access Hosts de cPanel) ; pour chacun, il indique s'il est maintenant dans la liste d'autorisation de ce serveur (`allowed`). Chaque connexion SSH indique aussi si la protection des connexions protège l'adresse (`protected`) et, sinon, pourquoi (`not_protected` : seuls des utilisateurs de service SSH s'y sont connectés). Les deux répondent sur le serveur, à partir des listes que l'agent tient déjà, sans rien demander au tableau de bord. `panel events` donne aussi, pour chaque événement, les `details` que les plugins affichent : la boîte mail, le protocole, la méthode de connexion et les tentatives d'une attaque mail, la CVE, le type d'attaque, le jeu de règles et le site d'un blocage WAF, la base de données et les adresses d'une base exposée (`bind_address`). Détails : [docs/panel-json.md](docs/panel-json.md#ssh-logins) (en anglais).

**Version du plugin :** le plugin du panneau se met à jour depuis le tableau de bord (Plugins de panneaux), pas avec l'agent. Depuis la 1.0.35, l'agent lit la version du plugin WHM installé (en lecture seule : `/usr/local/share/infrafence-whm/VERSION`, sinon le paquet `infrafence-whm` ; au démarrage, au plus une fois par heure et de nouveau dès que le fichier VERSION change) et l'envoie avec le heartbeat (`panel_plugin`). `panel status` l'affiche dans `plugin_installed`, à côté de `plugin_latest`, la dernière version que le tableau de bord envoie à la synchronisation, pour que le plugin puisse signaler une mise à jour disponible. Depuis la 1.0.50, il fait de même pour le plugin DirectAdmin (`/usr/local/directadmin/plugins/infrafence/VERSION`, sans paquet) et, depuis la 1.0.58, pour l'extension Plesk (`/usr/local/psa/admin/plib/modules/infrafence/VERSION`). Détails : [docs/panel-json.md](docs/panel-json.md#status).

---

## Pas encore disponible

Liste honnête de ce qui n'existe pas encore :

- **Motifs de détection SSH par serveur** depuis le tableau de bord

Nous y travaillons ; le [changelog](CHANGELOG.md) indique quand ils arrivent.

---

## Architecture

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

L'agent est un binaire Go statique unique (~9 Mo, sans dépendances), exécuté comme service systemd (ou upstart/sysvinit) ou comme conteneur Docker. Sur le serveur de démonstration, il utilise environ 25 Mo de mémoire et moins de 1 % de CPU.

---

## Sécurité et confiance

| | Détail |
|---|---|
| **Code consultable** | L'agent est sous licence BSL 1.1 : gratuit en production sur vos serveurs et ceux de vos clients, entièrement transparent, et vous pouvez relire chaque ligne avant de l'installer. |
| **Ce qu'il lit** | Les logs système et du serveur web, les fichiers des sites pour l'analyse de malwares (y compris `.env` et fichiers de configuration), les articles et utilisateurs WordPress pour l'analyse WordPress, ainsi que le trafic DNS et les connexions réseau du serveur. |
| **Ce qu'il envoie** | Uniquement des événements de sécurité : IP de l'attaquant, type, heure et les détails nécessaires pour les comprendre — pour une attaque web, la ligne de log qui l'a déclenchée ; pour un malware, le chemin du fichier et le texte trouvé. Les logs et fichiers complets ne quittent jamais votre serveur. Aucune télémétrie, aucun partage avec des tiers. |
| **Pare-feu** | Ses propres chaînes `INFRAFENCE` ; vos règles existantes ne sont jamais modifiées. |
| **Binaires signés** | Chaque version est compilée par GitHub Actions avec des signatures [Cosign](https://github.com/sigstore/cosign) et une [attestation de provenance](https://github.com/infrafence/infrafence-agent/attestations). |
| **Désinstallation propre** | `install.sh --uninstall` supprime l'agent et tout ce qu'il a ajouté. |
| **FIPS 140-3** | L'agent utilise un module cryptographique validé FIPS 140-3 (le Go Cryptographic Module v1.26.0, certificat CMVP n° 5581) ; le mode FIPS est facultatif. Voir ci-dessous. |

Détails dans [SECURITY.md](SECURITY.md).

### FIPS 140-3

Les builds de release (Linux amd64 et arm64, les builds et l'image Kubernetes, et la build FreeBSD/OPNsense) sont compilées avec le **Go Cryptographic Module v1.26.0** figé (snapshot `v1.26.0-cd900eea`, Go 1.27.5 ou ultérieur), certificat NIST CMVP [n° 5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) : l'agent utilise un module cryptographique validé FIPS 140-3. Le mode FIPS est **désactivé par défaut**, l'agent se comporte donc comme avant ; pour l'activer :

| Installation | Option |
|---|---|
| Linux (`install.sh`) | `--fips` (un drop-in systemd, `infrafence-agent.service.d/fips.conf`, avec `GODEBUG=fips140=on` ; conservé lors des réexécutions et des mises à jour de l'agent ; `--no-fips` le supprime) |
| Docker / Compose / Swarm | `-e INFRAFENCE_FIPS=true` |
| Helm | `--set fips.enabled=true` |
| OPNsense | `infrafence_fips="YES"` dans `/usr/local/etc/rc.conf.d/infrafence`, puis redémarrez le service |

En mode FIPS, TLS n'utilise que des versions, suites de chiffrement, échanges de clés et certificats approuvés FIPS (TLS 1.2 et 1.3 avec AES-GCM, courbes NIST et hybrides ML-KEM), et la cryptographie de l'agent exécute les autotests du module et utilise des algorithmes approuvés. Au démarrage, l'agent journalise le mode et la version du module (`[fips] FIPS 140-3 mode on; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)`). La validation porte sur le module cryptographique, pas sur l'agent ni sur InfraFence en tant que produit. Plus de détails dans [docs/fips.md](docs/fips.md).

---

## Contribuer

Les contributions sont les bienvenues. [Ouvrez un ticket](https://github.com/infrafence/infrafence-agent/issues) avant les changements importants.

```bash
go build -o infrafence-agent ./cmd/infrafence-agent
go test ./...
bash scripts/firewall-integration.sh   # real firewall tests in Docker
```

## Licence

L'agent est source-available sous [Business Source License 1.1](LICENSE) (concédant : ComCart S.r.l.). L'usage en production avec le tableau de bord InfraFence est gratuit sur n'importe quel nombre de serveurs, y compris ceux de vos clients, tant que vous ne l'utilisez pas pour créer un produit concurrent. À partir de la version 1.0.56, les fonctions Enterprise (mode autonome/hors ligne ou air-gapped, paquets hors ligne, maillage entre agents et gestion par un tableau de bord sur site) nécessitent, en production, une licence commerciale délivrée par ComCart S.r.l. dans le cadre d'un contrat avec vous ; il est interdit de supprimer ou de contourner la vérification de licence pour les utiliser. L'évaluation, les tests et le développement restent gratuits. Quatre ans après chaque version, celle-ci devient disponible sous licence Apache 2.0.

<p align="center">
  <a href="https://infrafence.com">infrafence.com</a>
</p>
