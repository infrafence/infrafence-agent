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

<h3 align="center">Detén el ataque. Corrige lo que lo dejó entrar.</h3>

<p align="center">
  InfraFence bloquea los ataques a tus servidores Linux en el momento, de entrada y de salida. Después refuerza la configuración, aplica los parches y comprueba el resultado, y deshace cualquier corrección que rompa algo.<br>
  Fuerza bruta SSH, ataques web, bots, malware, amenazas DNS y de salida, integridad de archivos, Docker — con valores por defecto seguros, gestionado desde un único panel.
</p>

<p align="center">
  <a href="https://github.com/infrafence/infrafence-agent/releases"><img src="https://img.shields.io/github/v/release/infrafence/infrafence-agent?label=version&color=brightgreen" alt="Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSL%201.1-blue.svg" alt="License: BSL 1.1"></a>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white" alt="Go"></a>
  <a href="https://github.com/infrafence/infrafence-agent"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20OPNsense-orange?logo=linux&logoColor=white" alt="Platform"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/infrafence/infrafence-agent"><img src="https://api.securityscorecards.dev/projects/github.com/infrafence/infrafence-agent/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="https://infrafence.com/es/">Sitio web</a> ·
  <a href="https://infrafence.com/es/pricing">Precios</a> ·
  <a href="https://infrafence.com/es/documentacion">Documentación</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://github.com/infrafence/infrafence-agent/issues">Incidencias</a>
</p>

---

## Por qué InfraFence

- **Ve lo que sale del servidor.** Informa de las conexiones de salida hacia IP maliciosas conocidas y lee cada consulta DNS a nivel de paquete, ligada al programa que la hizo: los túneles DNS y los dominios aleatorios (DGA) llegan con el nombre del proceso y su pid.
- **Sabe quién estaba conectado.** Cada sesión SSH recibe una puntuación de riesgo de 0 a 100, que sube si el WAF, la integridad de archivos, el malware, un escaneo de puertos, el tráfico de salida o el DNS saltan mientras está abierta.
- **Correcciones que no tumban producción.** Tras cada cambio (cerrar un puerto, bloquear tráfico de salida, una corrección de hardening, un parche virtual) comprueba SSH y los sitios monitorizados, y deshace el cambio si dejan de responder.
- **Una IA que actúa solo dentro de límites fijos.** AutoMode elige de un catálogo fijo de acciones, nunca ejecuta comandos propios y nunca bloquea tus propias direcciones ni tus accesos SSH. Las acciones que no son automáticas (por ejemplo cerrar un puerto de MySQL o PostgreSQL que no está bajo ataque, algunas correcciones de PHP, un parche virtual fuera de la regla automática) esperan la aprobación en el panel, y solo puede decidirlas un propietario o administrador que haya iniciado sesión con la autenticación en dos pasos. [Qué necesita tu aprobación](https://infrafence.com/es/documentacion/automode#what-needs-your-approval)

Starter es gratis para un servidor, planes de pago desde 8,90 € por servidor al mes: [ver precios](https://infrafence.com/es/pricing).

## Inicio rápido

Crea un token de instalación en el panel (Servidores → Añadir servidor) y después, en el servidor, como root:

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

¿Quieres ver antes lo que haría? Añade `--dry-run` (no hace falta token): descarga el agente, revisa el servidor en solo lectura, muestra el plan y no cambia nada.

¿Un firewall OPNsense? Consulta [Firewalls OPNsense](#firewalls-opnsense).

> **[Consigue tu token en infrafence.com](https://infrafence.com/add-server)** — el plan Starter es gratuito e incluye 1 servidor con protección completa.

## Auditoría de seguridad gratuita

Sin cuenta. En el servidor, como root:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh
```

Descarga el agente, verifica su checksum y la firma de la release (con `openssl`, como `install.sh`: sin `openssl` se detiene antes de descargar nada), ejecuta una auditoría puntual de solo lectura (como máximo un minuto, con baja prioridad) y borra el binario. No instala nada ni cambia nada: ningún servicio, ninguna regla de firewall, ningún paquete, ningún archivo de configuración.

- **Qué lee:** la configuración de SSH, los puertos en escucha (bases de datos, Redis, API de Docker… abiertos a internet), las actualizaciones pendientes según la caché del gestor de paquetes, el firewall y la protección contra fuerza bruta presentes, las cuentas con UID 0 o sin contraseña, los archivos del sistema escribibles por todos, los ajustes de PHP arriesgados, y los inicios de sesión SSH fallidos y los ataques web de las últimas 24 horas en los logs.
- **Qué envía:** ids de comprobaciones y datos breves (por ejemplo `ssh.password_auth: yes`), recuentos y las direcciones que atacaron el servidor. Las direcciones atacantes son las de los logs del servidor: si hubo inicios de sesión fallidos o peticiones sospechosas desde tu propia oficina, o a través de una CDN o un proxy delante del servidor, esa dirección puede aparecer en la lista (el dashboard descarta la dirección desde la que se envía el informe). Nunca el nombre del host, las direcciones del servidor, nombres de usuario distintos de root, contenidos de archivos ni secretos. Cada campo se muestra antes del envío y, en una terminal, espera 5 segundos antes de enviar (Ctrl+C cancela, no se envía nada); recibes un enlace privado al resultado, válido 7 días.
- **No enviar nada:** añade `--no-upload` y el informe solo se muestra en el terminal:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh -s -- --no-upload
```

---

## Qué detecta

### SSH y fuerza bruta
15 patrones de detección en el log de SSH: contraseñas incorrectas, usuarios inexistentes, fallos de PAM, escaneos previos a la autenticación, incompatibilidades de protocolo, intercambios de claves interrumpidos. Los atacantes se banean en el firewall durante periodos crecientes — 24 horas, 7 días, 30 días y luego permanente — o durante el tiempo que elijas en el panel. Una dirección que comparten muchas personas a la vez (una salida de Cloudflare WARP, `104.28.0.0/16`) se banea igualmente si ataca, pero un baneo automático dura 1 hora, luego 3 y como máximo 6: minutos después la misma dirección es de un visitante real.

### Web Application Firewall
Lee los logs de acceso de tus servidores web y puntúa cada IP visitante:

| Tipo de ataque | Puntuación | Modo |
|---|:---:|---|
| RCE / Web shell / Shellshock | +50 | Por puntuación |
| UA de escáner (sqlmap, nikto, nmap, nuclei…) | +50 | Por puntuación |
| SQL injection / SSRF / Exploits web | +40 | Por puntuación |
| Trampa honeypot (rutas señuelo definidas como reglas propias) | +40 | Por puntuación |
| Path traversal / Header injection | +30 | Por puntuación |
| Fuerza bruta WordPress | +30 | Umbral (10 peticiones / 2 min) |
| Fuerza bruta en el login de Medusa (`/auth/user/emailpass`, `/auth/customer/emailpass`) | +30 | Umbral (10 fallidos / 2 min) |
| XSS / Búsqueda de `.env` / XMLRPC | +25 | Por puntuación |
| Búsqueda de archivos de configuración | +20 | Por puntuación |
| Ráfaga de 404 | +15 | Umbral (15 peticiones / 5 min) |
| Flood HTTP (`http_flood`) | — | Ban directo (600 peticiones / 1 min desde una dirección, todos los sitios juntos) |

El **flood HTTP** no usa la puntuación: una dirección que envía 600 o más peticiones en un minuto (10 por segundo; los archivos estáticos no cuentan), en todos los logs de acceso juntos (cada vhost, los domlogs de cPanel incluidos los HTTPS, nginx, Apache, LiteSpeed), se banea de inmediato durante 30 minutos, 6 horas si vuelve a hacerlo en las 24 horas siguientes al ban anterior, luego 24 horas. El umbral (peticiones por minuto, de 120 a 10.000) y el modo (apagado, solo detección) se ajustan en el panel; en Aprendizaje solo se notifica. Nunca se banean: direcciones en la lista blanca, privadas y CGNAT, las del propio servidor, los rastreadores de buscadores verificados (DNS inverso confirmado) y los nodos CDN (Cloudflare, Fastly, Akamai, Sucuri, Imperva, CloudFront, QUIC.cloud): un flood desde un nodo CDN se notifica una vez, porque el sitio registra la CDN en lugar del visitante (activa `mod_remoteip` o `real_ip`).

La puntuación baja 5 puntos por minuto. Niveles de acción: **observar** (30) → **frenar** (60) → **bloquear** (80) → **ban en el firewall** (100). En el panel ves cada regla integrada, cambias pesos, umbrales y modo por tipo, desactivas patrones concretos y añades reglas propias (URL, User-Agent o Referer, texto o regex). Cada release publica el catálogo de reglas integradas como `waf-catalog.json`.

### Gestión de bots
Unos 1.500 bots conocidos, a partir de listas públicas actualizadas a diario ([crawler-user-agents](https://github.com/monperrus/crawler-user-agents), [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt), ambas MIT) — buscadores, crawlers de IA, asistentes de IA, herramientas SEO, escáneres, monitorización, vistas previas de enlaces y más. Los bots falsos de buscadores se desenmascaran mediante DNS inverso con confirmación directa: una petición que dice ser Googlebot o Bingbot pero no viene de Google o Bing recibe puntuación como cualquier otra petición maliciosa y se banea si continúa, mientras que los crawlers reales de Google, Bing, Yahoo, DuckDuckGo y Apple nunca se banean por una regla de bloqueo de bots. Para cada categoría, o bot concreto, elige en el panel: **permitir**, **solo registrar** o **bloquear**. Los **crawlers de IA** (los que copian sitios para entrenar modelos o crear un índice) y los **asistentes de IA** (Claude, ChatGPT, Codex, Cursor y las demás herramientas que usan las propias personas, desde el navegador, la línea de comandos o un conector) son dos categorías distintas: bloquear los primeros no afecta a los segundos.

Un bot bloqueado se rechaza, pero su dirección no se banea: nginx o Apache rechazan sus peticiones si permites cambios en el servidor web; si no, la dirección queda fuera de los puertos 80 y 443 de ese servidor durante una hora, mientras que el correo, SSH, FTP y el panel de control siguen abiertos para ella. Una petición que el servidor web registró con un usuario autenticado nunca es motivo de bloqueo, y el nombre de un bot solo cuenta como palabra completa.

### Escáner de malware
- **Escaneo por firmas** — 28 patrones integrados para web shells, backdoors, mineros de criptomonedas y kits de phishing
- **Motor YARA** — reglas de la comunidad para amenazas web de [YARA Forge](https://github.com/YARAHQ/yara-forge), actualizadas a diario, solo de fuentes cuya licencia permite el uso comercial (signature-base, ReversingLabs). Requiere la herramienta `yara` (4.0 o posterior), instalable con un clic desde el panel
- **Cada detección** explica por qué se marcó, la gravedad y el SHA-256 del archivo, con enlaces para comprobarlo en bases de datos públicas de malware
- **Reconocimiento de frameworks** — WordPress, Laravel, Django, Symfony, CakePHP, CodeIgniter, Node/Express, Rails, Joomla, Drupal
- **Comprobaciones de seguridad de frameworks** — `.env` expuesto, modo DEBUG, APP_KEY, permisos demasiado abiertos, Telescope, wp-config
- **Heurísticas** — entropía de Shannon, anomalías de fecha en carpetas de subida
- **Con límites, sin puntos ciegos** — en las carpetas de caché, build, logs y control de versiones (`cache`, `storage`, `dist`, `.git`...) solo se leen los archivos que PHP ejecuta; en `vendor` y `node_modules` instalados por Composer o npm, solo los archivos PHP modificados después de la instalación, y todos los archivos PHP cuando no hay registro de la instalación o tiene menos de 2 días (como mucho 2.000 archivos por sitio y escaneo; el siguiente escaneo continúa desde ahí). Los archivos de más de 2 MiB se comprueban por su primer y su último MiB; los archivos PHP se leen enteros hasta 4 MiB, y uno más grande se comprueba por sus primeros y últimos 2 MiB y se reporta como `LARGE_PHP_FILE` (gravedad baja). Los plugins de seguridad (Wordfence, Sucuri...) quedan solo para la búsqueda por hash y las heurísticas en su propia carpeta, `wp-content/plugins/<name>` o un `components/<name>` de Joomla
- **Integridad del sistema** — binarios del sistema modificados (`dpkg -V` / `rpm -Va`), indicadores de rootkit
- **Escaneo de credenciales** — archivos `.env` expuestos, permisos de claves SSH, `.git` en la carpeta web, credenciales de la nube
- **Escaneo de la base de datos de WordPress** — scripts inyectados en entradas y opciones, administradores no autorizados
- **Detección de procesos** — mineros en ejecución, reverse shells, scripts sospechosos desde `/tmp`
- **Cuarentena e ignorar** — con un clic mueves un archivo malicioso a `/var/lib/infrafence/quarantine/` (restaurable) o marcas un falso positivo, que los siguientes escaneos omiten
- **Escaneos programados** cada 3, 6, 12 o 24 horas, además de "Escanear ahora" desde el panel
- **Comprobación en tiempo real** — revisa cada 30 segundos las carpetas de subida en busca de nuevos archivos PHP
- **La raíz de documentos de cada sitio** — cPanel, HestiaCP/VestaCP, Plesk (`httpdocs`, subdominios, dominios adicionales) y cada host virtual activo en la configuración de Apache (siguiendo `Include`/`IncludeOptional`, también `/etc/apache2/conf/httpd.conf` de cPanel), nginx y OpenLiteSpeed/LiteSpeed, solo lectura y con límites
- **Rutas y exclusiones por servidor** — carpetas adicionales y carpetas o patrones que nunca se escanean, desde el panel; cada escaneo tiene su id, un límite de tiempo (6 horas por defecto, luego termina como `timed_out` con las carpetas hechas) e informa cada 10 minutos
- **Menos falsos positivos** — checksums de WordPress solo para los archivos del núcleo (no `wp-content/`); los archivos de fuentes para PDF (TCPDF/FPDF) y los `index.php` vacíos no se informan como PHP en las subidas, pero las firmas y YARA los siguen leyendo
- **Versiones de PHP que sirven los sitios** — el inventario de software lista cada pool PHP-FPM, mod_php y CGI con los sitios asociados, además de la versión de línea de comandos

### WAF en línea ModSecurity (opcional)
- Solo si permites cambios en el servidor web en los ajustes del panel — desactivado por defecto
- Nunca en servidores cuya configuración gestiona un panel de hosting o una herramienta de gestión de configuración
- Para Apache con mod_security2: 13 reglas (SQL injection, XSS, RCE, SSRF, path traversal, Shellshock, Log4Shell, Spring4Shell, bloqueo de escáneres), bloqueo en la primera petición
- Seguro: si la prueba de configuración de Apache falla, el cambio se deshace
- Un bloqueo de un parche virtual, o de una regla con la etiqueta de una CVE, se informa con esa CVE (`cve`, y `cves` si hay varias), para que el panel sepa qué vulnerabilidades se están atacando
- También se lee un audit log de ModSecurity existente: las coincidencias de OWASP CRS y Comodo WAF (cPanel) se notifican por tipo de ataque (SQL injection, XSS, RCE, path traversal...); una regla de Comodo cuyo mensaje no nombra un ataque conocido queda como `unknown`. Solo cuentan como bloqueos las solicitudes que ModSecurity detuvo: un ataque que solo registró se notifica como `info`, y una regla que solo rastrea el tráfico no se notifica

### Amenazas de salida y DNS
- **Conexiones de salida** hacia IPs de listas públicas de threat intelligence, que cada servidor descarga una vez al día (redes conocidas como secuestradas, la lista de hosts comprometidos de Emerging Threats)
- **Inspección DNS** — cada consulta y respuesta DNS se lee a nivel de paquete (UDP 53, solo lectura, con un filtro que se ejecuta en el kernel) y se vincula al programa que la hizo: consultas a servidores DNS inesperados o maliciosos, dominios que apuntan a IPs maliciosas conocidas, túneles DNS y malware que genera dominios aleatorios (DGA)
- El servicio DNS del propio servidor y las consultas de antivirus y antispam se reconocen y no se marcan
- El bloqueo de entrada de las redes listadas está desactivado por defecto y se activa desde el panel (requiere `ipset`)

### Integridad de archivos y persistencia
Hashes SHA-256 de referencia, con alerta ante cualquier cambio:
- Archivos centrales del sistema — `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` (+ `sudoers.d/*`), `/etc/ssh/sshd_config`, `/etc/hosts`, `/etc/resolv.conf`
- Tareas programadas — `/etc/crontab`, `/etc/cron.d/*`, crontabs de cada usuario
- Persistencia SSH — `authorized_keys` de root y de cada usuario en `/home/*`
- `/etc/ld.so.preload` y unidades systemd (`/etc/systemd/system/*.service`, `*.timer`)

### Riesgo de las sesiones SSH
Sigue cada sesión SSH de principio a fin — método de autenticación, reputación de la IP de origen, hora de acceso, comandos privilegiados (`sudo`, `useradd`, `passwd`, `crontab`, `su`) — y le asigna una puntuación de 0 a 100 al cerrarse. **Correlación Sigma**: si otro detector (WAF, integridad, malware, escaneo de puertos, salida, DNS) salta mientras una sesión está abierta, el riesgo de esa sesión sube. **Automatizaciones recurrentes**: la misma clave desde la misma dirección a intervalos regulares (un panel de despliegue como Coolify que entra como root cada pocos minutos, una tarea de copia de seguridad) se reconoce; sus sesiones se siguen registrando, puntuadas solo por sus comandos (factor `recurring_automation`, gravedad info). Una clave nueva o una dirección nueva mantienen la puntuación normal.

### Y más
- **Escaneos de puertos** — se ve cada intento de conexión entrante (TCP SYN, filtro de solo lectura en el kernel): 15 o más puertos desde una dirección en 10 minutos, o 30 o más desde 3 o más direcciones de una misma red, es un escaneo de puertos. Solo cuentan los puertos a los que nada respondió: nunca los servicios abiertos, ni las conexiones de datos de un cliente FTP en modo pasivo (FileZilla) al rango pasivo de Pure-FTPd, ProFTPD o vsftpd, leído de su configuración (cPanel incluido); el mismo cliente probando otros puertos se sigue reportando. El bloqueo de los escáneres de puertos está desactivado por defecto; cuando está activado, solo se banea una dirección que además completó conexiones a 3 o más puertos abiertos del servidor (una sonda a un puerto cerrado es un único paquete, y su dirección de origen puede falsificarse). Las demás se reportan con `unauthenticated_source: true`, y con `not_banned: unverified_source` cuando el bloqueo está activado; `handshake_ports` en el evento indica a cuántos puertos abiertos completó una conexión la dirección
- **Correo, bases de datos y FTP** — detección de fuerza bruta para Postfix, Exim (`exim_mainlog` de cPanel, `exim4/mainlog` de Debian), Dovecot, Roundcube, MySQL, PostgreSQL, MongoDB, Pure-FTPd, ProFTPD y vsftpd. Los eventos de correo indican lo que dice la línea de log: el buzón atacado, el protocolo (SMTP, submission, IMAP, POP3, ManageSieve, Roundcube), el método de login, los intentos desde la dirección y, en las pruebas de relay, el destinatario y su dominio. Un login de correo fallido es un `warning`; a partir del quinto fallo desde la misma dirección en 5 minutos, el evento es `critical` y la dirección se banea. Sin un log de correo de syslog (`/var/log/mail.log`, `/var/log/maillog`), como en Debian 12+ y Fedora sin rsyslog, Postfix y Dovecot se leen del journal de systemd. En todos los servidores, con o sin panel de hosting, los baneos de bases de datos cuentan solo los logins fallidos: una conexión cortada (MySQL `Aborted connection`, PostgreSQL `could not receive data from client`) se reporta como mucho una vez cada 5 minutos por dirección, nunca se banea. Nunca se banean por logins fallidos en la base de datos, tampoco por su país: desde el primer minuto, los clientes que la propia base de datos autoriza (las direcciones y rangos de los hosts de las cuentas de MySQL/MariaDB, incluidas las bloqueadas o caducadas, y de `pg_hba.conf`), en cPanel/WHM los Additional MySQL Access Hosts, y la lista blanca; después de 3 de los últimos 7 días, los clientes habituales que mantienen una conexión abierta 2 minutos o más (un pool de conexiones, una réplica; puertos publicados por Docker incluidos). Todos los demás, como una aplicación autorizada solo por un grant `%`, necesitan la lista blanca. Una aplicación con la contraseña equivocada se reporta como `not_banned`
- **Bases de datos expuestas** — MySQL/MariaDB, PostgreSQL, Redis y MongoDB escuchando en todas las direcciones (`0.0.0.0`, `[::]`) o en una dirección pública, leídos de la tabla de sockets del kernel al arrancar y cada 10 minutos; el evento indica la dirección y se vuelve a enviar solo cuando cambia
- **Compatible con Docker** — encuentra los logs de los contenedores web y protege los puertos publicados (`DOCKER-USER`)
- **Bloqueo por país** desde el panel (requiere `ipset`). El agente descarga la base de datos de países desde tu panel ([DB-IP](https://db-ip.com) IP to Country Lite, CC BY 4.0) solo mientras haya un país bloqueado, como máximo una vez al día. La lista de permitidos, las direcciones del propio servidor y las sesiones SSH con acceso iniciado cuando se bloquea un país nunca se bloquean (una conexión que todavía intenta iniciar sesión, como un ataque de fuerza bruta, no cuenta). [Bloqueo por país](https://infrafence.com/es/documentacion/bloqueo-por-pais)
- **Paneles de hosting reconocidos** (24, p. ej. cPanel/WHM, Plesk, DirectAdmin, CyberPanel, HestiaCP, Coolify, Easypanel) y **LiteSpeed / OpenLiteSpeed** — InfraFence nunca modifica una configuración gestionada por un panel o por LiteSpeed
- **Modo monitor** — lo detecta todo, no bloquea nada: los baneos automáticos ya activos se suspenden y vuelven con la Protección si no han caducado; los que añadiste tú siguen activos
- **Métricas del sistema** — CPU, memoria, disco y red

---

## Más allá de la detección

Lo que InfraFence añade a los detectores anteriores, cada uno con su página en la [documentación](https://infrafence.com/es/documentacion):

- **Hardening, vulnerabilidades y puntuación de seguridad** — unos 40 controles de hardening, con corrección en un clic para los seguros; las vulnerabilidades conocidas (CVE) de los paquetes instalados por riesgo real: primero las ya explotadas por atacantes (CISA KEV), luego por probabilidad de explotación (EPSS); una puntuación de seguridad de 0 a 100. Los controles SSH leen la configuración que sshd usa de verdad (`sshd -T`, o los archivos en el orden de sshd) e indican el archivo y la línea que fijan cada valor: un archivo en `sshd_config.d`, como `50-cloud-init.conf` de cloud-init, prevalece sobre `sshd_config`. Las correcciones SSH nunca modifican `sshd_config`: van en un archivo que se lee primero y se deshacen si sshd sigue usando otro valor. [Hardening y vulnerabilidades](https://infrafence.com/es/documentacion/hardening-y-vulnerabilidades)
- **Hardening de PHP** — encuentra los ajustes de PHP arriesgados en cada runtime y pool, y corrige los seguros. Las correcciones van en un archivo propio de InfraFence (`zz-infrafence-hardening.ini`), se comprueban y se deshacen si un sitio deja de responder; `cgi.fix_pathinfo` y `disable_functions` necesitan aprobación. El agente también vigila la configuración de PHP y avisa de un valor arriesgado en cuanto aparece. Es hardening y vigilancia de la configuración: no se carga nada en PHP, y no es una protección que se ejecute dentro de tus aplicaciones. [Hardening de PHP](https://infrafence.com/es/documentacion/hardening-y-vulnerabilidades#php-hardening)
- **Cierra puertos expuestos, bloquea destinos peligrosos** (Pro · AutoMode) — cada cambio se comprueba y se deshace si rompe algo. El tráfico de salida nunca se bloquea hacia una dirección con una sesión SSH iniciada; una conexión SSH que no ha iniciado sesión no protege a nadie. Un destino con el que el servidor habla con regularidad (en 3 de los últimos 7 días, como la API de un cliente) nunca se bloquea automáticamente cuando aparece en una lista de amenazas: el bloqueo espera tu aprobación. Un puerto de base de datos o de administración nunca se cierra mientras uno de sus clientes habituales no esté en tu whitelist: una dirección conectada en 3 de los últimos 7 días (el agente mira las conexiones establecidas una vez por minuto, solo lectura) o, en cPanel/WHM, un Additional MySQL Access Host, que cuenta desde el primer minuto. El aprendizaje lleva unos días: en un servidor nuevo, pon en la whitelist tus servidores de aplicaciones y de copias de seguridad y empieza en modo monitor. [Puertos y bloqueo saliente](https://infrafence.com/es/documentacion/puertos-y-bloqueo-saliente)
- **Parches virtuales para vulnerabilidades explotadas** (Pro · AutoMode) — una regla de ModSecurity específica protege el software vulnerable hasta que instales la actualización; Apache con ModSecurity. Cubre Magento y Adobe Commerce (CosmicSting, CVE-2024-34102; SessionReaper, CVE-2025-54236), y las instalaciones de Magento encontradas en las raíces web aparecen con su versión en el inventario de software, para que el panel compruebe también sus vulnerabilidades. [Parches virtuales](https://infrafence.com/es/documentacion/parches-virtuales)
- **Modo de emergencia** — un botón rojo: durante 24 horas InfraFence responde al ataque por sí solo, con el mismo catálogo seguro y los mismos límites que AutoMode (desde Basic). [Modo de emergencia](https://infrafence.com/es/documentacion/modo-de-emergencia)
- **Alertas** por correo, Slack, Discord, Telegram o webhook, y un resumen semanal por correo. [Alertas](https://infrafence.com/es/documentacion/alertas)
- **Análisis con IA** — un análisis instantáneo de cada incidente en todos los planes, calculado en el panel; un análisis con IA y correcciones seguras en un clic desde Pro. [Eventos y actividad](https://infrafence.com/es/documentacion/eventos-y-actividad)
- **Red InfraFence y mapa de ataques** — compartir es opcional: se señalan las direcciones que atacan a varios clientes, y las cifras de la red solo aparecen donde han contribuido 3 o más organizaciones. [La red InfraFence](https://infrafence.com/es/documentacion/red-infrafence) · [Mapa de ataques](https://infrafence.com/es/documentacion/mapa-de-ataques)
- **Distintivo de monitorización** — el distintivo «Monitorizado por InfraFence» enlaza a una página de transparencia pública con la hora de la última comprobación, los ataques bloqueados en los últimos 30 días y las protecciones activas. Para demostrar que el dominio lo sirve tu servidor, el agente coloca un archivo de verificación, `/.well-known/infrafence-verification.txt`, en la raíz de documentos del sitio, y lo elimina cuando se desactiva el distintivo. Un sitio en un contenedor detrás de un proxy inverso (Coolify, Traefik, Caddy) no tiene raíz de documentos en el host: el agente no escribe nada allí y el panel verifica el dominio con un registro DNS TXT, `_infrafence.<dominio>`. No es un certificado. [Distintivo de monitorización](https://infrafence.com/es/features#trust-badge) · [Ver un ejemplo de página de transparencia](https://infrafence.com/es/trust/demo)
- **Protección aunque el panel no esté disponible** — los baneos, la lista blanca y los bloqueos por país siguen vigentes, los nuevos ataques se siguen baneando y los eventos esperan en una cola. Los eventos de ataque pueden ocupar como mucho cuatro quintos de ella y se descartan primero, así que una avalancha nunca desplaza los eventos de malware, cuarentena, actualización o del agente; cuando su parte está llena, los de un mismo tipo y dirección dentro de un minuto se fusionan en uno con `aggregated_count` y `aggregated_since`. Desde la 1.0.53, tras 30 segundos sin el panel los eventos pasan a un journal en disco (`/var/lib/infrafence/event-journal`, solo root), así que una caída de días o semanas, o un reinicio entretanto, no pierde ninguno; cuando el panel vuelve se envían en su orden original, de 100 en 100, mientras los nuevos eventos urgentes pasan primero. El journal ocupa como mucho 256 MB y nunca más del 5% del espacio libre de su disco; cuando está lleno, los eventos de ataque se fusionan y después se descartan los más antiguos, nunca los eventos de malware, cuarentena, actualización o del agente, y un evento de aviso indica lo que se descartó y fusionó. [Cuando el panel no está disponible](https://infrafence.com/es/documentacion/panel-no-disponible)
- **Junto a CSF y otras herramientas** — InfraFence se limita a sus propias cadenas y nunca modifica los archivos de CSF ni las reglas de otras herramientas; después de `csf -r` vuelve a poner sus propias reglas en cuestión de segundos. [Coexistencia con otras herramientas de seguridad](https://infrafence.com/es/documentacion/coexistencia) Junto a Imunify360, que recrea sus reglas cada minuto y pone sus propias cadenas primero, InfraFence vuelve a poner su salto delante en cuestión de segundos (previsto: se registra una vez por hora, nunca es una alerta) y además descarta sus bloqueos en la tabla raw, antes de las cadenas de Imunify360, así siguen vigentes mientras tanto. Un ruleset guardado mientras el agente está activo (`netfilter-persistent save`, `service iptables save`, HestiaCP) se restaura al arrancar: `infrafence-ipsets.service` crea los ipsets del agente, vacíos, antes de la restauración.
- **Plugin para cPanel & WHM** (disponible) **, plugin para DirectAdmin** (disponible) **y extensión para Plesk** (disponible), incluidos en los planes Basic, Pro y AutoMode y en la prueba gratuita — estado de la protección, baneos, hallazgos, eventos y escaneos por sitio dentro del panel de hosting. [cPanel & WHM](https://infrafence.com/es/integraciones/cpanel-whm) · [Paneles de hosting](https://infrafence.com/es/documentacion/paneles-de-hosting) · [Plugin WHM](https://infrafence.com/es/documentacion/plugin-whm)

---

## Seguro en servidores de producción

- **Revisa antes de cambiar** — `infrafence-agent preflight` es una revisión del servidor en solo lectura (firewall y otras herramientas de seguridad, servidores web, paneles de hosting, gestión de configuración, operaciones de paquetes, recursos). El instalador la ejecuta antes de cambiar nada; el agente, al arrancar y cada día.
- **Tu acceso SSH se conoce desde el primer minuto** — al arrancar y una vez al día el agente lee, solo en lectura y con límites fijos, los inicios de sesión SSH correctos de los últimos 30 días de los registros de autenticación (también los rotados y comprimidos), del journal del servicio SSH y de `wtmp`. Esas direcciones, y cada inicio de sesión visto después, nunca las bloquea el agente (fuerza bruta, escaneo de puertos, país, listas de amenazas, bloqueos del panel o de la red InfraFence) y aparecen en el panel. Un inicio de sesión más antiguo de lo que guardan los registros es desconocido: la garantía sigue siendo la lista blanca. Las cuentas de despliegue y automatización (un usuario que entró desde más de 10 redes en 30 días, o incluido en el panel) no protegen ninguna dirección. [Inicios de sesión SSH conocidos](https://infrafence.com/es/documentacion/ssh-y-fuerza-bruta#known-ssh-logins)
- **Un cliente que acaba de entrar no se bloquea a la primera sospecha** — una dirección con un inicio de sesión correcto en cPanel, WHM, webmail (el de cPanel), DirectAdmin, correo (Dovecot, SMTP autenticado en Exim y Postfix) o FTP en los últimos 7 días se notifica pero no se bloquea por un programa de correo olvidado con una contraseña antigua, una ráfaga de 404 o inicios fallidos en SSH, la base de datos o el sitio; también esperan los bloqueos de AutoMode y de la red. Los detalles del evento dicen `not_banned: customer_login`. No es un pase libre: una web shell, una inyección de código o SQL, un sondeo de configuración o un escáner se bloquean al momento, y la protección termina tras inicios fallidos en un día en 5 cuentas que nunca entraron desde esa dirección, 300 inicios fallidos en una hora o la tercera detección de otro tipo en un día. Los países bloqueados, las listas de amenazas y tus reglas de firewall se siguen aplicando. Solo cuentan los registros que tus clientes no pueden escribir; los accesos a servidores de correo y FTP que registran por syslog se leen del journal de systemd. Plesk: accesos a correo y FTP, todavía no los del panel.
- **Los clientes de tus bases de datos no se quedan fuera** — en todos los servidores, desde el agente 1.0.43, el vigilante de bases de datos nunca banea a los clientes que tu base de datos autoriza por dirección (hosts de las cuentas de MySQL/MariaDB, `pg_hba.conf`) ni a los Additional MySQL Access Hosts de WHM, desde el primer minuto, ni, después de 3 días, a un cliente habitual que mantiene una conexión abierta, fallen los logins que fallen; una conexión cortada nunca cuenta para un baneo. Añade a la lista blanca cualquier otro cliente, como una aplicación autorizada solo por un grant `%`
- **Valores por defecto prudentes** — los cambios en el servidor web y el bloqueo de entrada por listas de amenazas están apagados hasta que los activas; las actualizaciones del agente están en «Solo avisar» hasta que eliges la instalación automática, que luego solo se hace dentro de tu ventana de actualización (p. ej. 02:00-05:00 en tu zona horaria; una actualización que pides con «Instalar ahora» y una versión de seguridad se instalan de inmediato), y solo se instalan versiones firmadas con cosign.
- **IPv6 como IPv4** — desde la 1.0.49 los bloqueos, la lista blanca, las listas de amenazas, los países bloqueados, los bots bloqueados (puertos web), los puertos cerrados, los destinos bloqueados y tus reglas de firewall se aplican también por IPv6, en las mismas cadenas en `ip6tables` (iptables-legacy o iptables-nft) con sets propios (`infrafence-bans6`, `infrafence-allow6`, `infrafence-threat6`, `infrafence-geo-xx6`, `infrafence-webblock6`, `infrafence-egress6`). Neighbour discovery, "packet too big", loopback y los orígenes privados siempre pasan. **Una regla sin dirección de origen que bloquea vale para IPv4 e IPv6; una regla sin origen que permite queda solo en IPv4**, así una actualización nunca abre un puerto por IPv6: para abrirlo por IPv6 la regla necesita un origen IPv6. Por IPv6 una regla que bloquea a todos respeta la lista blanca y las direcciones con una sesión SSH abierta o un login SSH que el agente protege. En un servidor sin IPv6 o con IPv6 desactivado nada cambia y nada falla; allí un bloqueo IPv6 se rechaza en vez de mostrarse como activo. Sin un `ipset` que `ip6tables` pueda usar, los bloqueos y destinos bloqueados IPv6 son una regla cada uno, y las listas de amenazas y los países se aplican solo por IPv4.
- **Cadenas de firewall propias** — cada regla vive en las cadenas `INFRAFENCE` del agente, llamadas desde `INPUT` (y `DOCKER-USER`), reconstruidas de forma atómica y restauradas automáticamente en cuestión de segundos si otra herramienta (ufw, firewalld, CSF) las elimina. Si una herramienta reescribe las mismas reglas a intervalos fijos, se restauran cada vez pero se resumen una vez por hora, no se notifican cada minuto. Tus reglas existentes nunca se modifican. Las IPs en la lista blanca quedan exentas, nunca abiertas.
- **Desinstalación limpia** — elimina el agente y todo lo que añadió: cadenas de firewall, cambios en el servidor web, el servicio. Si un ruleset guardado aún contiene las cadenas de InfraFence, lo indica junto con el comando para guardarlo de nuevo.

---

## Cómo funciona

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

El agente **nunca banea** IPs reservadas o privadas, las direcciones del propio servidor, la dirección del panel ni las IPs de la lista blanca — aunque se le pida.

---

## Instalación

### Linux

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

| Opción | Efecto |
|---|---|
| `--dry-run` | Revisa el servidor y muestra el plan; no cambia nada. No hace falta token |
| `--no-ipset` | No instala `ipset` (los baneos siguen funcionando, hasta 500; el bloqueo por país y por listas de amenazas lo necesita) |
| `--fips` | Ejecuta el agente en modo FIPS 140-3 ([FIPS 140-3](#fips-140-3)); se mantiene en nuevas ejecuciones y actualizaciones, `--no-fips` lo desactiva |
| `--skip-checksum` | **Inseguro.** Instala aunque no se puedan descargar el checksum o la firma de la release (el binario no se verifica en absoluto). Solo para una red que bloquea los archivos `.sha256` y `.sig` y nada más |
| `--uninstall` | Elimina el agente y todo lo que añadió |

El agente se descarga solo de GitHub Releases, y el instalador se detiene si falta el checksum o la firma de la versión, o si no coinciden. El certificado raíz de Let's Encrypt que puede necesitar (ISRG Root X1) va incluido en el script, con una huella fijada, en lugar de descargarse. [Qué hace el instalador](https://infrafence.com/es/documentacion/que-hace-el-instalador)

**Requisitos:** x86-64 o ARM64, acceso root, `iptables`; systemd, upstart o sysvinit. El instalador usa `apt`, `dnf` o `yum` para las dependencias que falten e instala `ipset` solo cuando la revisión del servidor indica que es seguro.

**Probado antes de cada versión** en 15 distribuciones: Ubuntu 20.04, 22.04, 24.04 y 26.04, Debian 12 y 13, Rocky Linux 8 y 9, AlmaLinux 8 y 9, CentOS Stream 9, Oracle Linux 9, Fedora 41 y 42, Amazon Linux 2023. En cada una se ejecuta el instalador real, detecta un ataque de fuerza bruta SSH, lo banea en el firewall y se desinstala sin dejar rastro. Otras distribuciones de las familias Debian y RHEL suelen funcionar: ejecuta antes el instalador con `--dry-run`. Ver [Distribuciones compatibles](https://infrafence.com/es/documentacion/distribuciones-compatibles).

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

Imagen multiarquitectura (amd64 + arm64) publicada con cada release. Un stack para Docker Swarm está en [docker-compose.swarm.yml](docker-compose.swarm.yml).

### Kubernetes

Crea una clave de clúster en el dashboard (Ajustes → Kubernetes) y luego:

```bash
helm install infrafence-agent oci://ghcr.io/infrafence/charts/infrafence-agent \
  --namespace infrafence --create-namespace \
  --set apiKey="IFK-..." --set clusterName="production"
```

Cada nodo se registra como un servidor. Todos los valores, las actualizaciones y GitOps: [Kubernetes](https://infrafence.com/es/documentacion/kubernetes) en la documentación, y el [README del chart](charts/infrafence-agent/README.md).

### Desinstalación

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --uninstall
```

---

## Firewalls OPNsense

El mismo panel protege también una red desde el firewall OPNsense que está delante. El firewall se conecta como un servidor, con su propio token de instalación.

El plugin `os-infrafence` instala el agente en el firewall. Solo llena sus propias tablas pf (bans, feed de amenazas, países bloqueados) detrás de reglas que solo bloquean, en las interfaces que elijas; nunca añade una regla pass ni cambia tus reglas o `config.xml`. Lee el log del firewall, Suricata, los accesos por SSH, a la GUI y por VPN, y revisa la configuración del firewall en solo lectura. En Aprendizaje informa y no bloquea nada; nunca bloquea direcciones privadas, las direcciones y redes del propio firewall, gateways, servidores DNS, peers de VPN, el panel, las direcciones desde las que entraron los administradores ni la lista de permitidos.

**Compatibles:** OPNsense 26.1 y 26.7, amd64 y aarch64.

En el panel abre **Servidores → Añadir servidor → OPNsense** para obtener el token y después, en el firewall, como root (por SSH o desde *Diagnostics → Command Prompt*):

```sh
fetch -o - https://pkg.infrafence.com/opnsense-install.sh | sh
```

Comprueba la clave del repositorio con la huella incluida en el script, añade el repositorio firmado de InfraFence e instala el plugin; las actualizaciones llegan después desde *System → Firmware*, como las de cualquier plugin. Abre *Services → InfraFence*, elige las interfaces, pega el token y conecta. Al desinstalar el plugin se vacían sus tablas y se eliminan sus alias. Detalles: [OPNsense](https://infrafence.com/es/documentacion/opnsense).

---

## Configuración

Casi todo se configura desde el panel y llega a los servidores en aproximadamente un segundo: umbrales de fuerza bruta, duración de los baneos, modo monitor, reglas del WAF, decisiones sobre bots, lista blanca, países bloqueados, programación de los escaneos de malware, inspección DNS, cambios en el servidor web, bloqueo por listas de amenazas, actualizaciones automáticas. Referencia completa: [Configuración](https://infrafence.com/es/documentacion/configuracion).

En el servidor:

| Variable de entorno | Efecto |
|---|---|
| `AUTH_LOG_PATH` | Archivo de log de SSH que se lee en lugar del journal de systemd (por defecto: el journal en sistemas con systemd; si no, `/var/log/auth.log` o `/var/log/secure`) |
| `WEB_LOG_PATH` | Logs de acceso web, separados por comas (por defecto: detectados a partir de nginx, Apache, LiteSpeed, Caddy, HAProxy, Traefik, paneles, Docker) |
| `MAIL_LOG_PATH`, `DB_LOG_PATH`, `FTP_LOG_PATH` | Sustituyen los logs de correo, base de datos y FTP detectados |
| `MODSEC_AUDIT_LOG` | Log de auditoría de ModSecurity |
| `GEOIP_DB_PATH` | Base de datos de países (formato MaxMind DB) que se usa en lugar de la descargada del panel en `/etc/infrafence/geoip-country.mmdb`; si está definida, no se descarga nada |
| `INFRAFENCE_CONFIG` | Archivo de configuración del agente (por defecto `/etc/infrafence/config.json`) |

Defínelas con `sudo systemctl edit infrafence-agent` (`[Service]` → `Environment=...`) y reinicia el servicio.

**Etiquetas de Docker** en tus contenedores: `infrafence.monitor` (`true`/`false`), `infrafence.log-path` (rutas en el host), `infrafence.domain` (dominios). Desde la 1.0.35 el agente también lista los dominios de los contenedores detrás de un proxy inverso, solo leyendo las etiquetas que lee el propio proxy: `traefik.http.routers.<nombre>.rule` de Traefik (`Host(...)`; `HostRegexp` se omite) y las direcciones de sitio `caddy` / `caddy_<n>` de Caddy. Así Coolify (`coolify-proxy`, Traefik o Caddy) funciona sin añadir etiquetas. Se actualizan cada 2 minutos y se envían con el heartbeat; el agente nunca ejecuta nada dentro del contenedor del proxy.

**Traefik, Caddy, HAProxy y servidores web en contenedores.** Las mismas reglas leen también el log de acceso de Traefik (JSON o el formato predeterminado de Traefik), del archivo fijado con `--accesslog.filepath` (encontrado a partir del comando, el entorno o el archivo de configuración estática del contenedor y sus montajes) o de la salida del contenedor; el log de acceso JSON de Caddy (`log { output file ... }` en el Caddyfile del host, o la salida de un contenedor Caddy); el log HTTP de HAProxy (`option httplog`) en `/var/log/haproxy.log`; y la salida de los contenedores nginx, Apache (httpd, WordPress) y LiteSpeed que publican el puerto 80/443, o que están detrás de un proxy cuyo log no se lee. Detrás de un contenedor proxy, el cliente se toma de `X-Forwarded-For` solo para las peticiones que llegan desde la dirección del propio proxy. En los logs JSON de Traefik y Caddy, el cliente es la dirección que se conectó (`ClientAddr`, `remote_ip`); el cliente que el proxy tomó de una cabecera reenviada (`ClientHost`, `client_ip`) solo se usa para una conexión desde una dirección de red privada (un balanceador de carga delante) o desde un edge de Cloudflare, y entonces solo la dirección que añadió ese salto (la de más a la derecha de `X-Forwarded-For`). Una dirección edge de Cloudflare nunca se banea: el visitante se toma de `CF-Connecting-IP`, y una petición sin esa cabecera se omite. Todo es solo lectura, a través de la API de Docker; el agente nunca cambia la configuración de un proxy. Traefik no escribe log de acceso por defecto, tampoco el de Coolify: entonces el agente indica una vez en su log qué añadir y lo informa con el heartbeat, para que el panel lo muestre. En Coolify, abre **Servers › tu servidor › Proxy › Configuration**, añade estas líneas al `command` del proxy, guarda y reinicia el proxy:

```yaml
      - '--accesslog=true'
      - '--accesslog.format=json'
      - '--accesslog.filepath=/traefik/access.log'
      - '--accesslog.fields.headers.names.User-Agent=keep'
```

En el host el archivo es `/data/coolify/proxy/access.log` y Coolify no lo rota: añade una regla de logrotate con `copytruncate`. Detrás de Cloudflare añade también `--accesslog.fields.headers.names.Cf-Connecting-Ip=keep`. En otros casos (Dokploy, Traefik solo) bastan `--accesslog=true`, `--accesslog.format=json` y la línea del User-Agent: el agente lee la salida del contenedor.

**Comandos:** `infrafence-agent preflight [--json]` (revisión del servidor en solo lectura), `infrafence-agent status [--json]` (estado local, ver abajo), `infrafence-agent version` (versión instalada), `infrafence-agent check`, `infrafence-agent uninstall --clean`. Todos los comandos: [Referencia de comandos](https://infrafence.com/es/documentacion/referencia-de-comandos).

**Cuando el panel no está disponible** (desde la 1.0.53), el agente sigue protegiendo con la última copia que recibió, por antigua que sea: baneos, lista blanca, países bloqueados, modo monitor, reglas de firewall, ajustes del WAF, política de bots, firmas de malware y programación de escaneos, los feeds de amenazas, las listas de bots, la base de datos de países y las reglas YARA. Cada una se guarda en disco (0600, reemplazada de forma atómica), se vuelve a cargar al arrancar sin red y solo la reemplaza una copia más reciente; nunca se descarta por antigua. Los eventos se ponen en cola y se envían cuando el panel vuelve; los baneos hechos entretanto se reportan entonces. `sudo infrafence-agent status` muestra si el panel está disponible (o desde cuándo no lo está), la última sincronización y el último heartbeat, los baneos (propios y del panel), la lista blanca, los países, la cola de eventos y la antigüedad de cada lista; `--json` da lo mismo en JSON. Código de salida: 0 todo bien, 1 sin conexión o degradado (una lista desactualizada, protección desactivada, el agente sin ejecutarse), 2 sin archivo de estado. El agente lo escribe cada 30 segundos en `/var/lib/infrafence/status.json` (OPNsense: `/var/db/infrafence/status.json`). Tras 15 minutos sin el panel registra un `WARNING` en el journal, un recordatorio como mucho cada 6 horas y, al recuperarse, una línea con la duración de la caída y lo que se hizo localmente. Dos claves opcionales en `/etc/infrafence/config.json` (OPNsense: `/usr/local/etc/infrafence/config.json`), leídas al arrancar:

| Clave | Efecto |
|---|---|
| `offline_alert_after_minutes` | Minutos sin el panel antes del aviso (por defecto 15, de 1 a 10080) |
| `offline_alert_command` | Ruta absoluta a un ejecutable que se lanza con el aviso, cada recordatorio y la recuperación: sin shell, sin argumentos, límite de 30 segundos. Debe ser un archivo regular propiedad de root y que nadie más pueda escribir; si no, se rechaza (queda en el log). Su entorno: `INFRAFENCE_EVENT` (`offline`, `offline_reminder`, `online`), `INFRAFENCE_AGENT_ID`, `INFRAFENCE_HOSTNAME`, `INFRAFENCE_OFFLINE_SINCE`, `INFRAFENCE_OFFLINE_SECONDS`, `INFRAFENCE_LOCAL_BANS`, `INFRAFENCE_EVENTS_QUEUED`, `INFRAFENCE_EVENTS_DROPPED`; nunca el token del agente. Por defecto: ninguno |

Detalles: [docs/offline.md](docs/offline.md).

**Servidores air-gapped** (desde la 1.0.54 en Linux, desde la 1.0.55 en firewalls OPNsense): `install.sh --standalone --binary <archivo> [--policy <archivo>]` instala sin token ni red (modo monitor hasta que definas una política). Con `"standalone": true` y una `policy` local en `config.json` el agente nunca contacta con el panel, GitHub ni ningún proveedor de listas; los eventos van al journal y a un `alert_command` opcional. Listas, firmas, reglas YARA, la base de datos de países y las actualizaciones del agente llegan como paquetes offline firmados con Ed25519: `sudo infrafence-agent bundle verify|import <archivo>.ifbundle` lo comprueba todo antes de cambiar nada y rechaza las versiones anteriores. En los agentes standalone, importar listas requiere una licencia offline firmada (`infrafence-agent license install|show`); sin ella, la protección y las actualizaciones del binario continúan. `infrafence-agent policy check` comprueba una política. En OPNsense, `opnsense-install.sh --standalone --repo <copia del repositorio> [--policy <archivo>]` instala desde una copia local firmada del repositorio de paquetes, la política se aplica en las tablas pf del firewall y los paquetes offline llevan el paquete del agente (`bundle build --pkg`, el paquete de la release con su firma, comprobada antes de que pkg lo lea), que se instala con pkg y se revierte si el nuevo agente no arranca. Detalles: [docs/airgapped.md](docs/airgapped.md).

**Malla entre agentes** (desde la 1.0.54, desactivada por defecto): los agentes de la misma red comparten los bloqueos directamente, sin el panel, de modo que un atacante bloqueado en un servidor queda bloqueado en los demás en segundos, también durante una caída del panel o en un sitio aislado (air-gapped). Cada agente indica sus pares (`host:puerto`, sin descubrimiento automático) y un archivo de clave compartida en la sección `mesh` de `/etc/infrafence/config.json`; la clave se crea con `sudo infrafence-agent mesh keygen --out /etc/infrafence/mesh.key` y se copia a cada par (root, permisos 0600). Los pares se comunican por el **puerto TCP 27946** (ábrelo solo entre ellos; el agente nunca lo abre). Cada mensaje se autentica con HMAC-SHA256, con una ventana de reloj de ±120 segundos y protección contra repeticiones; solo pueden conectarse las direcciones de los pares configurados. Un bloqueo recibido de un par pasa por las mismas comprobaciones y el mismo camino que los del propio agente (lista blanca, direcciones privadas y propias, las del panel y de los pares, inicios de sesión SSH y de clientes recientes, los resolvedores DNS, servidores NTP, pasarelas y conexiones salientes del servidor, CDN, salidas VPN compartidas, rastreadores verificados, modo monitor), con límites por par y totales y 24 horas como máximo, y se informa como `mesh:<motivo>`. `sudo infrafence-agent mesh status [--json]` muestra los pares, el último contacto y los recuentos de enviados/recibidos/rechazados. La malla es una función Enterprise: desde la versión posterior a la 1.0.54 solo arranca con una licencia instalada que incluya `mesh` (`sudo infrafence-agent license install <archivo>`), y una licencia caducada nunca detiene una malla en marcha, solo avisa. Detalles: [docs/mesh.md](docs/mesh.md).

**Paneles de hosting (cPanel/WHM, Plesk, DirectAdmin):** los plugins de los paneles ejecutan `infrafence-agent panel <command> --json` como root y leen un objeto JSON de stdout (`{"ok": true, ...}` o `{"ok": false, "error": "<code>", "message": "..."}`, código de salida 0 solo si ok). Comandos: `status`, `bans [--limit N]`, `unban <ip>`, `allow <ip> [--note ...]`, `allowlist`, `disallow <ip>`, `findings [--limit N]`, `events [--limit N] [--since 24h]`, `coexistence`, `sites`, `scan <document root>`, `map [--hours 24|168]`, `score`, `ssh-logins [--limit N]`, `db-clients`; los que cambian algo necesitan `--actor <usuario del panel>` y se envían al panel de InfraFence como eventos con origen `panel`. El comando habla con el agente en ejecución a través de `/run/infrafence/panel.sock` (solo root, permisos 0600, sin puerto de red); si el agente no está en ejecución responde igualmente, con `"agent_running": false`. Los plugins son para los planes Basic, Pro y AutoMode (agente 1.0.34 o posterior): `status` responde siempre, con `"entitled"` y `"entitlement"` (`ok`, `plan_required`, `unpaid`, `unknown`); cualquier otro comando responde solo ese error, sin datos, cuando la organización no tiene derecho (un plan sin los plugins, la protección desactivada tras 24 horas de rechazo, o un plan aún desconocido). El plan de la última sincronización correcta se conserva entre reinicios, así una caída del panel de InfraFence no vacía el plugin. `map` (los ataques a este servidor por país y categoría) y `score` (su puntuación de seguridad y la tendencia de 30 días) vienen del panel de InfraFence, necesitan el agente 1.0.33 o posterior y el agente los guarda en caché: como máximo una petición cada 5 minutos para el mapa y cada 15 minutos para la puntuación, con `"stale": true` cuando no se puede llegar al panel. Todos los campos de cada respuesta: [docs/panel-json.md](docs/panel-json.md) (en inglés).

**Abierto o resuelto:** cada evento de problema que informa el agente (un puerto de base de datos expuesto, un archivo del sistema modificado, un ajuste de PHP arriesgado, malware...) lleva `details.subject` (`port:tcp/3306`, `file:/etc/passwd`...). Desde la 1.0.34, `panel events` y `panel findings` indican si cada problema sigue `open` o está `resolved` (`subject`, `state`, `resolved_at`, `resolved_how`): resuelto en el panel de InfraFence, o corregido por el propio agente (un puerto que cerró su firewall, una corrección aplicada y verificada, un archivo en cuarentena, un paquete actualizado). Un puerto de base de datos que cierra el firewall del agente ya no se informa como expuesto cuando el agente se reinicia. Detalles: [docs/panel-json.md](docs/panel-json.md#problems-and-resolution) (en inglés).

**Quién llega al servidor, detalles de los eventos:** desde la 1.0.41, `panel ssh-logins [--limit N]` lista las direcciones con un inicio de sesión SSH en los últimos 30 días (usuarios, primer y último inicio de sesión, número, leídos de los logs y/o vistos en directo, país cuando la base de datos de países del agente lo conoce) y `panel db-clients` los clientes habituales de los puertos de base de datos, caché y administración (vistos en 3 o más de los últimos 7 días, primera y última vez) y los declarados (los Additional MySQL Access Hosts de cPanel); para cada uno dice si está ahora en la lista de permitidos de este servidor (`allowed`). Cada inicio de sesión SSH dice también si la protección de accesos protege la dirección (`protected`) y, si no, por qué (`not_protected`: solo iniciaron sesión desde ella usuarios de servicio SSH). Ambos se responden en el servidor, con las listas que el agente ya mantiene, sin preguntar al panel de InfraFence. `panel events` da además, para cada evento, los `details` que muestran los plugins: el buzón, el protocolo, el método de inicio de sesión y los intentos de un ataque al correo, la CVE, el tipo de ataque, el conjunto de reglas y el sitio de un bloqueo WAF, la base de datos y las direcciones de una base de datos expuesta (`bind_address`). Detalles: [docs/panel-json.md](docs/panel-json.md#ssh-logins) (en inglés).

**Versión del plugin:** el plugin del panel se actualiza desde el panel de InfraFence (Plugins de paneles), no con el agente. Desde la 1.0.35 el agente lee la versión del plugin de WHM instalado (solo lectura: `/usr/local/share/infrafence-whm/VERSION`, o si no el paquete `infrafence-whm`; al arrancar, como mucho una vez por hora y de nuevo en cuanto cambia el archivo VERSION) y la envía con el heartbeat (`panel_plugin`). `panel status` la muestra como `plugin_installed`, junto a `plugin_latest`, la última versión que el panel envía en la sincronización, para que el plugin pueda avisar cuando hay una actualización. Desde la 1.0.50 hace lo mismo con el plugin de DirectAdmin (`/usr/local/directadmin/plugins/infrafence/VERSION`, sin paquete) y desde la 1.0.58 con la extensión para Plesk (`/usr/local/psa/admin/plib/modules/infrafence/VERSION`). Detalles: [docs/panel-json.md](docs/panel-json.md#status).

---

## Aún no disponible

Lista honesta de lo que todavía no existe:

- **Patrones de detección SSH por servidor** desde el panel

Estamos trabajando en ello; el [changelog](CHANGELOG.md) indica cuándo llegan.

---

## Arquitectura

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

El agente es un único binario Go estático (~9 MB, sin dependencias), que se ejecuta como servicio systemd (o upstart/sysvinit) o como contenedor Docker. En el servidor de demostración usa unos 25 MB de memoria y menos del 1 % de CPU.

---

## Seguridad y confianza

| | Detalle |
|---|---|
| **Código disponible** | El agente tiene licencia BSL 1.1: gratis en producción en tus servidores y en los de tus clientes, totalmente transparente, y puedes revisar cada línea antes de instalarlo. |
| **Qué lee** | Logs del sistema y del servidor web, los archivos de los sitios para el escaneo de malware (incluidos `.env` y archivos de configuración), entradas y usuarios de WordPress para el escaneo de WordPress, y el tráfico DNS y las conexiones de red del servidor. |
| **Qué envía** | Solo eventos de seguridad: IP del atacante, tipo, hora y los detalles necesarios para entenderlos — para un ataque web, la línea de log que lo disparó; para un malware, la ruta del archivo y el texto encontrado. Los logs y archivos completos nunca salen de tu servidor. Sin telemetría, sin compartir con terceros. |
| **Firewall** | Sus propias cadenas `INFRAFENCE`; tus reglas existentes nunca se modifican. |
| **Binarios firmados** | Cada release se compila con GitHub Actions con firmas [Cosign](https://github.com/sigstore/cosign) y [atestación de procedencia](https://github.com/infrafence/infrafence-agent/attestations). |
| **Desinstalación limpia** | `install.sh --uninstall` elimina el agente y todo lo que añadió. |
| **FIPS 140-3** | El agente usa un módulo criptográfico validado FIPS 140-3 (el Go Cryptographic Module v1.26.0, certificado CMVP #5581); el modo FIPS es opcional. Ver abajo. |

Detalles en [SECURITY.md](SECURITY.md).

### FIPS 140-3

Las builds de release (Linux amd64 y arm64, las builds y la imagen para Kubernetes y la build FreeBSD/OPNsense) se compilan con el **Go Cryptographic Module v1.26.0** congelado (snapshot `v1.26.0-cd900eea`, Go 1.27.5 o posterior), certificado NIST CMVP [#5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581): el agente usa un módulo criptográfico validado FIPS 140-3. El modo FIPS está **desactivado por defecto**, así que el agente se comporta como antes; para activarlo:

| Instalación | Opción |
|---|---|
| Linux (`install.sh`) | `--fips` (un drop-in de systemd, `infrafence-agent.service.d/fips.conf`, con `GODEBUG=fips140=on`; se mantiene en nuevas ejecuciones y actualizaciones del agente; `--no-fips` lo elimina) |
| Docker / Compose / Swarm | `-e INFRAFENCE_FIPS=true` |
| Helm | `--set fips.enabled=true` |
| OPNsense | `infrafence_fips="YES"` en `/usr/local/etc/rc.conf.d/infrafence` y después reinicia el servicio |

En modo FIPS, TLS usa solo versiones, cipher suites, intercambios de claves y certificados aprobados por FIPS (TLS 1.2 y 1.3 con AES-GCM, curvas NIST e híbridos ML-KEM), y la criptografía del agente ejecuta las autopruebas del módulo y usa algoritmos aprobados. Al arrancar, el agente registra en el log el modo y la versión del módulo (`[fips] FIPS 140-3 mode on; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)`). La validación cubre el módulo criptográfico, no el agente ni InfraFence como producto. Más en [docs/fips.md](docs/fips.md).

---

## Contribuir

Las contribuciones son bienvenidas. [Abre una incidencia](https://github.com/infrafence/infrafence-agent/issues) antes de cambios grandes.

```bash
go build -o infrafence-agent ./cmd/infrafence-agent
go test ./...
bash scripts/firewall-integration.sh   # real firewall tests in Docker
```

## Licencia

El agente es source-available bajo la [Business Source License 1.1](LICENSE) (licenciante: ComCart S.r.l.). El uso en producción con el panel de InfraFence es gratuito en cualquier número de servidores, incluidos los de tus clientes, siempre que no lo uses para crear un producto competidor. Desde la versión 1.0.56, las funciones Enterprise (funcionamiento autónomo/sin conexión o air-gapped, paquetes sin conexión, la malla entre agentes y la gestión desde un panel on-premise) requieren, en producción, una licencia comercial emitida por ComCart S.r.l. en virtud de un contrato contigo; no está permitido eliminar o eludir la comprobación de la licencia para usarlas. La evaluación, las pruebas y el desarrollo siguen siendo gratuitos. Cuatro años después de cada versión, esa versión pasa a estar disponible bajo la licencia Apache 2.0.

<p align="center">
  <a href="https://infrafence.com">infrafence.com</a>
</p>
