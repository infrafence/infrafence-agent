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

<h3 align="center">Pare o ataque. Corrija o que o deixou entrar.</h3>

<p align="center">
  O InfraFence bloqueia ataques aos seus servidores Linux na hora, na entrada e na saída. Depois reforça a configuração, aplica os patches e confere o resultado, e desfaz qualquer correção que quebre algo.<br>
  Força bruta SSH, ataques web, bots, malware, ameaças DNS e de saída, integridade de arquivos, Docker — com padrões seguros, gerenciado a partir de um único painel.
</p>

<p align="center">
  <a href="https://github.com/infrafence/infrafence-agent/releases"><img src="https://img.shields.io/github/v/release/infrafence/infrafence-agent?label=version&color=brightgreen" alt="Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSL%201.1-blue.svg" alt="License: BSL 1.1"></a>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white" alt="Go"></a>
  <a href="https://github.com/infrafence/infrafence-agent"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20OPNsense-orange?logo=linux&logoColor=white" alt="Platform"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/infrafence/infrafence-agent"><img src="https://api.securityscorecards.dev/projects/github.com/infrafence/infrafence-agent/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="https://infrafence.com/pt-br/">Site</a> ·
  <a href="https://infrafence.com/pt-br/pricing">Preços</a> ·
  <a href="https://infrafence.com/pt-br/documentacao">Documentação</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://github.com/infrafence/infrafence-agent/issues">Issues</a>
</p>

---

## Por que InfraFence

- **Ele vê o que sai do servidor.** Ele reporta as conexões de saída para IPs maliciosos conhecidos e lê cada consulta DNS no nível de pacote, ligada ao programa que a fez: túneis DNS e domínios aleatórios (DGA) chegam com o nome do processo e o pid.
- **Ele sabe quem estava logado.** Cada sessão SSH recebe uma pontuação de risco de 0 a 100, que sobe se o WAF, a integridade de arquivos, o malware, uma varredura de portas, o tráfego de saída ou o DNS dispararem enquanto ela está aberta.
- **Correções que não derrubam a produção.** Depois de cada mudança (fechar uma porta, bloquear tráfego de saída, uma correção de hardening, um patch virtual), ele verifica o SSH e os sites monitorados e desfaz a mudança se eles pararem de responder.
- **Uma IA que age só dentro de limites fixos.** O AutoMode escolhe de um catálogo fixo de ações, nunca executa comandos próprios e nunca bloqueia seus próprios endereços nem seus logins SSH. As ações que não são automáticas (por exemplo fechar uma porta MySQL ou PostgreSQL que não está sob ataque, algumas correções de PHP, um patch virtual fora da regra automática) aguardam aprovação no painel, e só um proprietário ou admin conectado com autenticação de dois fatores pode decidi-las. [O que precisa da sua aprovação](https://infrafence.com/pt-br/documentacao/automode#what-needs-your-approval)

O Starter é grátis para um servidor, planos pagos a partir de €8,90 por servidor por mês: [ver preços](https://infrafence.com/pt-br/pricing).

## Início rápido

Crie um token de instalação no painel (Servidores → Adicionar servidor) e depois, no servidor, como root:

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

Quer ver antes o que ele faria? Adicione `--dry-run` (não precisa de token): ele baixa o agente, verifica o servidor em modo somente leitura, mostra o plano e não altera nada.

Um firewall OPNsense? Veja [Firewalls OPNsense](#firewalls-opnsense).

> **[Obtenha seu token em infrafence.com](https://infrafence.com/add-server)** — o plano Starter é grátis e inclui 1 servidor com proteção completa.

## Auditoria de segurança gratuita

Sem conta. No servidor, como root:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh
```

Ele baixa o agente, verifica o checksum e a assinatura da release (com `openssl`, como o `install.sh`: sem `openssl` ele para antes de baixar qualquer coisa), executa uma auditoria única somente leitura (no máximo um minuto, com baixa prioridade) e apaga o binário. Não instala nada e não muda nada: nenhum serviço, nenhuma regra de firewall, nenhum pacote, nenhum arquivo de configuração.

- **O que ele lê:** a configuração do SSH, as portas em escuta (bancos de dados, Redis, API do Docker… abertos para a internet), as atualizações pendentes a partir do cache do gerenciador de pacotes, o firewall e a proteção contra força bruta existentes, contas com UID 0 ou sem senha, arquivos de sistema graváveis por todos, configurações de PHP arriscadas, e os logins SSH com falha e os ataques web das últimas 24 horas nos logs.
- **O que ele envia:** ids de verificações e fatos curtos (por exemplo `ssh.password_auth: yes`), contagens e os endereços que atacaram o servidor. Os endereços atacantes são os dos logs do servidor: se logins com falha ou requisições suspeitas vieram do seu próprio escritório, ou passaram por uma CDN ou um proxy na frente do servidor, esse endereço pode aparecer na lista (o dashboard descarta o endereço de onde o relatório é enviado). Nunca o nome do host, os endereços do servidor, nomes de usuário além de root, conteúdo de arquivos ou segredos. Cada campo é mostrado antes do envio e, em um terminal, ele espera 5 segundos antes de enviar (Ctrl+C cancela, nada é enviado); você recebe um link privado para o resultado, válido por 7 dias.
- **Não enviar nada:** adicione `--no-upload` e o relatório é só exibido no terminal:

```bash
curl -fsSL https://infrafence.com/audit.sh | sh -s -- --no-upload
```

---

## O que ele detecta

### SSH e força bruta
15 padrões de detecção no log do SSH: senhas erradas, usuários inexistentes, falhas de PAM, varreduras antes da autenticação, incompatibilidades de protocolo, trocas de chave interrompidas. Os atacantes são banidos no firewall por períodos progressivos — 24 horas, 7 dias, 30 dias e depois permanente — ou pela duração que você escolher no painel. Um endereço que muitas pessoas compartilham ao mesmo tempo (uma saída do Cloudflare WARP, `104.28.0.0/16`) continua sendo banido se atacar, mas um banimento automático dura 1 hora, depois 3 e no máximo 6: minutos depois o mesmo endereço é de um visitante real.

### Web Application Firewall
Lê os logs de acesso dos seus servidores web e atribui uma pontuação a cada IP visitante:

| Tipo de ataque | Pontuação | Modo |
|---|:---:|---|
| RCE / Web shell / Shellshock | +50 | Por pontuação |
| UA de scanner (sqlmap, nikto, nmap, nuclei…) | +50 | Por pontuação |
| SQL injection / SSRF / Exploits web | +40 | Por pontuação |
| Armadilha honeypot (caminhos isca definidos como regras personalizadas) | +40 | Por pontuação |
| Path traversal / Header injection | +30 | Por pontuação |
| Força bruta WordPress | +30 | Limite (10 requisições / 2 min) |
| Força bruta no login do Medusa (`/auth/user/emailpass`, `/auth/customer/emailpass`) | +30 | Limite (10 falhas / 2 min) |
| XSS / Busca por `.env` / XMLRPC | +25 | Por pontuação |
| Busca por arquivos de configuração | +20 | Por pontuação |
| Rajada de 404 | +15 | Limite (15 requisições / 5 min) |
| Flood HTTP (`http_flood`) | — | Ban direto (600 requisições / 1 min de um endereço, todos os sites juntos) |

O **flood HTTP** não usa pontuação: um endereço que envia 600 ou mais requisições em um minuto (10 por segundo; arquivos estáticos não contam), em todos os logs de acesso juntos (cada vhost, os domlogs do cPanel incluindo os HTTPS, nginx, Apache, LiteSpeed), é banido na hora por 30 minutos, 6 horas se repetir em até 24 horas após o ban anterior, depois 24 horas. O limite (requisições por minuto, de 120 a 10.000) e o modo (desligado, só detecção) são definidos no painel; no modo Aprendizado ele só é notificado. Nunca banidos: endereços na whitelist, privados e CGNAT, os do próprio servidor, crawlers de buscadores verificados (DNS reverso confirmado) e nós de CDN (Cloudflare, Fastly, Akamai, Sucuri, Imperva, CloudFront, QUIC.cloud): um flood de um nó de CDN é notificado uma vez, porque o site registra a CDN em vez do visitante (ative `mod_remoteip` ou `real_ip`).

A pontuação cai 5 pontos por minuto. Níveis de ação: **observar** (30) → **desacelerar** (60) → **bloquear** (80) → **ban no firewall** (100). No painel você vê cada regra embutida, altera pesos, limites e modo por tipo, desativa padrões individuais e adiciona regras próprias (URL, User-Agent ou Referer, texto ou regex). Cada release publica o catálogo de regras embutidas como `waf-catalog.json`.

### Gestão de bots
Cerca de 1.500 bots conhecidos, a partir de listas públicas atualizadas diariamente ([crawler-user-agents](https://github.com/monperrus/crawler-user-agents), [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt), ambas MIT) — buscadores, crawlers de IA, assistentes de IA, ferramentas de SEO, scanners, monitoramento, prévias de links e outros. Bots falsos de buscadores são desmascarados pelo DNS reverso com confirmação direta: uma requisição que diz ser Googlebot ou Bingbot mas não vem do Google ou do Bing recebe pontuação como qualquer outra requisição maliciosa e é banida se continuar, enquanto os crawlers reais do Google, Bing, Yahoo, DuckDuckGo e Apple nunca são banidos por uma regra de bloqueio de bots. Para cada categoria, ou bot individual, escolha no painel: **permitir**, **apenas registrar** ou **bloquear**. Os **crawlers de IA** (os que copiam sites para treinar modelos ou criar um índice) e os **assistentes de IA** (Claude, ChatGPT, Codex, Cursor e as outras ferramentas que as próprias pessoas usam, no navegador, na linha de comando ou por um conector) são duas categorias distintas: bloquear os primeiros não afeta os segundos.

Um bot bloqueado é recusado, mas seu endereço não é banido: o nginx ou o Apache recusam as requisições dele se você permitir alterações no servidor web; caso contrário, o endereço fica fora das portas 80 e 443 daquele servidor por uma hora, enquanto e-mail, SSH, FTP e o painel de controle continuam abertos para ele. Uma requisição que o servidor web registrou com um usuário autenticado nunca é motivo de bloqueio, e o nome de um bot só conta como palavra inteira.

### Scanner de malware
- **Varredura por assinaturas** — 28 padrões embutidos para web shells, backdoors, mineradores de criptomoedas e kits de phishing
- **Motor YARA** — regras da comunidade para ameaças web do [YARA Forge](https://github.com/YARAHQ/yara-forge), atualizadas diariamente, apenas de fontes cuja licença permite uso comercial (signature-base, ReversingLabs). Requer a ferramenta `yara` (4.0 ou posterior), instalável com um clique no painel
- **Cada detecção** explica por que foi sinalizada, a gravidade e o SHA-256 do arquivo, com links para verificá-lo em bancos públicos de malware
- **Reconhecimento de frameworks** — WordPress, Laravel, Django, Symfony, CakePHP, CodeIgniter, Node/Express, Rails, Joomla, Drupal
- **Verificações de segurança dos frameworks** — `.env` exposto, modo DEBUG, APP_KEY, permissões abertas demais, Telescope, wp-config
- **Heurísticas** — entropia de Shannon, anomalias de data em pastas de upload
- **Com limites, sem pontos cegos** — nas pastas de cache, build, log e controle de versão (`cache`, `storage`, `dist`, `.git`...) só são lidos os arquivos que o PHP executa; em `vendor` e `node_modules` instalados pelo Composer ou npm, só os arquivos PHP alterados depois da instalação, e todos os arquivos PHP quando não há registro da instalação ou ele tem menos de 2 dias (no máximo 2.000 arquivos por site e por varredura; a varredura seguinte continua dali). Arquivos acima de 2 MiB são verificados pelo primeiro e pelo último MiB; arquivos PHP são lidos inteiros até 4 MiB, e um maior é verificado pelos primeiros e últimos 2 MiB e reportado como `LARGE_PHP_FILE` (gravidade baixa). Plugins de segurança (Wordfence, Sucuri...) ficam só com a busca por hash e as heurísticas na própria pasta, `wp-content/plugins/<name>` ou um `components/<name>` do Joomla
- **Integridade do sistema** — binários do sistema modificados (`dpkg -V` / `rpm -Va`), indicadores de rootkit
- **Varredura de credenciais** — arquivos `.env` expostos, permissões de chaves SSH, `.git` na pasta web, credenciais de nuvem
- **Varredura do banco WordPress** — scripts injetados em posts e opções, administradores não autorizados
- **Detecção de processos** — mineradores em execução, reverse shells, scripts suspeitos a partir de `/tmp`
- **Quarentena e ignorar** — com um clique, mova um arquivo malicioso para `/var/lib/infrafence/quarantine/` (restaurável) ou marque um falso positivo, que as próximas varreduras ignoram
- **Varreduras agendadas** a cada 3, 6, 12 ou 24 horas, além de "Verificar agora" no painel
- **Verificação em tempo real** — a cada 30 segundos verifica as pastas de upload em busca de novos arquivos PHP
- **A raiz de documentos de cada site** — cPanel, HestiaCP/VestaCP, Plesk (`httpdocs`, subdomínios, domínios adicionais) e cada host virtual ativo na configuração do Apache (seguindo `Include`/`IncludeOptional`, também o `/etc/apache2/conf/httpd.conf` do cPanel), nginx e OpenLiteSpeed/LiteSpeed, somente leitura e com limites
- **Caminhos e exclusões por servidor** — pastas extras e pastas ou padrões nunca verificados, definidos no painel; cada varredura tem seu id, um limite de tempo (6 horas por padrão, depois termina como `timed_out` com as pastas já feitas) e dá notícias a cada 10 minutos
- **Menos falsos positivos** — checksums do WordPress só para os arquivos do núcleo (não `wp-content/`); arquivos de fontes para PDF (TCPDF/FPDF) e `index.php` vazios não são relatados como PHP nos uploads, mas as assinaturas e o YARA continuam a lê-los
- **Versões de PHP que atendem os sites** — o inventário de software lista cada pool PHP-FPM, mod_php e CGI com os sites associados, além da versão de linha de comando

### WAF inline ModSecurity (opcional)
- Apenas se você permitir alterações no servidor web nas configurações do painel — desativado por padrão
- Nunca em servidores cuja configuração é gerenciada por um painel de hospedagem ou ferramenta de gerência de configuração
- Para Apache com mod_security2: 13 regras (SQL injection, XSS, RCE, SSRF, path traversal, Shellshock, Log4Shell, Spring4Shell, bloqueio de scanners), bloqueio na primeira requisição
- Seguro: se o teste de configuração do Apache falhar, a alteração é desfeita
- Um bloqueio de um patch virtual, ou de uma regra com a tag de uma CVE, é reportado com essa CVE (`cve`, e `cves` quando há mais de uma), para que o painel saiba quais vulnerabilidades estão sendo atacadas
- Um audit log do ModSecurity já existente também é lido: as correspondências do OWASP CRS e do Comodo WAF (cPanel) são informadas por tipo de ataque (SQL injection, XSS, RCE, path traversal...); uma regra Comodo cuja mensagem não cita um ataque conhecido fica `unknown`. Só contam como bloqueios as requisições que o ModSecurity barrou: um ataque apenas registrado é informado como `info`, e uma regra que só rastreia o tráfego não é informada

### Ameaças de saída e DNS
- **Conexões de saída** para IPs de listas públicas de threat intelligence, baixadas por cada servidor uma vez por dia (redes sabidamente sequestradas, a lista de hosts comprometidos da Emerging Threats)
- **Inspeção DNS** — cada consulta e resposta DNS é lida no nível do pacote (UDP 53, somente leitura, com um filtro executado no kernel) e ligada ao programa que a fez: consultas a servidores DNS inesperados ou maliciosos, domínios que apontam para IPs maliciosos conhecidos, túneis DNS e malware que gera domínios aleatórios (DGA)
- O serviço DNS do próprio servidor e as consultas de antivírus e antispam são reconhecidos e não sinalizados
- O bloqueio de entrada das redes listadas vem desativado por padrão e é ativado no painel (requer `ipset`)

### Integridade de arquivos e persistência
Hashes SHA-256 de referência, com alerta a cada alteração:
- Arquivos centrais do sistema — `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers` (+ `sudoers.d/*`), `/etc/ssh/sshd_config`, `/etc/hosts`, `/etc/resolv.conf`
- Tarefas agendadas — `/etc/crontab`, `/etc/cron.d/*`, crontabs de cada usuário
- Persistência SSH — `authorized_keys` do root e de cada usuário em `/home/*`
- `/etc/ld.so.preload` e unidades systemd (`/etc/systemd/system/*.service`, `*.timer`)

### Risco das sessões SSH
Acompanha cada sessão SSH do início ao fim — método de autenticação, reputação do IP de origem, horário de login, comandos privilegiados (`sudo`, `useradd`, `passwd`, `crontab`, `su`) — e lhe dá uma pontuação de 0 a 100 ao fechar. **Correlação Sigma**: se outro detector (WAF, integridade, malware, varredura de portas, saída, DNS) disparar enquanto uma sessão está aberta, o risco dessa sessão sobe. **Automações recorrentes**: a mesma chave a partir do mesmo endereço em intervalos regulares (um painel de deploy como o Coolify que entra como root a cada poucos minutos, uma rotina de backup) é reconhecida; suas sessões continuam registradas, pontuadas só pelos comandos (fator `recurring_automation`, gravidade info). Uma chave nova ou um endereço novo mantêm a pontuação normal.

### E mais
- **Varreduras de portas** — cada tentativa de conexão de entrada é vista (TCP SYN, filtro somente leitura no kernel): 15 ou mais portas de um endereço em 10 minutos, ou 30 ou mais de 3 ou mais endereços de uma mesma rede, é uma varredura de portas. Só contam as portas às quais nada respondeu: nunca os serviços abertos, nem as conexões de dados de um cliente FTP em modo passivo (FileZilla) para a faixa passiva do Pure-FTPd, ProFTPD ou vsftpd, lida da configuração deles (cPanel incluído); o mesmo cliente tentando outras portas continua sendo reportado. O banimento de quem faz varredura de portas vem desativado por padrão; quando ativado, só é banido um endereço que também completou conexões com 3 ou mais portas abertas do servidor (uma sondagem de uma porta fechada é um único pacote, e o endereço de origem dela pode ser forjado). Os outros são reportados com `unauthenticated_source: true`, e com `not_banned: unverified_source` quando o banimento está ativado; `handshake_ports` no evento diz com quantas portas abertas o endereço completou uma conexão
- **E-mail, banco de dados e FTP** — detecção de força bruta para Postfix, Exim (`exim_mainlog` do cPanel, `exim4/mainlog` do Debian), Dovecot, Roundcube, MySQL, PostgreSQL, MongoDB, Pure-FTPd, ProFTPD e vsftpd. Os eventos de e-mail dizem o que a linha de log diz: a caixa de correio visada, o protocolo (SMTP, submission, IMAP, POP3, ManageSieve, Roundcube), o método de login, as tentativas do endereço e, nos testes de relay, o destinatário e seu domínio. Um login de e-mail com falha é um `warning`; a partir da quinta falha do mesmo endereço em 5 minutos, o evento é `critical` e o endereço é banido. Sem um log de e-mail do syslog (`/var/log/mail.log`, `/var/log/maillog`), como no Debian 12+ e no Fedora sem rsyslog, o Postfix e o Dovecot são lidos do journal do systemd. Em todo servidor, com ou sem painel de hospedagem, os banimentos de banco de dados contam só os logins com falha: uma conexão interrompida (MySQL `Aborted connection`, PostgreSQL `could not receive data from client`) é reportada no máximo uma vez a cada 5 minutos por endereço, nunca banida. Nunca são banidos por logins com falha no banco, nem pelo país: desde o primeiro minuto, os clientes que o próprio banco de dados autoriza (os endereços e faixas dos hosts das contas do MySQL/MariaDB, incluídas as bloqueadas ou expiradas, e do `pg_hba.conf`), no cPanel/WHM os Additional MySQL Access Hosts, e a whitelist; depois de 3 dos últimos 7 dias, os clientes habituais que mantêm uma conexão aberta por 2 minutos ou mais (um pool de conexões, uma réplica; portas publicadas pelo Docker incluídas). Todos os outros, como uma aplicação autorizada só por um grant `%`, precisam da whitelist. Uma aplicação com a senha errada é reportada como `not_banned`
- **Bancos de dados expostos** — MySQL/MariaDB, PostgreSQL, Redis e MongoDB escutando em todos os endereços (`0.0.0.0`, `[::]`) ou em um endereço público, lidos da tabela de sockets do kernel ao iniciar e a cada 10 minutos; o evento indica o endereço e é enviado de novo só quando ele muda
- **Compatível com Docker** — encontra os logs dos containers web e protege as portas publicadas (`DOCKER-USER`)
- **Bloqueio por país** no painel (requer `ipset`). O agente baixa o banco de países do seu painel ([DB-IP](https://db-ip.com) IP to Country Lite, CC BY 4.0) só enquanto houver um país bloqueado, no máximo uma vez por dia. A lista de permitidos, os endereços do próprio servidor e as sessões SSH com login feito quando um país é bloqueado nunca são bloqueados (uma conexão que ainda tenta fazer login, como um ataque de força bruta, não conta). [Bloqueio por país](https://infrafence.com/pt-br/documentacao/bloqueio-por-pais)
- **Painéis de hospedagem reconhecidos** (24, por ex. cPanel/WHM, Plesk, DirectAdmin, CyberPanel, HestiaCP, Coolify, Easypanel) e **LiteSpeed / OpenLiteSpeed** — o InfraFence nunca altera uma configuração gerenciada por um painel ou pelo LiteSpeed
- **Modo monitor** — detecta tudo, não bloqueia nada: os bans automáticos já ativos são suspensos e voltam com a Proteção se não tiverem expirado; os que você mesmo adicionou continuam ativos
- **Métricas do sistema** — CPU, memória, disco e rede

---

## Além da detecção

O que o InfraFence acrescenta aos detectores acima, cada um com sua página na [documentação](https://infrafence.com/pt-br/documentacao):

- **Hardening, vulnerabilidades e pontuação de segurança** — cerca de 40 verificações de hardening, com correção em um clique para as seguras; as vulnerabilidades conhecidas (CVE) dos pacotes instalados por risco real: primeiro as já exploradas por atacantes (CISA KEV), depois pela probabilidade de exploração (EPSS); uma pontuação de segurança de 0 a 100. As verificações de SSH leem a configuração que o sshd usa de fato (`sshd -T`, ou os arquivos na ordem do sshd) e indicam o arquivo e a linha que definem cada valor: um arquivo em `sshd_config.d`, como o `50-cloud-init.conf` do cloud-init, prevalece sobre o `sshd_config`. As correções de SSH nunca alteram o `sshd_config`: vão em um arquivo lido primeiro e são desfeitas se o sshd continuar usando outro valor. [Hardening e vulnerabilidades](https://infrafence.com/pt-br/documentacao/hardening-e-vulnerabilidades)
- **Hardening do PHP** — encontra configurações arriscadas do PHP em cada runtime e pool, e corrige as seguras. As correções vão num arquivo do próprio InfraFence (`zz-infrafence-hardening.ini`), são verificadas e desfeitas se um site parar de responder; `cgi.fix_pathinfo` e `disable_functions` precisam de aprovação. O agente também vigia a configuração do PHP e informa um valor arriscado assim que ele aparece. É hardening e vigilância da configuração: nada é carregado no PHP, e não é uma proteção que roda dentro das suas aplicações. [Hardening do PHP](https://infrafence.com/pt-br/documentacao/hardening-e-vulnerabilidades#php-hardening)
- **Feche portas expostas, bloqueie destinos perigosos** (Pro · AutoMode) — cada mudança é verificada e desfeita se quebrar algo. O tráfego de saída nunca é bloqueado para um endereço com login feito por SSH; uma conexão SSH sem login não protege ninguém. Um destino com o qual o servidor fala regularmente (em 3 dos últimos 7 dias, como a API de um cliente) nunca é bloqueado automaticamente quando aparece em uma lista de ameaças: o bloqueio espera a sua aprovação. Uma porta de banco de dados ou de administração nunca é fechada enquanto um dos seus clientes habituais não estiver na sua whitelist: um endereço conectado em 3 dos últimos 7 dias (o agente olha as conexões estabelecidas uma vez por minuto, somente leitura) ou, no cPanel/WHM, um Additional MySQL Access Host, que conta desde o primeiro minuto. O aprendizado leva alguns dias: em um servidor novo, coloque na whitelist seus servidores de aplicação e de backup e comece no modo de monitoramento. [Portas e bloqueio de saída](https://infrafence.com/pt-br/documentacao/portas-e-bloqueio-de-saida)
- **Patches virtuais para vulnerabilidades exploradas** (Pro · AutoMode) — uma regra ModSecurity específica protege o software vulnerável até você instalar a atualização; Apache com ModSecurity. Magento e Adobe Commerce estão cobertos (CosmicSting, CVE-2024-34102; SessionReaper, CVE-2025-54236), e as instalações Magento encontradas nas raízes web aparecem com a versão no inventário de software, para que o painel verifique também as vulnerabilidades delas. [Patches virtuais](https://infrafence.com/pt-br/documentacao/patches-virtuais)
- **Modo de emergência** — um botão vermelho: por 24 horas o InfraFence responde sozinho ao ataque, com o mesmo catálogo seguro e os mesmos limites do AutoMode (a partir do Basic). [Modo de emergência](https://infrafence.com/pt-br/documentacao/modo-de-emergencia)
- **Alertas** por e-mail, Slack, Discord, Telegram ou webhook, mais um resumo semanal por e-mail. [Alertas](https://infrafence.com/pt-br/documentacao/alertas)
- **Análise com IA** — uma análise instantânea de cada incidente em todos os planos, calculada no painel; uma análise com IA e correções seguras em um clique a partir do Pro. [Eventos e atividade](https://infrafence.com/pt-br/documentacao/eventos-e-atividade)
- **Rede InfraFence e mapa de ataques** — compartilhar é opcional: endereços que atacam vários clientes são sinalizados, e os números da rede só aparecem onde 3 ou mais organizações contribuíram. [A rede InfraFence](https://infrafence.com/pt-br/documentacao/rede-infrafence) · [Mapa de ataques](https://infrafence.com/pt-br/documentacao/mapa-de-ataques)
- **Selo de monitoramento** — o selo “Monitorado pelo InfraFence” leva a uma página de transparência pública com o horário da última verificação, os ataques bloqueados nos últimos 30 dias e as proteções ativas. Para provar que o domínio é servido pelo seu servidor, o agente coloca um arquivo de verificação, `/.well-known/infrafence-verification.txt`, na raiz de documentos do site, e o remove quando o selo é desativado. Um site em um container atrás de um proxy reverso (Coolify, Traefik, Caddy) não tem raiz de documentos no host: o agente não escreve nada ali e o painel verifica o domínio com um registro DNS TXT, `_infrafence.<domínio>`. Não é um certificado. [Selo de monitoramento](https://infrafence.com/pt-br/features#trust-badge) · [Ver um exemplo de página de transparência](https://infrafence.com/pt-br/trust/demo)
- **Proteção mesmo com o painel inacessível** — bans, whitelist e bloqueios por país continuam valendo, novos ataques continuam sendo banidos e os eventos esperam numa fila. Os eventos de ataque podem ocupar no máximo quatro quintos dela e são descartados primeiro, de modo que uma enxurrada nunca empurra para fora os eventos de malware, quarentena, atualização ou do agente; quando a parte deles está cheia, os de um mesmo tipo e endereço dentro de um minuto são fundidos em um só com `aggregated_count` e `aggregated_since`. A partir da 1.0.53, após 30 segundos sem o painel os eventos vão para um journal em disco (`/var/lib/infrafence/event-journal`, somente root), então uma queda de dias ou semanas, ou uma reinicialização nesse meio-tempo, não perde nenhum deles; quando o painel volta, eles são enviados na ordem original, 100 por vez, enquanto os novos eventos urgentes vão primeiro. O journal ocupa no máximo 256 MB e nunca mais de 5% do espaço livre do seu disco; quando está cheio, os eventos de ataque são fundidos e depois os mais antigos são descartados, nunca os eventos de malware, quarentena, atualização ou do agente, e um evento de aviso informa o que foi descartado e fundido. [Quando o painel está inacessível](https://infrafence.com/pt-br/documentacao/painel-inacessivel)
- **Ao lado do CSF e de outras ferramentas** — o InfraFence fica nas próprias chains e nunca altera os arquivos do CSF nem as regras de outra ferramenta; depois de um `csf -r` ele recoloca as próprias regras em poucos segundos. [Coexistência com outras ferramentas de segurança](https://infrafence.com/pt-br/documentacao/coexistencia) Ao lado do Imunify360, que recria suas regras a cada minuto e coloca as próprias chains primeiro, o InfraFence recoloca o seu salto na frente em poucos segundos (esperado: registrado uma vez por hora, nunca um alerta) e também descarta os seus banimentos na tabela raw, antes das chains do Imunify360, então eles valem nesse meio-tempo. Um ruleset salvo enquanto o agente está rodando (`netfilter-persistent save`, `service iptables save`, HestiaCP) é restaurado no boot: o `infrafence-ipsets.service` cria os ipsets do agente, vazios, antes da restauração.
- **Plugin para cPanel & WHM** (disponível) **, plugin para DirectAdmin** (disponível) **e extensão para Plesk** (disponível), incluídos nos planos Basic, Pro e AutoMode e no teste gratuito — status da proteção, bans, achados, eventos e varreduras por site dentro do painel de hospedagem. [cPanel & WHM](https://infrafence.com/pt-br/integracoes/cpanel-whm) · [Painéis de hospedagem](https://infrafence.com/pt-br/documentacao/paineis-de-hospedagem) · [Plugin WHM](https://infrafence.com/pt-br/documentacao/plugin-whm)

---

## Seguro em servidores de produção

- **Verifica antes de alterar** — `infrafence-agent preflight` é uma verificação somente leitura do servidor (firewall e outras ferramentas de segurança, servidores web, painéis de hospedagem, gerência de configuração, operações de pacotes, recursos). O instalador a executa antes de alterar qualquer coisa; o agente, ao iniciar e diariamente.
- **Seu acesso SSH é conhecido desde o primeiro minuto** — ao iniciar e uma vez por dia o agente lê, somente leitura e com limites fixos, os logins SSH bem-sucedidos dos últimos 30 dias dos logs de autenticação (inclusive os rotacionados e compactados), do journal do serviço SSH e do `wtmp`. Esses endereços, e cada login visto depois, nunca são banidos pelo agente (força bruta, varredura de portas, país, listas de ameaças, banimentos do painel ou da rede InfraFence) e aparecem no painel. Um login mais antigo do que os logs guardam é desconhecido: a garantia continua sendo a whitelist. Contas de deploy e de automação (um usuário que entrou de mais de 10 redes em 30 dias, ou listado no painel) não protegem nenhum endereço. [Logins SSH conhecidos](https://infrafence.com/pt-br/documentacao/ssh-e-forca-bruta#known-ssh-logins)
- **Um cliente que acabou de entrar não é banido na primeira suspeita** — um endereço com um login bem-sucedido no cPanel, WHM, webmail (o do cPanel), DirectAdmin, e-mail (Dovecot, SMTP autenticado no Exim e no Postfix) ou FTP nos últimos 7 dias é reportado, mas não banido, por um programa de e-mail esquecido com uma senha antiga, uma rajada de 404 ou logins com falha no SSH, no banco de dados ou no site; os banimentos do AutoMode e da rede também esperam. Os detalhes do evento dizem `not_banned: customer_login`. Não é um passe livre: web shell, injeção de código ou SQL, busca por arquivos de configuração e scanners são banidos na hora, e a proteção termina após logins com falha em um dia em 5 contas que nunca entraram a partir desse endereço, 300 logins com falha em uma hora, ou a terceira detecção de outro tipo em um dia. Países bloqueados, listas de ameaças e suas regras de firewall continuam valendo. Só contam os logs em que seus clientes não podem escrever; os logins em servidores de e-mail e FTP que registram via syslog são lidos do journal do systemd. Plesk: logins de e-mail e FTP, ainda não os do painel.
- **Os clientes dos seus bancos de dados não ficam de fora** — em todo servidor, a partir do agente 1.0.43, o watcher de banco de dados nunca bane os clientes que o seu banco autoriza por endereço (hosts das contas do MySQL/MariaDB, `pg_hba.conf`) nem os Additional MySQL Access Hosts do WHM, desde o primeiro minuto, nem, depois de 3 dias, um cliente habitual que mantém uma conexão aberta, por mais logins que falhem; uma conexão interrompida nunca conta para um banimento. Coloque na whitelist qualquer outro cliente, como uma aplicação autorizada só por um grant `%`
- **Padrões conservadores** — alterações no servidor web e bloqueio de entrada por listas de ameaças ficam desligados até você ativá-los; as atualizações do agente ficam em “Apenas notificar” até você escolher a instalação automática, que depois só acontece dentro da sua janela de atualização (por exemplo 02:00-05:00 no seu fuso horário; uma atualização pedida com “Instalar agora” e uma versão de segurança são instaladas na hora), e só são instaladas versões assinadas com cosign.
- **IPv6 como IPv4** — a partir da 1.0.49 bans, whitelist, listas de ameaças, países bloqueados, bots bloqueados (portas web), portas fechadas, destinos bloqueados e suas regras de firewall valem também em IPv6, nas mesmas chains do `ip6tables` (iptables-legacy ou iptables-nft) com sets próprios (`infrafence-bans6`, `infrafence-allow6`, `infrafence-threat6`, `infrafence-geo-xx6`, `infrafence-webblock6`, `infrafence-egress6`). Neighbour discovery, "packet too big", loopback e origens privadas sempre passam. **Uma regra sem endereço de origem que bloqueia vale para IPv4 e IPv6; uma regra sem origem que permite fica só em IPv4**, assim uma atualização nunca abre uma porta em IPv6: para abri-la em IPv6, dê à regra uma origem IPv6. Em IPv6 uma regra que bloqueia todos poupa a whitelist e os endereços com uma sessão SSH aberta ou um login SSH que o agente protege. Em um servidor sem IPv6 ou com IPv6 desativado nada muda e nada falha; lá um ban IPv6 é recusado em vez de aparecer como ativo. Sem um `ipset` que o `ip6tables` possa usar, bans e destinos bloqueados IPv6 são uma regra cada, e listas de ameaças e países valem só em IPv4.
- **Chains de firewall próprias** — cada regra fica nas chains `INFRAFENCE` do agente, chamadas a partir de `INPUT` (e `DOCKER-USER`), reconstruídas de forma atômica e restauradas automaticamente em poucos segundos se outra ferramenta (ufw, firewalld, CSF) as remover. Se uma ferramenta reescreve as mesmas regras em intervalos fixos, elas são restauradas toda vez, mas resumidas uma vez por hora, não notificadas a cada minuto. Suas regras existentes nunca são alteradas. IPs na whitelist são isentos, nunca liberados.
- **Desinstalação limpa** — remove o agente e tudo o que ele adicionou: chains de firewall, alterações no servidor web, o serviço. Se um ruleset salvo ainda contém as chains do InfraFence, ele o indica junto com o comando para salvá-lo de novo.

---

## Como funciona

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

O agente **nunca bane** IPs reservados ou privados, os endereços do próprio servidor, o endereço do painel ou IPs na whitelist — mesmo que seja solicitado.

---

## Instalação

### Linux

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --token <YOUR_TOKEN>
```

| Opção | Efeito |
|---|---|
| `--dry-run` | Verifica o servidor e mostra o plano; não altera nada. Não precisa de token |
| `--no-ipset` | Não instala o `ipset` (os bans continuam funcionando, até 500; o bloqueio por país e por listas de ameaças precisa dele) |
| `--fips` | Executa o agente em modo FIPS 140-3 ([FIPS 140-3](#fips-140-3)); mantido em novas execuções e atualizações, `--no-fips` o desativa |
| `--skip-checksum` | **Inseguro.** Instala mesmo quando o checksum ou a assinatura da release não podem ser baixados (o binário não é verificado de forma alguma). Só para uma rede que bloqueia os arquivos `.sha256` e `.sig` e nada mais |
| `--uninstall` | Remove o agente e tudo o que ele adicionou |

O agente é baixado só do GitHub Releases, e o instalador para se o checksum ou a assinatura da versão estiver faltando ou não bater. O certificado raiz do Let's Encrypt que pode ser necessário (ISRG Root X1) vem embutido no script, com uma impressão digital fixa, em vez de ser baixado. [O que o instalador faz](https://infrafence.com/pt-br/documentacao/o-que-o-instalador-faz)

**Requisitos:** x86-64 ou ARM64, acesso root, `iptables`; systemd, upstart ou sysvinit. O instalador usa `apt`, `dnf` ou `yum` para dependências ausentes e instala o `ipset` apenas quando a verificação do servidor diz que é seguro.

**Testado antes de cada versão** em 15 distribuições: Ubuntu 20.04, 22.04, 24.04 e 26.04, Debian 12 e 13, Rocky Linux 8 e 9, AlmaLinux 8 e 9, CentOS Stream 9, Oracle Linux 9, Fedora 41 e 42, Amazon Linux 2023. Em cada uma roda o instalador real, detecta um ataque de força bruta SSH, bane o endereço no firewall e desinstala sem deixar rastros. Outras distribuições das famílias Debian e RHEL costumam funcionar: rode antes o instalador com `--dry-run`. Veja [Distribuições suportadas](https://infrafence.com/pt-br/documentacao/distribuicoes-suportadas).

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

Imagem multiarquitetura (amd64 + arm64) publicada a cada release. Um stack para Docker Swarm está em [docker-compose.swarm.yml](docker-compose.swarm.yml).

### Kubernetes

Crie uma chave de cluster no dashboard (Configurações → Kubernetes) e depois:

```bash
helm install infrafence-agent oci://ghcr.io/infrafence/charts/infrafence-agent \
  --namespace infrafence --create-namespace \
  --set apiKey="IFK-..." --set clusterName="production"
```

Cada nó se registra como um servidor. Todos os valores, atualizações e GitOps: [Kubernetes](https://infrafence.com/pt-br/documentacao/kubernetes) na documentação, e o [README do chart](charts/infrafence-agent/README.md).

### Desinstalação

```bash
curl -fsSL https://github.com/infrafence/infrafence-agent/releases/latest/download/install.sh | sudo bash -s -- --uninstall
```

---

## Firewalls OPNsense

O mesmo painel também protege uma rede a partir do firewall OPNsense que fica na frente dela. O firewall se conecta como um servidor, com o próprio token de instalação.

O plugin `os-infrafence` instala o agente no firewall. Ele preenche só as próprias tabelas pf (bans, feed de ameaças, países bloqueados), atrás de regras que só bloqueiam, nas interfaces que você escolher; nunca adiciona uma regra pass e nunca altera suas regras nem o `config.xml`. Ele lê o log do firewall, o Suricata, os logins por SSH, na GUI e por VPN, e verifica a configuração do firewall somente leitura. Em Aprendizado ele reporta e não bloqueia nada; nunca bloqueia endereços privados, os endereços e as redes do próprio firewall, gateways, servidores DNS, peers de VPN, o painel, os endereços de onde os administradores fizeram login nem a lista de permitidos.

**Suportados:** OPNsense 26.1 e 26.7, amd64 e aarch64.

No painel, abra **Servidores → Adicionar servidor → OPNsense** para obter o token e depois, no firewall, como root (via SSH ou em *Diagnostics → Command Prompt*):

```sh
fetch -o - https://pkg.infrafence.com/opnsense-install.sh | sh
```

Ele confere a chave do repositório com a impressão digital embutida no script, adiciona o repositório assinado da InfraFence e instala o plugin; as atualizações chegam depois por *System → Firmware*, como em qualquer plugin. Abra *Services → InfraFence*, escolha as interfaces, cole o token e conecte. Ao desinstalar o plugin, suas tabelas são esvaziadas e seus aliases removidos. Detalhes: [OPNsense](https://infrafence.com/pt-br/documentacao/opnsense).

---

## Configuração

Quase tudo é configurado no painel e chega aos servidores em cerca de um segundo: limites de força bruta, duração dos bans, modo monitor, regras do WAF, escolhas de bots, whitelist, países bloqueados, agenda das varreduras de malware, inspeção DNS, alterações no servidor web, bloqueio por listas de ameaças, atualizações automáticas. Referência completa: [Configuração](https://infrafence.com/pt-br/documentacao/configuracao).

No servidor:

| Variável de ambiente | Efeito |
|---|---|
| `AUTH_LOG_PATH` | Arquivo de log do SSH lido no lugar do journal do systemd (padrão: o journal em sistemas com systemd; senão, `/var/log/auth.log` ou `/var/log/secure`) |
| `WEB_LOG_PATH` | Logs de acesso web, separados por vírgula (padrão: detectados a partir de nginx, Apache, LiteSpeed, Caddy, HAProxy, Traefik, painéis, Docker) |
| `MAIL_LOG_PATH`, `DB_LOG_PATH`, `FTP_LOG_PATH` | Substituem os logs de e-mail, banco de dados e FTP detectados |
| `MODSEC_AUDIT_LOG` | Log de auditoria do ModSecurity |
| `GEOIP_DB_PATH` | Banco de países (formato MaxMind DB) usado no lugar do baixado do painel em `/etc/infrafence/geoip-country.mmdb`; se definido, nada é baixado |
| `INFRAFENCE_CONFIG` | Arquivo de configuração do agente (padrão `/etc/infrafence/config.json`) |

Defina-as com `sudo systemctl edit infrafence-agent` (`[Service]` → `Environment=...`) e reinicie o serviço.

**Labels do Docker** nos seus containers: `infrafence.monitor` (`true`/`false`), `infrafence.log-path` (caminhos no host), `infrafence.domain` (domínios). A partir da 1.0.35 o agente também lista os domínios dos containers atrás de um proxy reverso, só lendo os labels que o próprio proxy lê: `traefik.http.routers.<nome>.rule` do Traefik (`Host(...)`; `HostRegexp` é ignorado) e os endereços de site `caddy` / `caddy_<n>` do Caddy. Assim o Coolify (`coolify-proxy`, Traefik ou Caddy) funciona sem adicionar labels. Eles são atualizados a cada 2 minutos e enviados com o heartbeat; o agente nunca executa nada dentro do container do proxy.

**Traefik, Caddy, HAProxy e servidores web em containers.** As mesmas regras também leem o log de acesso do Traefik (JSON ou o formato padrão do Traefik), do arquivo definido com `--accesslog.filepath` (encontrado a partir do comando, do ambiente ou do arquivo de configuração estática do container e das suas montagens) ou da saída do container; o log de acesso JSON do Caddy (`log { output file ... }` no Caddyfile do host, ou a saída de um container Caddy); o log HTTP do HAProxy (`option httplog`) em `/var/log/haproxy.log`; e a saída dos containers nginx, Apache (httpd, WordPress) e LiteSpeed que publicam a porta 80/443, ou que ficam atrás de um proxy cujo log não é lido. Atrás de um container proxy, o cliente é tirado do `X-Forwarded-For` só para as requisições que vêm do endereço do próprio proxy. Nos logs JSON do Traefik e do Caddy, o cliente é o endereço que se conectou (`ClientAddr`, `remote_ip`); o cliente que o proxy tirou de um cabeçalho encaminhado (`ClientHost`, `client_ip`) só é usado para uma conexão vinda de um endereço de rede privada (um balanceador de carga na frente) ou de um edge da Cloudflare, e então só o endereço que esse salto adicionou (o mais à direita do `X-Forwarded-For`). Um endereço edge da Cloudflare nunca é banido: o visitante é tirado do `CF-Connecting-IP`, e uma requisição sem esse cabeçalho é ignorada. Tudo é somente leitura, pela API do Docker; o agente nunca altera a configuração de um proxy. O Traefik não grava log de acesso por padrão, nem o do Coolify: então o agente registra uma vez no log o que adicionar e informa isso no heartbeat, para o painel mostrar. No Coolify, abra **Servers › seu servidor › Proxy › Configuration**, adicione estas linhas ao `command` do proxy, salve e reinicie o proxy:

```yaml
      - '--accesslog=true'
      - '--accesslog.format=json'
      - '--accesslog.filepath=/traefik/access.log'
      - '--accesslog.fields.headers.names.User-Agent=keep'
```

No host o arquivo é `/data/coolify/proxy/access.log` e o Coolify não faz a rotação: adicione uma regra do logrotate com `copytruncate`. Atrás da Cloudflare adicione também `--accesslog.fields.headers.names.Cf-Connecting-Ip=keep`. Em outros casos (Dokploy, Traefik sozinho) bastam `--accesslog=true`, `--accesslog.format=json` e a linha do User-Agent: o agente lê a saída do container.

**Comandos:** `infrafence-agent preflight [--json]` (verificação do servidor somente leitura), `infrafence-agent status [--json]` (status local, veja abaixo), `infrafence-agent version` (versão instalada), `infrafence-agent check`, `infrafence-agent uninstall --clean`. Todos os comandos: [Referência de comandos](https://infrafence.com/pt-br/documentacao/referencia-de-comandos).

**Quando o painel está inacessível** (a partir da 1.0.53), o agente continua protegendo com a última cópia que recebeu, por mais antiga que seja: bans, whitelist, países bloqueados, modo monitor, regras de firewall, configurações do WAF, política de bots, assinaturas de malware e agenda das varreduras, os feeds de ameaças, as listas de bots, o banco de dados de países e as regras YARA. Cada uma é guardada em disco (0600, substituída de forma atômica), carregada de novo na inicialização sem rede e substituída apenas por uma cópia mais recente, nunca descartada por ser antiga. Os eventos entram na fila e são enviados quando o painel volta; os bans feitos nesse meio-tempo são reportados então. `sudo infrafence-agent status` mostra se o painel está acessível (ou desde quando não está), a última sincronização e o último heartbeat, os bans (próprios e do painel), a whitelist, os países, a fila de eventos e a idade de cada lista; `--json` dá o mesmo em JSON. Código de saída: 0 tudo certo, 1 offline ou degradado (uma lista desatualizada, proteção desligada, o agente parado), 2 sem arquivo de status. O agente o grava a cada 30 segundos em `/var/lib/infrafence/status.json` (OPNsense: `/var/db/infrafence/status.json`). Após 15 minutos sem o painel ele registra um `WARNING` no journal, um lembrete no máximo a cada 6 horas e, na recuperação, uma linha com a duração da queda e o que foi feito localmente. Duas chaves opcionais em `/etc/infrafence/config.json` (OPNsense: `/usr/local/etc/infrafence/config.json`), lidas na inicialização:

| Chave | Efeito |
|---|---|
| `offline_alert_after_minutes` | Minutos sem o painel antes do aviso (padrão 15, de 1 a 10080) |
| `offline_alert_command` | Caminho absoluto de um executável rodado no aviso, em cada lembrete e na recuperação: sem shell, sem argumentos, limite de 30 segundos. Deve ser um arquivo regular de propriedade do root e que mais ninguém possa gravar; caso contrário, é recusado (e registrado no log). Seu ambiente: `INFRAFENCE_EVENT` (`offline`, `offline_reminder`, `online`), `INFRAFENCE_AGENT_ID`, `INFRAFENCE_HOSTNAME`, `INFRAFENCE_OFFLINE_SINCE`, `INFRAFENCE_OFFLINE_SECONDS`, `INFRAFENCE_LOCAL_BANS`, `INFRAFENCE_EVENTS_QUEUED`, `INFRAFENCE_EVENTS_DROPPED`; nunca o token do agente. Padrão: nenhum |

Detalhes: [docs/offline.md](docs/offline.md).

**Servidores air-gapped** (a partir da 1.0.54 no Linux, da 1.0.55 nos firewalls OPNsense): `install.sh --standalone --binary <arquivo> [--policy <arquivo>]` instala sem token nem rede (modo monitor até você definir uma política). Com `"standalone": true` e uma `policy` local no `config.json`, o agente nunca contata o painel, o GitHub nem nenhum fornecedor de listas; os eventos vão para o journal e para um `alert_command` opcional. Listas, assinaturas, regras YARA, o banco de países e as atualizações do agente chegam como pacotes offline assinados com Ed25519: `sudo infrafence-agent bundle verify|import <arquivo>.ifbundle` verifica tudo antes de mudar qualquer coisa e recusa downgrades. Nos agentes standalone, importar listas exige uma licença offline assinada (`infrafence-agent license install|show`); sem ela, a proteção e as atualizações do binário continuam. `infrafence-agent policy check` verifica uma política. No OPNsense, `opnsense-install.sh --standalone --repo <cópia do repositório> [--policy <arquivo>]` instala a partir de uma cópia local assinada do repositório de pacotes, a política vai para as tabelas pf do firewall e os pacotes offline trazem o pacote do agente (`bundle build --pkg`, o pacote da release com a sua assinatura, verificada antes que o pkg o leia), instalado com o pkg e revertido se o novo agente não iniciar. Detalhes: [docs/airgapped.md](docs/airgapped.md).

**Malha entre agentes** (a partir da 1.0.54, desligada por padrão): agentes na mesma rede compartilham os bans diretamente, sem o painel, então um atacante banido em um servidor é banido nos outros em segundos, inclusive durante uma queda do painel ou em um ambiente isolado (air-gapped). Cada agente lista seus pares (`host:porta`, sem descoberta automática) e um arquivo de chave compartilhada na seção `mesh` de `/etc/infrafence/config.json`; crie a chave com `sudo infrafence-agent mesh keygen --out /etc/infrafence/mesh.key` e copie-a para cada par (root, permissão 0600). Os pares se comunicam pela **porta TCP 27946** (abra-a só entre eles; o agente nunca a abre). Cada mensagem é autenticada com HMAC-SHA256, com uma janela de relógio de ±120 segundos e proteção contra repetição; só os endereços dos pares configurados podem se conectar. Um ban recebido de um par passa pelas mesmas verificações e pelo mesmo caminho dos bans do próprio agente (whitelist, endereços privados e próprios, os do painel e dos pares, logins SSH e de clientes recentes, os resolvedores DNS, servidores NTP, gateways e conexões de saída do servidor, CDNs, saídas de VPN compartilhadas, crawlers verificados, modo monitor), com limites por par e no total e no máximo 24 horas, e é reportado como `mesh:<motivo>`. `sudo infrafence-agent mesh status [--json]` mostra os pares, o último contato e as contagens de enviados/recebidos/rejeitados. A malha é um recurso Enterprise: a partir da versão seguinte à 1.0.54 ela só inicia com uma licença instalada que inclua `mesh` (`sudo infrafence-agent license install <arquivo>`), e uma licença expirada nunca para uma malha em execução, apenas avisa. Detalhes: [docs/mesh.md](docs/mesh.md).

**Painéis de hospedagem (cPanel/WHM, Plesk, DirectAdmin):** os plugins dos painéis executam `infrafence-agent panel <command> --json` como root e leem um objeto JSON do stdout (`{"ok": true, ...}` ou `{"ok": false, "error": "<code>", "message": "..."}`, código de saída 0 só quando ok). Comandos: `status`, `bans [--limit N]`, `unban <ip>`, `allow <ip> [--note ...]`, `allowlist`, `disallow <ip>`, `findings [--limit N]`, `events [--limit N] [--since 24h]`, `coexistence`, `sites`, `scan <document root>`, `map [--hours 24|168]`, `score`, `ssh-logins [--limit N]`, `db-clients`; os que alteram algo exigem `--actor <usuário do painel>` e são informados ao painel do InfraFence como eventos com origem `panel`. O comando fala com o agente em execução por `/run/infrafence/panel.sock` (só root, modo 0600, nenhuma porta de rede); sem o agente em execução ele responde mesmo assim, com `"agent_running": false`. Os plugins são para os planos Basic, Pro e AutoMode (agente 1.0.34 ou mais recente): `status` sempre responde, com `"entitled"` e `"entitlement"` (`ok`, `plan_required`, `unpaid`, `unknown`); qualquer outro comando responde só esse erro, sem dados, quando a organização não tem direito (um plano sem os plugins, a proteção desligada após 24 horas de recusa, ou um plano ainda desconhecido). O plano da última sincronização bem-sucedida é mantido entre reinícios, então uma queda do painel do InfraFence não esvazia o plugin. `map` (os ataques a este servidor por país e categoria) e `score` (sua pontuação de segurança e a tendência de 30 dias) vêm do painel do InfraFence, exigem o agente 1.0.33 ou mais recente e ficam em cache no agente: no máximo uma requisição a cada 5 minutos para o mapa e a cada 15 minutos para a pontuação, com `"stale": true` quando o painel não pode ser alcançado. Todos os campos de cada resposta: [docs/panel-json.md](docs/panel-json.md) (em inglês).

**Aberto ou resolvido:** cada evento de problema que o agente informa (uma porta de banco de dados exposta, um arquivo de sistema alterado, uma configuração de PHP arriscada, malware...) traz `details.subject` (`port:tcp/3306`, `file:/etc/passwd`...). A partir da 1.0.34, `panel events` e `panel findings` dizem se cada problema ainda está `open` ou `resolved` (`subject`, `state`, `resolved_at`, `resolved_how`): resolvido no painel do InfraFence, ou corrigido pelo próprio agente (uma porta fechada pelo firewall dele, uma correção aplicada e verificada, um arquivo em quarentena, um pacote atualizado). Uma porta de banco de dados que o firewall do agente fecha não é mais informada como exposta quando o agente reinicia. Detalhes: [docs/panel-json.md](docs/panel-json.md#problems-and-resolution) (em inglês).

**Quem chega ao servidor, detalhes dos eventos:** a partir da 1.0.41, `panel ssh-logins [--limit N]` lista os endereços com um login SSH nos últimos 30 dias (usuários, primeiro e último login, número, lidos dos logs e/ou vistos ao vivo, país quando o banco de países do agente o conhece) e `panel db-clients` os clientes habituais das portas de banco de dados, cache e administração (vistos em 3 ou mais dos últimos 7 dias, primeira e última vez) e os declarados (os Additional MySQL Access Hosts do cPanel); para cada um diz se está agora na lista de permitidos deste servidor (`allowed`). Cada login SSH diz também se a proteção de logins protege o endereço (`protected`) e, se não, por quê (`not_protected`: só usuários de serviço SSH entraram a partir dele). Os dois respondem no servidor, a partir das listas que o agente já mantém, sem consultar o painel do InfraFence. `panel events` também traz, para cada evento, os `details` que os plugins mostram: a caixa de e-mail, o protocolo, o método de login e as tentativas de um ataque ao e-mail, a CVE, o tipo de ataque, o conjunto de regras e o site de um bloqueio WAF, o banco de dados e os endereços de um banco exposto (`bind_address`). Detalhes: [docs/panel-json.md](docs/panel-json.md#ssh-logins) (em inglês).

**Versão do plugin:** o plugin do painel é atualizado pelo dashboard (Plugins de painéis), não junto com o agente. A partir da 1.0.35 o agente lê a versão do plugin do WHM instalado (somente leitura: `/usr/local/share/infrafence-whm/VERSION`, senão o pacote `infrafence-whm`; na inicialização, no máximo uma vez por hora e de novo assim que o arquivo VERSION muda) e a envia com o heartbeat (`panel_plugin`). `panel status` a mostra como `plugin_installed`, ao lado de `plugin_latest`, a versão mais recente que o dashboard envia na sincronização, para que o plugin possa avisar quando há uma atualização. A partir da 1.0.50 ele faz o mesmo com o plugin do DirectAdmin (`/usr/local/directadmin/plugins/infrafence/VERSION`, sem pacote) e, a partir da 1.0.58, com a extensão do Plesk (`/usr/local/psa/admin/plib/modules/infrafence/VERSION`). Detalhes: [docs/panel-json.md](docs/panel-json.md#status).

---

## Ainda não disponível

Lista honesta do que ainda não existe:

- **Padrões de detecção SSH por servidor** a partir do painel

Estamos trabalhando nisso; o [changelog](CHANGELOG.md) informa quando chegam.

---

## Arquitetura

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

O agente é um único binário Go estático (~9 MB, sem dependências), executado como serviço systemd (ou upstart/sysvinit) ou como container Docker. No servidor de demonstração usa cerca de 25 MB de memória e menos de 1% de CPU.

---

## Segurança e confiança

| | Detalhe |
|---|---|
| **Código disponível** | O agente tem licença BSL 1.1: gratuito em produção nos seus servidores e nos dos seus clientes, totalmente transparente, e você pode revisar cada linha antes de instalar. |
| **O que ele lê** | Logs do sistema e do servidor web, os arquivos dos sites para a varredura de malware (incluindo `.env` e arquivos de configuração), posts e usuários do WordPress para a varredura WordPress, e o tráfego DNS e as conexões de rede do servidor. |
| **O que ele envia** | Apenas eventos de segurança: IP do atacante, tipo, horário e os detalhes necessários para entendê-los — para um ataque web, a linha de log que o disparou; para um malware, o caminho do arquivo e o texto encontrado. Logs e arquivos completos nunca saem do seu servidor. Sem telemetria, sem compartilhamento com terceiros. |
| **Firewall** | Suas próprias chains `INFRAFENCE`; suas regras existentes nunca são alteradas. |
| **Binários assinados** | Cada release é compilado pelo GitHub Actions com assinaturas [Cosign](https://github.com/sigstore/cosign) e [atestado de proveniência](https://github.com/infrafence/infrafence-agent/attestations). |
| **Desinstalação limpa** | `install.sh --uninstall` remove o agente e tudo o que ele adicionou. |
| **FIPS 140-3** | O agente usa um módulo criptográfico validado FIPS 140-3 (o Go Cryptographic Module v1.26.0, certificado CMVP #5581); o modo FIPS é opcional. Veja abaixo. |

Detalhes em [SECURITY.md](SECURITY.md).

### FIPS 140-3

As builds de release (Linux amd64 e arm64, as builds e a imagem para Kubernetes e a build FreeBSD/OPNsense) são compiladas com o **Go Cryptographic Module v1.26.0** congelado (snapshot `v1.26.0-cd900eea`, Go 1.27.5 ou posterior), certificado NIST CMVP [#5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581): o agente usa um módulo criptográfico validado FIPS 140-3. O modo FIPS vem **desligado por padrão**, então o agente se comporta como antes; para ligá-lo:

| Instalação | Opção |
|---|---|
| Linux (`install.sh`) | `--fips` (um drop-in do systemd, `infrafence-agent.service.d/fips.conf`, com `GODEBUG=fips140=on`; mantido em novas execuções e atualizações do agente; `--no-fips` o remove) |
| Docker / Compose / Swarm | `-e INFRAFENCE_FIPS=true` |
| Helm | `--set fips.enabled=true` |
| OPNsense | `infrafence_fips="YES"` em `/usr/local/etc/rc.conf.d/infrafence`, depois reinicie o serviço |

No modo FIPS, o TLS usa apenas versões, cipher suites, trocas de chaves e certificados aprovados pelo FIPS (TLS 1.2 e 1.3 com AES-GCM, curvas NIST e híbridos ML-KEM), e a criptografia do agente executa os autotestes do módulo e usa algoritmos aprovados. Na inicialização, o agente registra no log o modo e a versão do módulo (`[fips] FIPS 140-3 mode on; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)`). A validação cobre o módulo criptográfico, não o agente nem a InfraFence como produto. Mais em [docs/fips.md](docs/fips.md).

---

## Contribuindo

Contribuições são bem-vindas. [Abra uma issue](https://github.com/infrafence/infrafence-agent/issues) antes de mudanças grandes.

```bash
go build -o infrafence-agent ./cmd/infrafence-agent
go test ./...
bash scripts/firewall-integration.sh   # real firewall tests in Docker
```

## Licença

O agente é source-available sob a [Business Source License 1.1](LICENSE) (licenciante: ComCart S.r.l.). O uso em produção com o painel da InfraFence é gratuito em qualquer número de servidores, inclusive nos dos seus clientes, desde que você não o use para criar um produto concorrente. A partir da versão 1.0.56, os recursos Enterprise (operação standalone/offline ou air-gapped, pacotes offline, a malha entre agentes e o gerenciamento por um painel on-premises) exigem, em produção, uma licença comercial emitida pela ComCart S.r.l. com base em um contrato com você; não é permitido remover ou contornar a verificação da licença para usá-los. Avaliação, testes e desenvolvimento continuam gratuitos. Quatro anos após cada versão, ela passa a estar disponível sob a licença Apache 2.0.

<p align="center">
  <a href="https://infrafence.com">infrafence.com</a>
</p>
