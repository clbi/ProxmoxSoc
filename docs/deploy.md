# Driftsättning av socd (fas 1)

Det här tar dig från noll till att loggar från Proxmox-värden, Caddy-containern och UniFi-gatewayen går att söka fram i socd.

```
Proxmox-värd ─┐
Caddy (LXC)  ─┼── rsyslog, TLS + klientcert, 6514/tcp ──► socd (LXC, 512 MiB RAM)
Andra VM/LXC ─┘                                            ▲
UDR ──────────────── syslog, UDP 5514 ─────────────────────┘
```

## 1. Bygg binären

På en dator med Go 1.26 eller senare:

```sh
make build            # ger bin/socd-linux-amd64 (statisk, inga beroenden)
```

Kopiera sedan repot, med `bin/`, till Proxmox-värden, till exempel med `scp -r`.

## 2. Skapa CA:n

På Proxmox-värden. CA-nyckeln stannar i `/root/socd-pki` och kopieras aldrig in i socd-containern.

```sh
./deploy/pki/socd-pki.sh init
```

## 3. Skapa socd-containern

```sh
CTID=250 IP=192.168.1.20/24 GW=192.168.1.1 ./deploy/proxmox/create-socd-lxc.sh
```

Skriptet skapar en opriviligierad Debian 13-container (512 MiB RAM, 256 MiB swap, 50 GB disk och `nesting=1`). Det skapar också servercertifikat för containerns IP och namnet `socd`, installerar socd som systemd-tjänst och startar den. Alla inställningar står överst i skriptet. `CTID` måste anges och vara ledigt (kolla med `pct list`).

Kontrollera att socd är igång:

```sh
pct exec 250 -- systemctl status socd
pct exec 250 -- journalctl -u socd -n 20
```

## 4. Koppla in en Linux-maskin (Proxmox-värden, Caddy och andra VM:ar/LXC)

Gör så här för varje maskin. `<namn>` blir certifikatets CN och syns i socd som `cn=<namn>`.

**På Proxmox-värden:** skapa ett klientcertifikat.

```sh
./deploy/pki/socd-pki.sh client <namn>
```

**På maskinen:** installera rsyslog med TLS-stöd och lägg på plats certifikat och konfiguration. För en LXC kan du köra kommandona med `pct exec <ctid> --` och kopiera filer med `pct push`.

```sh
apt install -y rsyslog rsyslog-gnutls
install -d -m 0700 /etc/rsyslog-socd
# kopiera ca.crt, client.crt och client.key från /root/socd-pki/<namn>/ till /etc/rsyslog-socd/
chmod 0600 /etc/rsyslog-socd/client.key
sed 's/SOCD_HOST/192.168.1.20/' deploy/rsyslog/60-socd.conf > /etc/rsyslog.d/60-socd.conf
rsyslogd -N1 && systemctl restart rsyslog
```

**Testa:**

```sh
logger -t soctest "hej från $(hostname)"
# i socd-containern:
socd search -since 5m soctest
```

Om testraden inte kommer fram läser rsyslog troligen inte journald. Sätt då `ForwardToSyslog=yes` i `/etc/systemd/journald.conf` och kör `systemctl restart systemd-journald rsyslog`.

### Proxmox-värden

Proxmox-värden är en vanlig Debian-maskin, så stegen ovan gäller även där. SSH-inloggningar, inloggningar i webbgränssnittet (`pvedaemon`) och tasks hamnar i journald och följer med automatiskt. Åtkomstloggen för webbgränssnittet och API:t (`/var/log/pveproxy/access.log`) hamnar däremot bara i en fil. Den läses med `imfile` i `deploy/rsyslog/61-socd-pve-host.conf`, som du lägger i `/etc/rsyslog.d/` på värden.

### auditd på Proxmox-värden (valfritt, för privesc och container-utbrytning)

Syslog visar inloggningar, sudo och kärnans AppArmor-nekanden, men inte vilka kommandon som körs eller vilka filer som ändras. För det behövs auditd på värden. `deploy/auditd/50-socd.rules` loggar kommandon från inloggade användare (inte demoner och containrar, så volymen blir liten), ändringar i konton, sudoers, SSH-nycklar, cron och systemd, laddning av kärnmoduler, `/etc/ld.so.preload`, containerkonfiguration, `nsenter`/`setns`/`unshare` och `ptrace`-attach.

```sh
apt install auditd audispd-plugins
cp deploy/auditd/50-socd.rules /etc/audit/rules.d/
augenrules --load
sed -i 's/^active = no/active = yes/' /etc/audit/plugins.d/syslog.conf
systemctl restart auditd
```

Händelserna når socd som `app audisp-syslog`. Reglerna matchar på nyckeln, t.ex. `key="socd_modules"`, och Sigma-reglerna för `service: auditd` fungerar också.

När auditd körs hamnar AppArmor-nekanden i audit-loggen i stället för kärnloggen. De kommer ändå fram till socd via syslog-pluginen.

### Containrar utan syslog (OCI, distroless)

OCI-containrar (till exempel en Caddy- eller distroless-app från en OCI-mall) har ofta varken rsyslog eller ett skal. De loggar i stället till konsolen. Låt Proxmox skriva konsolen till en fil, och låt rsyslog på värden läsa filen:

1. Lägg till `lxc.console.logfile: /var/log/lxc/<ctid>-console.log` i `/etc/pve/lxc/<ctid>.conf` och starta om containern.
2. Lägg till en `imfile`-input per container på värden, med containerns namn som tagg. Se `deploy/rsyslog/61-socd-pve-host.conf`.

Taggen blir `app` i socd, så att regler kan filtrera på till exempel `app: caddy`.

### Caddy

Caddys accesslogg är inte påslagen som standard. Lägg till följande i varje site-block i Caddyfile, så hamnar loggen i journald som JSON:

```
log {
	output stderr
	format json
}
```

Ladda om Caddy och kontrollera med `socd search -app caddy -since 10m`.

Ligger sajterna bakom Cloudflare-proxyn ser Caddy bara Cloudflares adresser. Låt Caddy lita på Cloudflare och läsa besökarens adress från `CF-Connecting-IP`, så att `client_ip` i loggen blir angriparens adress (globala inställningar överst i Caddyfile):

```caddyfile
{
	servers {
		trusted_proxies static <Cloudflares adresser från cloudflare.com/ips>
		client_ip_headers CF-Connecting-IP
	}
}
```

## 5. Koppla in UniFi-gatewayen (UDR)

UDR kan inte skicka syslog över TLS, så den skickar över UDP till port 5514. Det fungerar så länge den och socd ligger på samma lokala nät.

I UniFi Network: **Settings → Control Plane → Integrations → Activity Logging (Syslog)**. Välj **SIEM Server** och ange socd-containerns IP och port `5514`. Menyn kan heta lite olika beroende på version av UniFi Network.

UniFi skickar utan syslog-huvudet `<PRI>` och med meddelandet i CEF-format (`CEF:0|Ubiquiti|UniFi Network|...`). socd tolkar båda: värden blir gatewayens namn, `app` blir `unifi-network`, `msgid` blir CEF-händelsens id och nivån tas från CEF-allvarlighetsgraden. Hela CEF-texten ligger kvar i meddelandet, så regler kan matcha fält som `UNIFIcategory=` eller `src=`.

Kontrollera med `socd search -since 10m -app unifi-network`.

## 6. Regler och larm

Reglerna ligger i ett eget, privat repo och kopieras till `/etc/socd/rules` i containern. Läs in dem på nytt med `systemctl reload socd`. Formatet och hur du kopplar in Home Assistant står i [rules.md](rules.md).

## 7. Webbgränssnittet

socd har ett webbgränssnitt på `https://<socd>:8443` med översikt, larm, regler och sök. Det använder samma certifikat som syslog-mottagningen och startar bara om det finns ett lösenord:

```sh
pct exec <ctid> -- sh -c 'socd web-passwd && chgrp socd /etc/socd/web-password'
pct exec <ctid> -- systemctl restart socd
```

Lägg till `ca.crt` från `/root/socd-pki` som betrodd CA i webbläsaren, så slipper du certifikatvarningen.

- **Översikt:** öppna larm per nivå, händelser per timme och källor. Källor som inte skickat något på en timme markeras som tysta.
- **Larm:** kvittera, stäng eller öppna igen. Varje larm visar händelserna från samma värd runt larmtiden, och förslag på Cloudflare-regler som kan skickas med ett klick (se nedan).
- **Regler:** villkor, antal larm de senaste 7 dygnen, test mot historiken, och möjlighet att tysta push för en regel i 1 timme till 1 vecka.
- **Sök:** fritext med FTS5, filtrerat på värd och app.

- **Inloggning:** passkeys, se nedan.

Säkerhet:
- Bara HTTPS, och sessionskakan är `Secure`, `HttpOnly` och `SameSite=Strict`.
- POST-anrop från andra ursprung nekas. CSP tillåter bara socd:s egna skript under `/static/`, inga inline-skript.
- Efter 5 misslyckade inloggningar (lösenord eller passkey) inom 15 minuter från samma adress låses den adressen i 5 minuter. Andra adresser påverkas inte, så ingen kan låsa ute dig. Efter 50 felaktiga lösenord från alla adresser tillsammans stängs lösenordsinloggningen i 5 minuter; passkeys fungerar ändå.
- Varje inloggningsförsök blir en händelse med `app: socd-web` och meddelandet `login <succeeded|failed> from <ip>`, för passkeys följt av `with passkey "<namn>"`. Nya och borttagna nycklar blir `passkey added "<namn>" from <ip>` och `passkey removed …`.
- Nås gränssnittet från internet ska lösenordsinloggningen vara avstängd (`-web-password-login=false`), så att bara passkeys fungerar. Öppna aldrig port 8443 direkt.

### Inloggning via en inloggningstjänst (OpenID Connect)

Har ni redan en inloggningstjänst kan socd använda den, så att samma konto och passkey gäller och ett spärrat konto inte kommer in:

```sh
-oidc-issuer https://id.example.com -oidc-origin https://socd.example.com \
-oidc-client-id socd -oidc-client-secret-file /etc/socd/oidc-secret -oidc-groups admins
```

- Tillåt omdirigeringsadressen `https://socd.example.com/oidc/callback` hos tjänsten. Den ska signera med RS256 och skicka med användarens grupper i `groups`.
- `-oidc-groups` är obligatorisk: bara medlemmar i någon av grupperna släpps in.
- `-oidc-ca` anger en egen CA för tjänstens certifikat.
- Utelämna `-web-origin` om socd inte ska ha egna passkeys vid sidan av. Då behövs `-oidc-origin`.
- Lösenordet finns kvar som reserv när tjänsten är nere. En påbörjad session gäller i högst 12 timmar, även om kontot spärras under tiden. Starta om socd för att avsluta alla sessioner direkt.
- I loggen syns inloggningen som `login succeeded from <ip> with single sign-on as "<användare>"`.

### Cloudflare-regler från ett larm

Larmsidan föreslår regler i Cloudflare utifrån larmets fält, och skickar den du klickar på:

| Förslag | När | Vad som skapas |
|---|---|---|
| Blockera adressen | larmet har en publik adress (`src_ip`, `client_ip`, `c-ip`, `rhost` eller `client`) | IP Access rule för hela kontot, läge `block` |
| Utmana adressen | samma | IP Access rule, läge `managed_challenge` |
| Blockera nätet | samma | IP Access rule för /24 (IPv4) eller /64 (IPv6) |
| Blockera sökvägen | larmet har `vhost` och `uri`, eller Sigmas `cs-host` och `c-uri` (t.ex. `caddy-sensitive-path`) | WAF custom rule i zonen: `starts_with(lower(http.request.uri.path), "/.env")` → `block` |

- Privata adresser, CGNAT och Cloudflares egna adresser föreslås aldrig. Ser du bara Cloudflare-adresser i larmen saknas `client_ip_headers` i Caddy, se ovan.
- Ett förslag som skulle träffa adressen du själv surfar från går inte att skicka.
- Regeln byggs om från larmet i socd; webbläsaren skickar bara vilket förslag du valt.
- Skickade regler syns på larmet och kan tas bort därifrån. Varje regel får en anteckning `socd larm #<id> …` i Cloudflare.
- Varje skickad eller borttagen regel blir en händelse med `app: socd-web`: `cloudflare rule pushed: …` eller `cloudflare rule removed: …`.
- Gratisplanen har plats för 5 custom rules per zon. IP Access rules har ett eget, större tak.

Anslut Cloudflare under **Cloudflare** i webbgränssnittets meny: klistra in konto-id och en API-token och klicka **Testa och spara**. socd provar token mot Cloudflare innan den sparas och slår på knapparna direkt, utan omstart. Token sparas i `/var/lib/socd/cloudflare` (0600, ägd av socd) och visas aldrig igen; ändra sökvägen med `-cloudflare-file`. Där kan du också ta bort token.

Skapa token i Cloudflare under **My Profile → API Tokens → Create Token → Custom token** med:

- **Account → Account Firewall Access Rules → Edit**
- **Zone → Zone WAF → Edit**
- **Zone → Zone → Read**
- Account Resources: ditt konto. Zone Resources: alla zoner (eller de zoner socd får röra).

Konto-id syns i adressfältet på dash.cloudflare.com och under **Account Home → Account details**. Att spara eller ta bort token blir en händelse med `app: socd-web`. socd behöver nå `api.cloudflare.com` på port 443.

### WAF

Sidan **WAF** visar vad [SelfImprovingWAF](https://github.com/clbi/SelfImprovingWAF) har lärt sig om en app och låter dig godkänna eller avslå reglerna den föreslår:

- **To decide:** nya regler, och ändringar av regler som redan används. Varje regel visas med förklaring, underlag och vad den hade blockerat på prov. Flera kan avgöras på en gång, men en ändring som släpper igenom mer eller tar bort en regel avgörs alltid för sig.
- **In use** och **Turned down:** övriga regler med historik.
- **Map:** appens endpoints med fält, trafik och regler.

Under varje app står när socd senast tog emot ett anrop till den från WAF:en, så att det syns att trafiken kommer in. Tiden kommer från WAF:ens syslog till socd, inte från admin-API:t. Med `syslog.access_log: all` i waf.yaml räknas varje anrop, annars bara de som WAF:en reagerat på. Tiden sparas från och med att den här versionen av socd startar och finns kvar efter en omstart.

Under **WAF → Blocked addresses** spärrar du en adress eller ett nät i alla appar på en gång, för en viss tid eller tills du tar bort spärren. På ett larm med en adress finns samma sak som knappar, bredvid förslagen till Cloudflare: en för adressen och, om den är publik, en för nätet runt den (/24 för IPv4, /64 för IPv6). Har larmet dessutom `vhost` och `uri` går det att spärra allt som börjar med sökvägen, till exempel `/.env`, i den app som värdnamnet hör till. Använder besökare redan en adress under sökvägen visar socd vilken, och spärrar först när du bekräftar. Sökvägar kräver en WAF byggd från `b4edce5` eller senare. Även privata adresser går att spärra, till exempel en smittad dator i det egna nätet, men inte adressen du själv surfar från.

#### Råd från loggen

socd håller förslagen mot de senaste sju dagarna av WAF:ens logg och märker dem **recommended** eller **be careful**, med siffrorna bakom. Det gäller spärrarna på ett larm, också de till Cloudflare, och de inlärda reglerna på WAF-sidan. Rekommenderade förslag visas först. Råden ändrar inget på egen hand.

| Förslag | recommended | be careful |
|---|---|---|
| Adress | den attackerar eller skannar och gör inte mycket annat. Kommer den tillbaka flera dagar föreslås sju dagars spärr | den använder apparna som en vanlig besökare, eller någon har varit inloggad i socd från den |
| Nät | minst tre adresser i nätet attackerar, och ingen ser ut som en vanlig besökare | vanliga besökare finns i samma nät |
| Sökväg | minst två adresser har frågat efter den, och ingen ser ut att använda den | vanliga besökare får svar där. För Cloudflare räknas alla appar, eftersom regeln gäller hela zonen |
| Ny regel för metod, okänd sökväg eller åtkomst | den hade inte stoppat någon vanlig besökare, med minst tre dagars logg, 20 anrop och tre besökare | den hade stoppat anrop som appen svarade på. Rådet visar vilka |
| Ny regel för okända fält | aldrig | sidan kan delas som länk, och tillägg som `?utm_source=` skulle ge 403 |
| Regel i bruk | ändringen släpper in besökare som nekas i dag | den nekar minst två adresser som inte gjort något annat misstänkt |

- Kräver `syslog.access_log: all` i waf.yaml. Utan den syns bara det som WAF:en reagerat på.
- Loggen har inga frågesträngar eller värden, så regler för typer och gränser får inget råd.
- Den som frågat efter tio eller fler olika sidor som inte finns räknas aldrig som vanlig besökare.
- En regel märkt **be careful** kan inte kryssas i, bara avgöras för sig.
- Sökvägar som `/.env`, `/.git` och `/wp-login.php` räknas som skanning även om appen svarar 200. Kör du WordPress eller PHP bakom WAF:en blir råden därför fel.

#### Anslut

Anslut under **WAF → Connection**:

WAF:en måste vara byggd från commit `7c28932` (2026-12-23) eller senare. Äldre versioner avvisar beslut där socd anger vem som är inloggad.

1. Skapa en token och ett certifikat i WAF:en enligt [Connect another system](https://github.com/clbi/SelfImprovingWAF/blob/main/docs/admin-api.md#connect-another-system), med `access: operate` för socd. Med `read` går det att titta men inte att besluta, och då säger sidan till (WAF:er från `2a57023` eller senare).
2. Släpp bara fram socd till WAF:ens admin-port.
3. Klistra in adressen, token och `admin-cert.pem` och klicka **Test and save**. socd provar anslutningen innan den sparas.

Bra att veta:

- Anslutningen sparas i `/var/lib/socd/waf.json` (0600, ägd av socd); ändra sökvägen med `-waf-file`. Token skickas aldrig till webbläsaren, och måste klistras in igen om adressen ändras.
- Adressen måste vara `https://`, utom på samma maskin. Med ett inklistrat certifikat litar socd bara på det.
- Beslutet gäller den version av regeln som visades. Har regeln ändrats sedan dess händer inget, och den nya versionen visas.
- Sökvägar och fältnamn kommer från appens besökare. Osynliga tecken och tecken som vänder textriktningen visas som `\u{202E}`.
- Varje beslut blir en händelse med `app: socd-web`: `waf rule approve: …` eller `waf rule reject: …`. WAF:en får också veta vem som beslutade: passkeyns namn eller användaren från inloggningstjänsten. Efter inloggning med lösenord vet socd inte vem det är och skickar inget namn.
- En regel kan spärra en adress av sig själv, se [Automatisk spärr](rules.md#automatisk-spärr).
- Spärrar blir händelser på samma sätt: `waf address blocked: …`, `waf path blocked: …` och motsvarande `unblocked`.

### Världskarta

**Världskarta** i menyn (och ett kort på översikten) visar var adresserna kommer ifrån:

- **Attacker** (röda punkter och bågar hem): källadressen i larm (`src_ip`, `client_ip`, `c-ip`, `rhost` eller `client`).
- **Trafik** (cyan punkter): publika adresser i alla loggrader. För Caddys JSON-loggar räknas bara `client_ip`, så Cloudflares kantservrar syns inte som besökare.
- Länder färgas efter aktivitet. Håll muspekaren över en punkt för plats, antal och de vanligaste adresserna.
- Privata adresser, CGNAT och dokumentationsnät räknas aldrig.
- Perioden kan vara 1 timme, 24 timmar eller 7 dagar. Trafiken räknas genom att läsa loggraderna i perioden; resultatet sparas i två minuter.

Kartan behöver en GeoIP-databas i MaxMind-format i `/var/lib/socd/geoip.mmdb` (ändra med `-geoip`). Utan den är kartan tom och säger det. Hämta gratisdatabasen DB-IP Lite (stad, licens CC BY 4.0) med skriptet och lägg det i cron, så hålls den aktuell:

```sh
install -m 0755 deploy/geoip/update-geoip.sh /usr/local/sbin/
/usr/local/sbin/update-geoip.sh
echo '17 4 3 * * root /usr/local/sbin/update-geoip.sh' > /etc/cron.d/socd-geoip
```

socd läser in en ny fil inom en minut, utan omstart. GeoLite2-City eller -Country från MaxMind fungerar också (kräver konto). Med en landsdatabas hamnar punkterna mitt i landet. Stadsfilen är ca 130 MB på disk; socd mappar den i minnet och läser bara de delar som slås upp. socd behöver nå `download.db-ip.com` när skriptet körs.

Bågarna slutar i Stockholm. Ändra med `-map-home lat,lon`.

### Passkeys

Passkeys loggar in med Windows Hello, telefonen eller en säkerhetsnyckel. En passkey binds till ett värdnamn, så den fungerar inte mot en IP-adress eller med ett certifikat som webbläsaren varnar för. Det enklaste är att låta Caddy hämta ett certifikat från Let's Encrypt och skicka vidare till socd, men bara släppa in det lokala nätet:

```caddyfile
socd.example.com {
	@outside not remote_ip private_ranges
	abort @outside

	reverse_proxy https://<socd-ip>:8443 {
		# Behåll det publika värdnamnet: socd jämför Origin med Host på POST.
		header_up Host {host}
		transport http {
			tls_trust_pool file /etc/caddy/socd-ca.crt
		}
	}
}
```

`socd-ca.crt` är `ca.crt` från `/root/socd-pki`. Servercertifikatet måste ha socd:s IP-adress i `subjectAltName` (`socd-pki.sh server <namn> <ip>`). Låt den lokala DNS:en peka namnet på Caddy, så går trafiken aldrig ut på internet.

Lägg sedan till i `SOCD_ARGS` i `/etc/default/socd`:

```sh
-web-origin https://socd.example.com -web-trusted-proxies <caddy-ip>
```

Starta om socd, logga in med lösenordet och gå till **Inloggning**. Lägg till minst två nycklar, till exempel Windows Hello och telefonen. När de fungerar kan lösenordsinloggningen stängas av med `-web-password-login=false`. Den gäller bara så länge minst en passkey finns.

På servern:

```sh
socd web-passkey list              # registrerade nycklar
socd web-passkey remove "YubiKey"  # spärra en borttappad nyckel, gäller direkt
```

Ge Caddy en fast adress (DHCP-reservation), eftersom `-web-trusted-proxies` pekar på den.

#### Via Cloudflare

Ska socd nås utifrån via Cloudflare-proxyn, släpp in Cloudflares adresser ([ips-v4](https://www.cloudflare.com/ips-v4), [ips-v6](https://www.cloudflare.com/ips-v6)) och lokala nätet, och skicka vidare besökarens riktiga adress från `CF-Connecting-IP`. Annars ser socd bara Cloudflare och spärrar fel adresser:

```caddyfile
(socd_upstream) {
	# Behåll det publika värdnamnet: socd jämför Origin med Host på POST.
	header_up Host {host}
	transport http {
		tls_trust_pool file /etc/caddy/socd-ca.crt
		tls_server_name socd
	}
}

socd.example.com {
	@cloudflare remote_ip <Cloudflares adresser>
	@lan remote_ip private_ranges

	handle @cloudflare {
		reverse_proxy https://<socd-ip>:8443 {
			header_up X-Forwarded-For {http.request.header.CF-Connecting-IP}
			import socd_upstream
		}
	}
	handle @lan {
		reverse_proxy https://<socd-ip>:8443 {
			import socd_upstream
		}
	}
	handle {
		abort
	}
}
```

Registrera dina passkeys först och sätt sedan `-web-password-login=false`.

## Söka

```sh
socd search -since 1h                               # allt senaste timmen
socd search -app sshd Failed AND password           # fritext (SQLite FTS5)
socd search -host pve -app pvedaemon -since 24h
socd search -json -since 1h | jq .                   # JSON
```

## Drift

- Data ligger i `/var/lib/socd`, en fil per dygn (UTC). Filer äldre än `-retention-days` (standard 90) raderas automatiskt.
- Larm listas med `socd alerts` och kvitteras med `socd alerts -ack <id>`.
- Flaggor ändras i `/etc/default/socd`, följt av `systemctl restart socd`.
- socd loggar statistik (mottagna, lagrade och tappade händelser) en gång i timmen: `journalctl -u socd | grep stats`.
- Backup: ta med containern i Proxmox ordinarie backupjobb.
