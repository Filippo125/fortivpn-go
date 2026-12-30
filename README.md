# fortivpn-go

Native Go client for FortiGate SSL-VPN. It authenticates with SAML or with a
username and password, reads the FortiGate allocation, and on macOS or Linux
can create a native TUN interface to forward the allocated IPv4 and/or IPv6 traffic.

## Requirements

- Go 1.27.1 or later to build from source.
- Release binaries include strongSwan and libcrypto. Build natively with
  [`make macos-ipsec`](docs/ipsec-macos-tcp.md#build-macos) on macOS or
  [`make linux-ipsec`](#build-on-linux) on Linux. A plain `go build` uses an external daemon.
- macOS or Linux (Ubuntu 22.04+) for `sslvpn connect` and `debug tun create`.
- On Ubuntu, the `iproute2` package and the `/dev/net/tun` device must be
  available (both are normally present on a standard installation).
- Administrator privileges for commands that create a TUN interface or install routes.

## Install or update

On macOS with Apple Silicon or Linux on x86_64 or ARM64, run the installer
to download the latest stable release and verify its SHA-256 checksum.

```sh
curl -fsSLo install-fortivpn.sh https://raw.githubusercontent.com/Filippo125/fortivpn-go/main/scripts/install.sh && bash install-fortivpn.sh
```

From a repository checkout, run `./scripts/install.sh`. The default destination
is `/usr/local/bin/fortivpn`. For a user-local installation, run
`INSTALL_DIR="$HOME/.local/bin" bash install-fortivpn.sh` and make sure
`$HOME/.local/bin` is on your `PATH`. Run the installer again to update.

## Build on Linux

With Go installed, run the following on Ubuntu 22.04 or later (amd64 or arm64).

```sh
sudo apt-get update
sudo apt-get install -y build-essential libssl-dev bzip2 patch perl curl ca-certificates python3
make linux-ipsec
go test -tags fortivpn_embedded ./...
```

The client at `.local/ipsec/fortivpn` contains a private charon executable
and its plugins. No strongSwan service or separate OpenSSL installation is
required. Linux release builds target glibc 2.35 or later. The embedded
daemon needs root, an executable `/tmp`, access to `/dev/net/tun` and
available UDP ports 15000 and 4500. In containers, allow `NET_ADMIN` and
pass the TUN device. Linux leaves system DNS unchanged in automatic mode.

## Continuous integration builds

GitHub Actions runs formatting, vet, race-enabled tests and native tests.
Each macOS ARM64, Linux amd64 and Linux arm64 runner builds its own daemon
and tests the private VICI socket. Archives and SHA-256 checksums are
available for 14 days in the workflow's **Artifacts** section.

## Releases

To test packaging locally after `make linux-ipsec` or `make macos-ipsec`,
run `./scripts/package-release.sh v0.3.0-local`. It reads the platform
from the built executable and writes an archive and checksum under
`.local/release/`. This command does not create a tag or publish files.

After merging the changes and checking CI on `main`, choose an unused
version. The following example tags the latest commit on the remote branch.

```sh
git fetch origin main --tags
git tag -a v0.3.0 origin/main -m "Release v0.3.0"
git push origin refs/tags/v0.3.0
```

The [Release workflow](https://github.com/Filippo125/fortivpn-go/actions/workflows/release.yml)
runs on tags starting with `v`. After all three native builds and tests pass,
it publishes one `.tar.gz` and a matching `.sha256` for each of
`darwin_arm64`, `linux_amd64` and `linux_arm64`. Each archive contains
`fortivpn`, `README.md`, `LICENSE` and `THIRD-PARTY.txt`.

To retry an existing tag, rerun its workflow in Actions. The publish step
replaces matching assets when the release already exists. The installer
selects the latest stable release automatically.

## Configuration file

All configuration-aware commands look for `~/.config/fortivpn/config.yaml`
when `--config` is omitted. `FORTIVPN_CONFIG` overrides this default;
`--config` takes precedence over both. A missing default file is ignored by
commands that can use CLI settings alone; explicitly selected files must exist.
`config add-instance` creates the file and parent directories if missing, with
permissions `0600` and `0700` respectively.

Use a YAML or JSON file with `--config`. Settings are resolved in this order:
global values, group values, instance values, and finally command-line options.
Select an instance with `--instance group/instance`. If the file contains
exactly one instance, it is selected automatically; an instance without a
group uses its name alone.

`fortivpn connect <group/instance>` selects the configured protocol and uses
`~/.config/fortivpn/config.yaml` by default. Set `FORTIVPN_CONFIG` or pass
`--config` to use another file. Instances without `protocol` continue to use
SSL-VPN.

```yaml
# ~/.config/fortivpn/config.yaml
globals:
  insecure: false
  ip_mode: auto
  timeout: 5m
  browser: default
  username: alice
  # password: your-password
  # psk: your-ipsec-pre-shared-key

groups:
  company:
    username: alice@company.example
    saml: true

instances:
  - name: production
    group: company
    gateway: vpn.example.com
    port: 443
    realm: employees

  - name: lab
    group: company
    gateway: vpn-lab.example.com
    protocol: ipsec
    remote_id: vpn-lab.example.com
    psk: your-ipsec-pre-shared-key
    transport: udp
    saml: false
    username: lab-user
```

For example, connect the saved IPsec instance without backend-specific CLI
arguments:

```sh
fortivpn connect company/lab
```

`globals` supports `insecure`, `ip_mode`, `timeout`, `browser`, `username`,
`password`, `protocol`, `remote_id`, `transport`, `tcp_port`, `saml_port`,
`socket`, and the IPsec settings `psk`, `ike_proposals`, `esp_proposals`,
`ike_lifetime` and `esp_lifetime`. Each entry in the `groups` dictionary supports the same
values plus `saml`. An instance supports all of those values plus `name`,
`group`, `gateway`, `port`, and `realm`. Field names and unknown values are
checked strictly.

JSON uses the same structure and field names. Other formats, including INI,
are rejected.

A file containing a password or PSK at any level must be `0600` (for example,
`chmod 600 config.yaml`), or the program refuses to use it. An instance can
clear an inherited password with `password: ""`. `--password-stdin` overrides a
configured password. A PSK can likewise be cleared with `psk: ""`; use
`--saml=false` to override inherited SAML authentication.

### Adding an instance

Add an instance without editing the file manually:

```sh
fortivpn config add-instance \
  --config ~/.config/fortivpn/config.yaml \
  --instance company/disaster-recovery \
  --gateway vpn-dr.example.com \
  --realm employees \
  --saml \
  --ip-mode dual
```

The selected group is created automatically when adding an instance if it
does not exist, including in existing files. The command rejects duplicate selectors and
invalid values, then replaces the JSON or YAML file atomically. It preserves
the file permissions; when `--password` is used it restricts them to `0600`.
All instance fields shown in the configuration example have corresponding
flags; boolean overrides also accept forms such as `--saml=false`.

### Shell completion

The generated completion reads `--config` and completes `--instance` with the
available `group/instance` selectors. Enable it for the current shell with one
of these commands:

```sh
# zsh
source <(fortivpn completion zsh)

# bash
source <(fortivpn completion bash)

# fish
fortivpn completion fish | source
```

For example, after typing `--instance comp<Tab>`, completion inserts the
selector `company/production` without quoting or escaping it.

## Authentication

### Username and password

For interactive use, pass only the username. The client asks for the password
without echoing it and prints one `*` for each typed character:

```sh
go run ./cmd/fortivpn debug sslvpn inspect vpn.example.com --username alice
```

The prompt is:

```text
Insert VPN Password: ********
```

`--password` is available for automation but exposes the secret to shell
history and process inspection. For scripts, use `--password-stdin` instead:

```sh
printf '%s\n' "$VPN_PASSWORD" | go run ./cmd/fortivpn debug sslvpn inspect vpn.example.com \
  --username alice --password-stdin
```

If FortiGate rejects a username/password login, the normal error is
`Password errata`. The protocol-level reason is available only with `--debug`;
cookie and credential values are never printed.

### SAML

```sh
go run ./cmd/fortivpn debug sslvpn inspect vpn.example.com \
  --saml --username alice@company.example --realm employees --timeout 10m
```

To suggest a default account for SSL-VPN or IPsec SAML, set `username` in the
profile or group. Use `--username` to override it for one connection.
For SSL-VPN, the client reads the gateway's SAML redirect and opens the identity
provider's sign-in URL with `login_hint`. If the gateway requires a browser
session cookie or an interactive page first, the browser starts at the gateway
and preselection depends on the gateway forwarding the hint. For IPsec, the
client adds the hint to the browser URL returned by FortiGate. The provider
controls whether it shows the account picker.

On macOS, SAML opens Google Chrome by default. Select another browser with:

```sh
--browser default       # macOS default browser
--browser "Firefox"     # installed macOS application name
```

FortiGate redirects the completed SAML login to the fixed local callback URL
`http://127.0.0.1:8020/`. Keep the client process running until the callback.
Before Chrome opens, it prints:

```text
Waiting for SAML callback on http://127.0.0.1:8020/
```

If the browser reports `ERR_CONNECTION_REFUSED`, verify that this message is
still visible in the terminal and that no other process occupies port 8020:

```sh
lsof -nP -iTCP:8020 -sTCP:LISTEN
```

Do not use a short `--timeout` for SAML; the default is five minutes.

## SSL-VPN diagnostics

`debug sslvpn inspect` authenticates and prints the assigned addresses, DNS entries,
split-tunnel routes, MTU, and supported tunnel methods. It does not create an
interface or change the system network configuration.

```sh
go run ./cmd/fortivpn debug sslvpn inspect vpn.example.com --username alice
```

`debug sslvpn probe` authenticates and checks that the FortiClient 7+
`/remote/sslvpn-tunnel2` endpoint accepts the tunnel handshake.

```sh
go run ./cmd/fortivpn debug sslvpn probe vpn.example.com --username alice
```

## Connect the VPN

`sslvpn connect` creates a temporary native TUN interface (`utunN` on macOS,
`tunN` on Linux), configures the allocated addresses and MTU, installs the
allocated split-tunnel routes, and forwards
packets until `Ctrl-C`:

```sh
sudo go run ./cmd/fortivpn sslvpn connect vpn.example.com \
  --username alice --ip-mode auto
```

On shutdown, the client removes the routes it installed and closes the TUN
interface. On macOS it also removes the session's DNS resolvers.

### Live connection statistics

Both IPsec and SSL-VPN refresh one terminal line every second after setup.
RX shows data received and TX shows data sent. Rates use bytes per second.
Wide terminals also show packet counts.

```text
UP 00:12:34 | RX 28.5 MiB  512 KiB/s | TX 3.2 MiB  12.0 KiB/s | Packets 21842 in / 3921 out
```

Ctrl-C disconnects and prints a final summary. IPsec uses the latest
strongSwan counters sampled by the session monitor, so the final fraction
of a second may be missing. SSL-VPN counts successfully forwarded IP packets.
These counters measure tunnel traffic and exclude unrelated network activity.

Redirected output gets only the final summary by default. Pass `--stats`
to record periodic lines in a log or `--stats=false` to disable statistics.
These flags apply to `connect`, `ipsec connect`, and `sslvpn connect`.

### macOS DNS for IPsec and SSL-VPN

The standalone macOS client reads DNS servers and domains from FortiGate
after authentication. SSL-VPN uses the gateway XML, preserving the servers
for each split DNS rule. Embedded strongSwan requests IPv4/IPv6 DNS and
IKEv2 internal domains in Mode Config. Stock external strongSwan lacks the
extra VICI fields used here. With that daemon, supply `dns.servers` in YAML.

You can omit `dns` for automatic selection. Fields inherit individually
from `globals` to group to instance. For example, these settings use
FortiGate servers by default and override them for one split DNS profile.

```yaml
globals:
  dns:
    mode: auto
instances:
  - name: office
    gateway: vpn.example.com
    protocol: ipsec
    dns:
      mode: full
  - name: lab
    gateway: lab.example.com
    protocol: sslvpn
    dns:
      mode: split
      servers: [10.20.0.53, "2001:db8::53"]
      domains: [corp.example, lab.example]
```

| `dns.mode` | DNS behavior |
| --- | --- |
| `auto` (default) | Honor split rules or explicit YAML domains. Otherwise a default route (`/0` or both `/1` halves) selects full DNS. On a split tunnel, use the supplied suffixes. Without usable servers or matching suffixes, report that system DNS is unchanged. |
| `full` | Use the general VPN DNS servers as the default resolver. More specific split rules still apply. |
| `split` | Use VPN resolvers for the specified suffixes and their subdomains. Other queries keep their existing resolvers. |
| `off` | Leave system DNS unchanged. |

`servers` replaces gateway servers, including those in split rules.
`domains` replaces all gateway suffixes and split mappings with one list
using the general servers. Use literal addresses of a negotiated IP family
and ensure the VPN routes cover the DNS servers. The DNS settings do not
create routes. Explicit full or split settings that cannot be applied stop
the connection and unwind setup.

The macOS build uses cgo and Apple's [SystemConfiguration session keys](https://developer.apple.com/documentation/systemconfiguration/kscdynamicstoreusesessionkeys).
Each session creates temporary resolvers without editing network service
preferences or `/etc/resolv.conf`. Compare `scutil --dns` before connecting,
while connected and after Ctrl-C. To test a hostname through the macOS
resolver, use `dscacheutil -q host -a name host.corp.example` with a real
internal hostname. Apps using their own DNS service may bypass system DNS.
Inspection and probe commands never apply DNS. Other platforms and macOS
builds without cgo keep the system settings unchanged in automatic mode.

### IP mode

Use `--ip-mode` with `debug sslvpn inspect`, `debug sslvpn probe`, or `sslvpn connect`.

| Mode | Behaviour |
| --- | --- |
| `auto` | Default. Keeps the allocation returned by FortiGate; falls back to the legacy XML endpoint when dual-stack is unsupported. |
| `ipv4` | Uses only the IPv4 address, DNS servers, and routes. |
| `ipv6` | Uses only the IPv6 address, DNS servers, and routes. |
| `dual` | Requires FortiGate to assign both IPv4 and IPv6. |

Examples:

```sh
sudo go run ./cmd/fortivpn sslvpn connect vpn.example.com --username alice --ip-mode ipv4
sudo go run ./cmd/fortivpn sslvpn connect vpn.example.com --username alice --ip-mode ipv6
```

## Native TUN smoke test

Create an independent interface without contacting a gateway or installing
routes/DNS:

```sh
sudo go run ./cmd/fortivpn debug tun create \
  --ipv4 10.20.4.12/32 --ipv4-gateway 10.20.4.1 \
  --ipv6 2001:db8:1234::12/128 --mtu 1400
```

The interface remains active until `Ctrl-C`.

## Diagnostics and TLS

`--debug` on an SSL-VPN command prints redacted control-plane diagnostics, including endpoint paths,
HTTP status, and cookie names. It never prints passwords, cookie values,
tokens, or query-string values.

TLS certificate validation is enabled by default. `--insecure` disables it and
is intended only for controlled diagnostics.

## IPsec status

IKEv2/IPsec is available as an experimental backend, with SSL-VPN retained for
existing deployments. See the [migration plan](docs/ipsec-migration.md) for the
architecture, delivery stages, interoperability checks, and remaining gateway
migration work. WebSocket transport remains deferred.

## License

Copyright © 2026 Filippo Ferrazini. This project is licensed under the GNU
General Public License v3.0. See [LICENSE](LICENSE).

## IPsec sperimentale

Le build `make macos-ipsec` e `make linux-ipsec` incorporano strongSwan.
Ometti `socket` dal profilo per avviare e arrestare automaticamente il
daemon privato. Per ignorare un percorso già salvato usa `--socket=`.

```sh
sudo ./.local/ipsec/fortivpn connect company/lab
```

Il client verifica il daemon prima del login SAML. Ctrl-C chiude il tunnel,
arresta il processo e rimuove i file temporanei. Un percorso `socket`
esplicito seleziona un daemon esterno. Le build ottenute con il solo
`go build` richiedono un daemon dedicato già avviato.

È disponibile `fortivpn ipsec connect`, basato su un daemon strongSwan dedicato
controllato tramite VICI. Il prototipo Linux supporta il profilo di laboratorio
IKEv2 PSK + EAP-MSCHAPv2 su UDP/NAT-T con split routing IPv4/IPv6.
Il trasporto TCP sperimentale e il tunnel nativo macOS sono stati collaudati;
il flusso SAML IPsec con browser esterno è implementato ma non è ancora stato
validato end-to-end contro il gateway di laboratorio e richiede FortiOS 7.6.1
o successivo.

Le credenziali possono essere lette dalla stessa configurazione usata dalla
SSL-VPN. La configurazione selezionata fornisce `gateway`, `username`,
`password`, `psk`, `ip_mode` e `timeout`. Per SAML, impostare `saml: true`,
configurare la PSK e omettere la password. Il campo facoltativo `username`
suggerisce l’account al browser. Il client riusa l’UID della richiesta SAML
come identità EAP e il token temporaneo del callback come segreto EAP.
Con trasporto TCP, `saml_port`
usa per default `tcp_port`; specificarlo quando FortiGate usa una porta SAML
separata. Il bootstrap HTTPS verifica il certificato del FortiGate; per una
diagnostica controllata con certificato di laboratorio è disponibile
`--saml-insecure`. Le rotte sono ricavate dai traffic selector negoziati con il gateway;
un selector `/0` abilita il full tunnel:

```sh
fortivpn connect company/lab
```

Il comando avanzato `fortivpn ipsec connect` e il vecchio `--credentials FILE`
restano disponibili per compatibilità. Il file legacy `--credentials` non può
essere combinato con SAML.

Vedi [backend e istruzioni di test](docs/ipsec-backend.md) e
[configurazione del laboratorio](docs/ipsec-lab-reference.md). Il backend
IPsec resta separato da quello SSL-VPN.

Il trasporto IPsec TCP sperimentale e la build macOS nativa sono descritti nella
[reference macOS/TCP](docs/ipsec-macos-tcp.md).

### Durata delle chiavi IPsec

Per riprodurre i valori **Key Life** di FortiClient, indica la durata massima
in secondi interi. Per esempio, per 24 ore in fase 1 e 12 ore in fase 2
aggiungi questi campi al profilo IPsec in YAML o JSON.

```yaml
ike_lifetime: 86400
esp_lifetime: 43200
```

Le due opzioni si possono impostare separatamente in `globals`, nel gruppo o
nell’istanza. Se le ometti, le rispettive impostazioni di rinnovo rimangono
invariate. Per sovrascriverle solo per una connessione usa
`fortivpn connect company/lab --ike-lifetime 86400 --esp-lifetime 43200`.
Gli stessi flag sono disponibili con `ipsec connect` e `config add-instance`.
Il [backend IPsec](docs/ipsec-backend.md#durata-e-rinnovo-delle-chiavi)
avvia il rinnovo prima della scadenza.

### Proposte crittografiche IPsec

`ike_proposals` ed `esp_proposals` sono liste ordinate di proposte in sintassi
strongSwan, disponibili in `globals`, gruppi e istanze. Ogni livello sostituisce
l'intera lista ereditata. Le liste esplicite devono contenere almeno una proposta.
Se omesse, entrambe usano `aes256-sha256-modp2048`, mantenendo il comportamento
precedente. Le liste personalizzate vengono inviate senza aggiungere altre suite.

```yaml
instances:
  - name: office
    gateway: vpn.example.com
    protocol: ipsec
    remote_id: vpn.example.com
    ike_proposals:
      - aes256-sha256-prfsha256-modp2048
    esp_proposals:
      - aes256-sha256-modp2048
```

Completare il profilo con PSK e autenticazione. IKE specifica cifratura,
integrità, PRF e gruppo DH; ESP specifica cifratura, integrità e gruppo PFS.
Per AEAD, come AES-GCM, non aggiungere un algoritmo di integrità separato;
per esempio `aes256gcm16-prfsha256-modp2048` per IKE e
`aes256gcm16-modp2048` per ESP. Il gruppo ESP controlla lo scambio DH separato
nei rekey; la prima CHILD_SA usa le chiavi derivate da IKE.

Le opzioni CLI `--ike-proposals` e `--esp-proposals` accettano proposte separate
da virgole, sia in `ipsec connect`/`connect` sia in `config add-instance`.
La validazione locale controlla la sintassi; strongSwan verifica nomi,
combinazioni e disponibilità degli algoritmi nei plugin. Le suite devono essere
compatibili con il gateway; le alternative richiedono collaudo di interoperabilità.
Vedi la [sintassi strongSwan](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html).
