# IPsec con strongSwan incorporato su macOS

## Connessione

Il client macOS compilato con `make macos-ipsec` include il daemon, i plugin
e libcrypto. Sul Mac di destinazione bastano il binario `fortivpn`, il profilo
e, per SAML, il browser di sistema. I privilegi amministrativi servono per
creare utun e gestire le rotte. Salva la configurazione con permessi `0600`.

Per avviare il profilo IPsec ometti `socket` dal file YAML o JSON.

```sh
sudo ./.local/ipsec/fortivpn connect company/office --config "$HOME/.config/fortivpn/config.yaml"
```

Per ignorare un percorso VICI già salvato, aggiungi `--socket=` al comando.
Un percorso esplicito seleziona invece un daemon esterno, che il client lascia
in esecuzione. Il trasporto UDP e quello TCP usano lo stesso runtime.

Il client crea una directory privata in `/private/tmp` (0700), estrae
`charon` e genera la configurazione senza credenziali. Il processo figlio
usa quella directory per il PID e un socket VICI privato (0600).
Prima di aprire il browser per SAML, il client verifica che VICI risponda
e che il daemon sia dedicato. Con sudo il browser viene aperto come utente
della sessione. Il timeout di avvio è di 30 secondi al massimo, entro
il timeout di connessione.

Con Ctrl-C, SIGTERM, SIGHUP, scadenza di `--duration` o errore di connessione,
il client chiude prima la sessione VPN. Poi termina il proprio daemon,
attende fino a cinque secondi prima di forzarne l'arresto e rimuove la
directory privata. SIGKILL al client impedisce la pulizia e può lasciare
un processo o una directory da controllare manualmente.

## Architettura del trasporto TCP

Il collaudo del 2026-09-19 su macOS arm64 ha verificato il runtime esterno con
TCP/4500, utun, rotte e traffico IPv4/IPv6 sul gateway di laboratorio.

```text
applicazioni → utun → strongSwan kernel-libipsec (ESP cifrato)
                            ↕ UDP solo su 127.0.0.1
                      adattatore Go RFC 9329
                            ↕ TCP/4500
                          FortiGate
```

Go aggiunge framing TCP ai datagrammi IKE/ESP già prodotti da strongSwan.
Il daemon continua a gestire autenticazione PSK + EAP-MSCHAPv2, chiavi, SA,
anti-replay, rekey e policy. Sul Mac `kernel-pfroute` gestisce la rete e
`kernel-libipsec` usa interfacce utun per IPv4/IPv6.

Il socket UDP locale è connesso a `127.0.0.1:4500`: accetta soltanto quel peer.
Il backend configura esplicitamente entrambi gli endpoint IKE sul loopback;
l'identità autenticata rimane quella del gateway reale. Non esiste fallback
esterno UDP. Un daemon dedicato è obbligatorio, senza altre sessioni o client.

Il framing usa il prefisso `IKETCP`, lunghezze a 16 bit comprensive dell'header,
letture complete e gestione dei record vuoti. La chiusura TCP provoca la
terminazione della sessione e il cleanup; non viene effettuata una riconnessione
trasparente. È un adattatore sperimentale per questo profilo, non una completa
implementazione di tutte le estensioni RFC 9329 (MOBIKE/redirect/TLS esclusi).

## Build macOS

La compilazione richiede Go, Command Line Tools Apple, Python 3 e OpenSSL 3
con archivio statico `libcrypto.a`. Homebrew serve solo al rilevamento
automatico di OpenSSL. Il `Makefile` verifica strongSwan **5.9.14** e applica
le patch macOS in una directory temporanea. La build monolitica usa i plugin
MD4 e DES di strongSwan per EAP-MSCHAPv2, senza il provider legacy esterno.
Lo script firma il daemon ad hoc e verifica le librerie con `otool`.
La build locale non è notarizzata.

Archivio upstream: `https://download.strongswan.org/strongswan-5.9.14.tar.bz2`.
SHA-256 verificato per la build:
`728027ddda4cb34c67c4cec97d3ddb8c274edfbabdaeecf7e74693b54fc33678`.

La build completa e riproducibile scarica l'archivio, ne verifica lo SHA-256,
applica le patch macOS, compila strongSwan e infine compila il client Go:

```sh
make macos-ipsec
```

Il client è `.local/ipsec/fortivpn`. Le licenze sono in `.local/ipsec/THIRD-PARTY.txt`.
Go include l'artefatto generato `internal/ipsec/embedded/charon` tramite
`go:embed` e il tag `fortivpn_embedded`. Un normale `go build` resta adatto
alla modalità con daemon esterno. Per cambiare la directory di output usa
un percorso privo di spazi e metacaratteri.

```sh
make macos-ipsec BUILD_ROOT=/percorso/privato/ipsec
```

Il `Makefile` rileva OpenSSL 3 tramite Homebrew. Su Intel o con OpenSSL installato
altrove, specificare il prefisso:

```sh
make macos-ipsec OPENSSL_PREFIX=/percorso/openssl@3
```

## Verifica locale

I test standard verificano avvio, permessi, timeout e arresto con un processo
di prova. Con il tag della build macOS si esegue anche il vero `charon --version`.

```sh
go test -race -tags fortivpn_embedded ./...
```

Per collaudare il daemon reale senza collegarsi a un gateway, il test seguente
crea una utun temporanea, verifica i plugin via VICI e carica e rimuove un
profilo senza credenziali. Eseguilo con le porte UDP 15000 e 4500 libere.

```sh
go test -c -tags fortivpn_embedded -o .local/ipsec/embedded.test ./internal/ipsec
sudo env FORTIVPN_TEST_EMBEDDED=1 .local/ipsec/embedded.test -test.run '^TestEmbeddedCharonVICI$' -test.v
```

## Runtime esterno di laboratorio

Il target `make macos-ipsec-external` prepara anche la precedente installazione
separata in `.local/ipsec/runtime` per lo script di prova di 60 secondi.
Il socket del runtime esterno è `/percorso/runtime/run/charon.vici`.

Generare credenziali dedicate e salvarle fuori dal repository con permessi
`0600`. Usare percorsi privati scelti localmente; nessuna credenziale o
posizione reale deve essere inclusa nel repository.

Configurare l'istanza IPsec nello stesso formato usato dalle connessioni
SSL-VPN. Lo script sovrascrive soltanto il percorso del socket VICI, perché
dipende dal runtime scelto per la prova:

```yaml
instances:
  - name: macos-lab
    group: company
    protocol: ipsec
    gateway: vpn.example.test
    remote_id: vpn.example.test
    username: vpn-test-user
    password: PASSWORD_DI_LABORATORIO
    psk: PSK_DI_LABORATORIO
    saml: false
    ip_mode: dual
    transport: tcp
    tcp_port: 4500
```

La prova richiede sudo per creare interfacce e modificare le route; inserire
la password del Mac soltanto nel proprio Terminale. Nel workspace attuale:

```sh
sudo ./scripts/run-ipsec-macos.sh \
 /percorso/privato/runtime \
 /percorso/privato/fortivpn \
 /percorso/privato/config.yaml \
 company/macos-lab
```

Lo script avvia il daemon dedicato, limita il socket VICI al proprietario,
collega IPv4/IPv6 per 60 secondi e chiude i processi alla fine. Prima delle
prove di traffico controllare che le rotte verso gli host di test usino le
nuove utun, non un'eventuale SSL-VPN già collegata alle stesse reti.

Per l'uso manuale con daemon già avviato:

```sh
sudo /percorso/fortivpn connect company/macos-lab \
 --config /percorso/privato/config.yaml \
 --socket /percorso/runtime/run/charon.vici
```

Le rotte IPv4/IPv6 non vengono passate dalla CLI: strongSwan le installa dai
traffic selector negoziati nelle CHILD_SA. Sono validi sia prefissi split sia
il selector `/0` per un full tunnel. Il vecchio `--route` è accettato ma
ignorato esclusivamente per compatibilità con script precedenti.

## Risultati sul gateway

Nel container di collaudo il medesimo adattatore ha superato sette scenari:
IPv4, dual-stack, password errata, PSK errata, identità errata,
cancellazione e perdita sessione. Verificati ICMP/TCP verso gli host LAN,
route sul dispositivo ESP userspace, sostituzione delle SA IKE/ESP dopo rekey
e cleanup. Il test Linux non certifica il funzionamento delle utun macOS.

La prova riproducibile con UDP esterno bloccato nel solo container ha poi
superato gli stessi sette scenari:

```sh
./tests/integration/ipsec-tcp/run.sh \
  /percorso/privato/credentials.json \
  198.51.100.0/24 198.51.100.2 \
  2001:db8:100::/64 2001:db8:100::2
```

Il firewall usa TCP/4500 con il servizio `ipsec-lab-tcp` aggiunto alla policy
di ingresso, mantenendone le sorgenti ristrette. Il profilo `ipsec-lab` usa
`udp-fallback-tcp`, così rimane disponibile anche il backend UDP esistente.
La SSL-VPN continua a occupare TCP/443. Non è stato modificato il suo endpoint.

Restano aperti: collaudo macOS Intel, prestazioni, soak test, sleep/wake,
packaging e gestione del servizio privilegiato. Il client gestisce i
[DNS su macOS](../README.md#macos-dns-for-ipsec-and-ssl-vpn) sia con UDP sia
con TCP. Autenticazione a certificati e TCP con TLS non sono implementati. Il flusso
SAML/MFA con browser esterno è disponibile in forma sperimentale, ma deve ancora
essere collaudato end-to-end sul gateway.

## Fonti

- [RFC 9329, framing IKE/ESP su TCP](https://www.rfc-editor.org/rfc/rfc9329.html).
- [strongSwan kernel-libipsec e macOS](https://docs.strongswan.org/docs/latest/plugins/kernel-libipsec.html).
