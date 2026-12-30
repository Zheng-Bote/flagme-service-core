# flagme-service-core

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Gemeinsame Grundlage der FlagMe-Services:

| Modul | Aufgabe |
|---|---|
| `secrets` | verschlüsselte Geheimnisdatei lesen und schreiben (Format: `contracts/config/README.md` im Haupt-Repo) |
| `listen` | Socket von systemd übernehmen (Linux) oder selbst binden (nur macOS) |
| `server` | Schicht vor allen gRPC-Methoden: Aufrufer gegen `access.yaml` prüfen, Zeitlimit, Request-ID, ein Logeintrag je Aufruf |
| `client` | Verbindung zu einem anderen Service; gibt Restzeit und Request-ID weiter |
| `caller` | Aufrufer erkennen (Linux: `SO_PEERCRED` und `/etc/passwd`; nur macOS: genannter Name), Principal nur von der api annehmen, Berechtigung verlangen (AD-10) |
| `context` | Restzeit und Request-ID des laufenden Aufrufs |
| `rejection` | fachliche Gründe als `google.rpc.ErrorInfo` |
| `health` | gRPC Health abfragen und melden |
| `logging` | JSON-Logs mit `ts`, `level`, `service`, `requestId` |
| `db` (Feature `db`) | PostgreSQL-Zugang je Rolle, immer mit `verify-full`; Pool; Transaktion mit `statement_timeout` und `transaction_timeout` aus der Restzeit; Fehlerklassen; Migrationen und Prüfung der Schemaversion |
| `settings`, `shutdown` | Einstellungsdatei, geordnetes Beenden |

## Werkzeug `flagme-config`

```sh
cargo install --path .
flagme-config keygen iam.key k1
flagme-config seal iam.key iam.secrets.json iam db_password
```

`seal` fragt den Wert verdeckt ab. Eine vorhandene Schlüsseldatei wird nie überschrieben.

## Zeit und Request-ID

Beide liegen in einer `tokio::task_local`. Mit `tokio::spawn` gestartete Arbeit gehört deshalb nicht mehr zum Aufruf: Sie hat keine Request-ID, und es gilt der Standardwert von 5 Sekunden.

Nennt ein Aufruf kein `grpc-timeout`, gilt `default_timeout_ms` aus den Einstellungen des Service, sonst 5 Sekunden.

## Logs

Ohne `RUST_LOG` schreiben nur die eigenen Crates, denn Meldungen fremder Bibliotheken können Inhalte nennen (AD-44). Felder enthalten nur IDs, Codes und Zähler. Einzige Ausnahme ist der Eintrag über einen gescheiterten Start: Er nennt auch die Einstellungsdatei und den Lesefehler. Health-Abfragen erscheinen erst mit `debug`.

## Prüfen

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo deny --all-features check
cargo check --target x86_64-unknown-linux-gnu
```

`tests/vectors/config-v1.json` ist eine unveränderte Kopie aus dem Haupt-Repo, Git-Tag `contracts-v0.5.0`.
