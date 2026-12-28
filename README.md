# flagme-service-core

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Gemeinsame Grundlage der FlagMe-Services:

| Modul | Aufgabe |
|---|---|
| `secrets` | verschlüsselte Geheimnisdatei lesen und schreiben (Format: `contracts/config/README.md` im Haupt-Repo) |
| `listen` | Socket von systemd übernehmen (Linux) oder selbst binden (nur macOS) |
| `health` | gRPC Health über Unix-Sockets |
| `db` (Feature `db`) | PostgreSQL-Verbindung, immer mit `verify-full` |
| `settings`, `shutdown` | Einstellungsdatei, geordnetes Beenden |

## Werkzeug `flagme-config`

```sh
cargo install --path .
flagme-config keygen iam.key k1
flagme-config seal iam.key iam.secrets.json iam db_password
```

`seal` fragt den Wert verdeckt ab. Eine vorhandene Schlüsseldatei wird nie überschrieben.

## Prüfen

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo deny --all-features check
cargo check --target x86_64-unknown-linux-gnu
```

`tests/vectors/config-v1.json` ist eine unveränderte Kopie aus dem Haupt-Repo, Git-Tag `contracts-v0.2.0`.
