# Avrora Client (Control Plane)

TLS 1.3 client for Avrora Control Plane. USB KeyPass and Master Password stay on this machine; the server never sees the password and never needs a USB stick.

**Docs:** [English](../docs/en/dbms-and-client.md) · [Русский](../docs/ru/subd-i-klient.md)

Phase 1 UI is a **Connection & Security Manager** (not a SQL browser). The Tauri app orchestrates a separate `avrora` server process for local mode and never embeds the vault.

## Unlock order in the UI

1. USB KeyPass  
2. Access Key + TOTP (2FA)  
3. Master Password → create / unlock vault  

## Architecture

```
React UI  --invoke-->  data-client-tauri  -->  data-client-core
                                                ├── local avrora process
                                                └── remote TLS 1.3 + mTLS
```

| Crate | Role |
|-------|------|
| `avrora-proto` | Wire types, framing, `InviteV1`, `DataMsg` |
| `avrora-client` | TLS/mTLS control + data client + CLI |
| `data-client-core` | High-level API: invite, bootstrap, auth, KeyPass, local spawn, remote put/consume/ack |
| `data-client-tauri` | Tauri commands + React UI |

## Tauri UI

```bash
# from repo root
make build-core
make client-ui
```

Client home: `~/.avrora/` (`AVRORA_CLIENT_HOME`). Local control default port: **17432**.

## Invite JSON (remote)

```bash
avrora init --data-dir ./control --invite-host db.example.com --invite-port 7432
avrora invite --host db.example.com --port 7432
```

Invite has no server private keys. Bootstrap token is one-shot.

## CLI

```bash
avrora-client identity init
avrora-client bootstrap --server HOST:7432 --token AVR-…
avrora-client auth setup
avrora-client db create --usb /Volumes/KEY
avrora-client unlock --usb /Volumes/KEY
```

Unlock sends the unwrapped Master Key over mTLS once; the server keeps it in RAM only.
