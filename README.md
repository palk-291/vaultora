# VOLTORA – Revised Starter (prototype)

This revised package replaces the old single-screen UI with a dashboard styled around the supplied screenshots. It includes overview, credentials, compartments, security activity, backup, and settings screens. Frontend buttons are wired to the existing backend API where implemented.

## Run on Kali Linux

```bash
sudo apt update
sudo apt install -y build-essential cmake git pkg-config libsodium-dev
cmake -S . -B build
cmake --build build -j
./build/vaultora
```

Open `http://127.0.0.1:8080` in a browser. Do not open `web/index.html` directly.

## First-time setup

On the first visit, enter a new fabricated master password (10+ characters). The UI attempts to unlock; if no vault exists it offers initialization automatically through the backend. On later visits use that password. Use only fake/sample secrets.

Stop the server with Ctrl+C. The vault and event log are stored in the server's working directory.

## Current implemented UI actions

- Create/unlock vault flow
- Overview and entry listing
- Search/filter entries
- Add entries and select compartment
- Reveal with temporary timeout; step-up prompt where the backend requests it
- Copy secret (using browser clipboard permission)
- Compartment listing
- Security event timeline and log-chain status
- Refresh security scan view
- Backup creation
- Manual locking and idle timer display

## Important limitations

This is an educational prototype, not a production password manager. It still needs a comprehensive backend review and build/runtime validation on your machine. The current backend lacks delete/edit APIs, genuine MFA, robust recovery, and a properly validated rate-limit design. HTTP is used on loopback. Never use real passwords, banking information, or other sensitive data. ASRA is a prototype heuristic, not validated security detection.
