# LPVault

A fast, memory-safe, **Linux-native desktop client for LastPass** built with **Rust**, **GTK4**, and **libadwaita** — implementing the LastPass protocol natively without requiring `lastpass-cli` or a browser extension.

## Features

- **Pure-Rust LastPass Protocol (`lp-core`)**:
  - PBKDF2-HMAC-SHA256 & legacy SHA-256 key derivation (`DecryptionKey` + `LoginKey`)
  - AES-256-CBC, legacy AES-256-ECB, and AES-256-GCM field decryption
  - RSA-OAEP-SHA1 private key & `SHAR` shared folder decryption
  - Full MFA login support (Google/Microsoft Authenticator, YubiKey OTP, Duo, and LastPass Authenticator Out-of-Band Push) + trusted device registration
  - Vault binary blob parsing (`LPAV`, `ACCT`, `SHAR`, `ACFL`/`ACOF`, `ATTA`, structured Secure Notes) and `show_website.php` CRUD sync
- **Native Linux Desktop Experience (`lp-gtk`)**:
  - Adaptive 3-pane `AdwNavigationSplitView` following GNOME HIG
  - Virtualized `gtk::ListView` for smooth scrolling across large vaults
  - Built-in RFC 6238 TOTP code generator with live 30s countdown
  - CSPRNG password & Diceware passphrase generator with entropy meter
  - Wayland & X11 clipboard auto-clear timer
  - Offline AES-256-GCM encrypted vault cache (`0600` atomic writes)
  - Linux Keyring / Flatpak Secret Portal quick unlock via `oo7`
  - Automatic memory zeroization & vault locking on idle, screen lock (`ScreenSaver`), or suspend (`systemd-logind`)

## Building from Source

### System Dependencies (Ubuntu 24.04 / Debian)
```bash
sudo apt-get install libgtk-4-dev libadwaita-1-dev pkg-config
```

### Build & Test
```bash
cargo test --workspace
cargo run -p lp-gtk -- --demo   # Launch offline encrypted demo sandbox
cargo run -p lp-gtk             # Launch and sign in to LastPass
```

### Companion CLI (`lp-cli`)
```bash
cargo run -p lp-cli -- generate --length 24
cargo run -p lp-cli -- demo-blob /tmp/demo_vault.bin
cargo run -p lp-cli -- inspect /tmp/demo_vault.bin --email demo@lpvault.local --password demo-master-pass
```

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+F` | Focus vault search |
| `Ctrl+N` | Create new vault item |
| `Ctrl+C` | Copy selected item's password (auto-clears) |
| `Ctrl+Shift+C` | Copy selected item's username |
| `Ctrl+R` | Sync vault with LastPass |
| `Ctrl+L` | Lock vault & zeroize memory |
| `Ctrl+,` | Open Preferences |
