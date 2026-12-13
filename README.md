# LPVault

**LPVault** is a fast, lightweight, **Linux-native desktop client for LastPass** written in **Rust** with **GTK4** and **libadwaita**.

Instead of wrapping a web view (Electron) or shelling out to `lastpass-cli`, LPVault implements the LastPass protocol and zero-knowledge cryptography directly in Rust and integrates cleanly with modern Linux desktops (Wayland & X11, GNOME, COSMIC, KDE, and Flatpak). Browse, search, add, edit, and organize your passwords, secure notes, payment cards, shared folders, and 2FA codes—with offline encrypted vault access, automatic clipboard clearing, and memory zeroization when locked.

## Features

- **Pure-Rust LastPass Protocol (`lp-core`)**:
  - PBKDF2-HMAC-SHA256 & legacy SHA-256 key derivation (`DecryptionKey` + `LoginKey`)
  - AES-256-GCM, AES-256-CBC, and legacy AES-256-ECB vault field decryption
  - RSA-OAEP-SHA1 private key & `SHAR` shared folder decryption
  - MFA login support (LastPass Authenticator Push & Passcode, Google/Microsoft Authenticator, YubiKey OTP, Duo, Sesame) + trusted device registration
  - Binary vault blob parser (`LPAV`, `ACCT`, `SHAR`, `ACFL`/`ACOF`, `ATTA`, structured Secure Notes) and client-side encrypted CRUD sync
- **Native Linux Desktop Experience (`lp-gtk`)**:
  - Adaptive 3-pane `AdwNavigationSplitView` following GNOME HIG
  - Virtualized `gtk::ListView` for smooth scrolling across large vaults
  - Built-in RFC 6238 TOTP authenticator with live 30-second countdown
  - CSPRNG password & Diceware passphrase generator with entropy meter
  - Wayland & X11 clipboard auto-clear timer
  - Offline AES-256-GCM encrypted vault cache (`0600` atomic writes)
  - Linux Keyring / Flatpak Secret Portal quick unlock via `oo7`
  - Automatic memory zeroization & vault locking on idle, screen lock (`ScreenSaver`), or suspend (`systemd-logind`)

## Quick Install

### 1. Install system dependencies
- **Ubuntu / Pop!_OS / Debian:**
  ```bash
  sudo apt update && sudo apt install libgtk-4-dev libadwaita-1-dev pkg-config build-essential
  ```
- **Fedora:**
  ```bash
  sudo dnf install gtk4-devel libadwaita-devel pkgconf-pkg-config gcc
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -S gtk4 libadwaita pkgconf base-devel
  ```
*(Requires Rust/Cargo from [rustup.rs](https://rustup.rs).)*

### 2. Clone and install
```bash
git clone https://github.com/fshapps/lpvault.git
cd lpvault
./install.sh
```

Launch **LPVault** from your application menu, or run it from a terminal:
```bash
~/.local/bin/lp-gtk --demo   # Try the offline encrypted demo vault
~/.local/bin/lp-gtk          # Sign in with your LastPass account
```

## Development & Testing

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Companion CLI (`lp-cli`)
```bash
cargo run -p lp-cli -- generate --length 24
cargo run -p lp-cli -- demo-blob /tmp/demo_vault.bin
cargo run -p lp-cli -- inspect /tmp/demo_vault.bin --email demo@lpvault.local --password demo-master-pass
cargo run -p lp-cli -- totp JBSWY3DPEHPK3PXP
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

## Disclaimer

LPVault is an independent, unofficial open-source client and is not affiliated with or endorsed by LastPass.

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
