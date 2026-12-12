#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "==> Checking build dependencies..."
if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: Rust/Cargo is not installed."
    echo "Install it via: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    exit 1
fi

if ! pkg-config --exists gtk4 libadwaita-1 2>/dev/null; then
    echo "Error: GTK4 and/or libadwaita development headers are missing."
    echo "Install them first:"
    echo "  Ubuntu / Pop!_OS / Debian: sudo apt install libgtk-4-dev libadwaita-1-dev pkg-config build-essential"
    echo "  Fedora:                    sudo dnf install gtk4-devel libadwaita-devel pkgconf-pkg-config gcc"
    echo "  Arch Linux:                sudo pacman -S gtk4 libadwaita pkgconf base-devel"
    exit 1
fi

echo "==> Building LPVault (release mode)..."
cargo build --release -p lp-gtk -p lp-cli

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
META_DIR="${HOME}/.local/share/metainfo"

echo "==> Installing binaries to ${BIN_DIR}..."
install -Dm755 target/release/lp-gtk "${BIN_DIR}/lp-gtk"
install -Dm755 target/release/lp-cli "${BIN_DIR}/lp-cli"

echo "==> Installing desktop entry, icon, and AppStream metadata..."
mkdir -p "${APP_DIR}" "${ICON_DIR}" "${META_DIR}"
sed "s|^Exec=lp-gtk|Exec=${BIN_DIR}/lp-gtk|" data/io.github.lpvault.App.desktop.in > "${APP_DIR}/io.github.lpvault.App.desktop"
install -Dm644 data/icons/hicolor/scalable/apps/io.github.lpvault.App.svg "${ICON_DIR}/io.github.lpvault.App.svg"
install -Dm644 data/io.github.lpvault.App.metainfo.xml.in "${META_DIR}/io.github.lpvault.App.metainfo.xml"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" 2>/dev/null || true
fi

echo ""
echo "LPVault installed successfully!"
echo "  - Launch from your application menu (search for 'LPVault')"
echo "  - Or run in terminal: ${BIN_DIR}/lp-gtk"
echo "  - Try offline demo:   ${BIN_DIR}/lp-gtk --demo"
