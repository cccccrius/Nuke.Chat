#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== [1/2] Vérification des prérequis (GTK4 + Qt6 + OpenSSL + CMake) ==="
REQUIRED_PKGS=(
    build-essential cmake pkg-config
    libgtk-4-dev libglib2.0-dev-bin libjson-glib-dev
    qt6-base-dev
    libssl-dev openssl binutils
)
MISSING_PKGS=()
for pkg in "${REQUIRED_PKGS[@]}"; do
    if ! dpkg -s "$pkg" >/dev/null 2>&1; then
        MISSING_PKGS+=("$pkg")
    fi
done

if [ ${#MISSING_PKGS[@]} -gt 0 ]; then
    echo "Installation des paquets manquants : ${MISSING_PKGS[*]}"
    sudo apt-get update
    sudo apt-get install -y "${MISSING_PKGS[@]}"
else
    echo "Tous les prérequis système (GTK4 et Qt6) sont présents."
fi

echo "=== [2/2] Compilation des binaires nuke_chat_gtk et nuke_chat_qt ==="
rm -rf "$SCRIPT_DIR/build"
cmake -S "$SCRIPT_DIR" -B "$SCRIPT_DIR/build" -DCMAKE_BUILD_TYPE=Release
cmake --build "$SCRIPT_DIR/build" -j"$(nproc)"

strip "$SCRIPT_DIR/build/nuke_chat_gtk"
strip "$SCRIPT_DIR/build/nuke_chat_qt"

cp "$SCRIPT_DIR/build/nuke_chat_gtk" "$SCRIPT_DIR/nuke_chat_gtk"
cp "$SCRIPT_DIR/build/nuke_chat_qt"  "$SCRIPT_DIR/nuke_chat_qt"
rm -rf "$SCRIPT_DIR/build"

echo "=== Compilation terminée ==="
echo "  - Version GTK4 : ./nuke_chat_gtk"
echo "  - Version Qt6  : ./nuke_chat_qt"

echo "=== [3/3] Génération des lanceurs .desktop (avec chemins absolus) ==="
mkdir -p "$HOME/.local/share/applications"
rm -f "$HOME/.local/share/applications/nuke_chat_qt.desktop" "$HOME/.local/share/applications/nuke_chat_gtk.desktop"
sed -i 's|^Exec="\(.*\)"|Exec=\1|; s|^Path="\(.*\)"|Path=\1|' "$HOME/.local/share/applications/fr.local.nuke_chat_qt.desktop" "$HOME/.local/share/applications/fr.local.nuke_chat_gtk.desktop" 2>/dev/null || true

sed "s|__APP_DIR__|$SCRIPT_DIR|g" "$SCRIPT_DIR/nuke_chat_qt.desktop.in" > "$HOME/.local/share/applications/nuke_chat_qt.desktop"
sed "s|__APP_DIR__|$SCRIPT_DIR|g" "$SCRIPT_DIR/nuke_chat_gtk.desktop.in" > "$HOME/.local/share/applications/nuke_chat_gtk.desktop"
chmod 644 "$HOME/.local/share/applications/nuke_chat_qt.desktop" "$HOME/.local/share/applications/nuke_chat_gtk.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
fi

echo "  - Desktop Qt  : $HOME/.local/share/applications/nuke_chat_qt.desktop (Path=$SCRIPT_DIR)"
echo "  - Desktop GTK : $HOME/.local/share/applications/nuke_chat_gtk.desktop (Path=$SCRIPT_DIR)"
