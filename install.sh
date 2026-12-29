#!/bin/bash
#
# MOLE Installation Script
# Managed Obfuscated Link Environment
#
# Usage:
#   sudo ./install.sh             First-time install (deps + interactive init)
#   sudo ./install.sh --upgrade   In-place upgrade on a configured host
#                                 (skips deps, skips `mole init`, leaves the
#                                 service stopped — operator restarts when ready)
#   sudo ./install.sh --legacy-proton-api  Install optional legacy account SDK
#

set -e

# Parse arguments
MODE="install"
LEGACY_PROTON_API=false
for argument in "$@"; do
case "$argument" in
    --upgrade)
        MODE="upgrade"
        ;;
    -h|--help)
        sed -n '2,12p' "$0"
        exit 0
        ;;
    --legacy-proton-api)
        LEGACY_PROTON_API=true
        ;;
    *)
        echo "Unknown argument: $argument" >&2
        echo "Use --help for usage." >&2
        exit 2
        ;;
esac
done
if [ "$MODE" = "upgrade" ] && [ "$LEGACY_PROTON_API" = true ]; then
    echo '--upgrade does not change dependencies; use --legacy-proton-api only for fresh installation.' >&2
    exit 2
fi

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}"
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║  MOLE - Managed Obfuscated Link Environment                   ║"
if [ "$MODE" = "upgrade" ]; then
echo "║  Upgrade Mode (in-place)                                      ║"
else
echo "║  Installation Script                                          ║"
fi
echo "╚═══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check for root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Error: Please run as root (sudo ./install.sh)${NC}"
    exit 1
fi

# Get script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Check for package manager
if command -v apt-get &> /dev/null; then
    PKG_MANAGER="apt"
elif command -v dnf &> /dev/null; then
    PKG_MANAGER="dnf"
elif command -v yum &> /dev/null; then
    PKG_MANAGER="yum"
elif command -v pacman &> /dev/null; then
    PKG_MANAGER="pacman"
else
    PKG_MANAGER="unknown"
fi

# ═══════════════════════════════════════════════════════════════════
# Install system dependencies (skipped in --upgrade mode)
# ═══════════════════════════════════════════════════════════════════
if [ "$MODE" = "upgrade" ]; then
    echo "Skipping dependency check (--upgrade mode)."
else
echo "Checking system dependencies..."

install_package() {
    local pkg=$1
    local apt_pkg=${2:-$1}

    if ! command -v "$pkg" &> /dev/null; then
        echo -n "  Installing $apt_pkg... "
        case $PKG_MANAGER in
            apt)
                apt-get install -y "$apt_pkg" > /dev/null 2>&1
                ;;
            dnf|yum)
                $PKG_MANAGER install -y "$apt_pkg" > /dev/null 2>&1
                ;;
            pacman)
                pacman -S --noconfirm "$apt_pkg" > /dev/null 2>&1
                ;;
            *)
                echo -e "${YELLOW}skipped (install manually)${NC}"
                return 1
                ;;
        esac
        echo -e "${GREEN}done${NC}"
    else
        echo -e "  $pkg: ${GREEN}installed${NC}"
    fi
}

# Update package lists (apt only)
if [ "$PKG_MANAGER" = "apt" ]; then
    echo -n "  Updating package lists... "
    apt-get update > /dev/null 2>&1
    echo -e "${GREEN}done${NC}"
fi

# Required dependencies
install_package "wg" "wireguard-tools"
install_package "curl" "curl"
install_package "ip" "iproute2"
install_package "nsenter" "util-linux"
install_package "iptables" "iptables"
install_package "nft" "nftables"
install_package "python3" "python3"
install_package "pip3" "python3-pip"

# Optional dependencies
echo ""
echo "Optional dependencies:"

# natpmpc for ProtonVPN port forwarding
if ! command -v natpmpc &> /dev/null; then
    echo -n "  natpmpc (ProtonVPN port forwarding)... "
    case $PKG_MANAGER in
        apt)
            apt-get install -y natpmpc > /dev/null 2>&1 && echo -e "${GREEN}installed${NC}" || echo -e "${YELLOW}failed${NC}"
            ;;
        *)
            echo -e "${YELLOW}skipped (install manually)${NC}"
            ;;
    esac
else
    echo -e "  natpmpc: ${GREEN}installed${NC}"
fi

# qbittorrent-nox
if ! command -v qbittorrent-nox &> /dev/null; then
    echo -e "  qbittorrent-nox: ${YELLOW}not installed${NC} (optional, for torrent integration)"
    echo -e "    Install with: sudo apt install qbittorrent-nox"
else
    echo -e "  qbittorrent-nox: ${GREEN}installed${NC}"
fi

# Only explicitly selected legacy API installations need the account SDK.
if [ "$LEGACY_PROTON_API" = true ]; then
if python3 -c "import proton" 2>/dev/null; then
    echo -e "  proton-client: ${GREEN}installed${NC}"
else
    echo -n "  proton-client (ProtonVPN)... "
    pip3 install proton-client > /dev/null 2>&1 && echo -e "${GREEN}installed${NC}" || echo -e "${YELLOW}failed (install with: pip3 install proton-client)${NC}"
fi
else
    echo '  proton-client: not required for provisioned profiles (legacy opt-in only)'
fi
fi  # end: dependency check skipped in --upgrade mode

# ═══════════════════════════════════════════════════════════════════
# Install MOLE
# ═══════════════════════════════════════════════════════════════════
echo ""
echo "Installing MOLE..."

# Stage source only. Archive-mode copies may preserve a checkout user's
# ownership or bytecode, even when the installer itself runs as root.
lib=/usr/local/lib/mole
if [ -L "$lib" ] || [ -L "$lib/mole_pkg" ]; then
    echo 'Refusing symlinked Mole installation.' >&2
    exit 1
fi
install -d -o root -g root -m 0755 "$lib"
stage=$(mktemp -d "$lib/.install.XXXXXXXX")
trap 'if [ ! -e "$stage/previous" ]; then rm -rf -- "$stage"; fi' EXIT
(
    cd -- "$SCRIPT_DIR"
    shopt -s globstar
    umask 022
    for source in mole_pkg/**/*.py; do
        if [ ! -f "$source" ] || [ -L "$source" ]; then
            echo 'Invalid Mole package source.' >&2
            exit 1
        fi
        install -D -o root -g root -m 0644 -- "$source" "$stage/$source"
    done
)

# Create and validate the persistent account used by the qBittorrent
# passthrough. Unlike a systemd DynamicUser, this account can be granted read
# access to a credential file before the service starts.
echo -n "  Ensuring qBittorrent passthrough service account... "
if ! python3 -IB -c 'import sys
sys.path.insert(0, sys.argv[1])
from mole_pkg.cli import _ensure_qbittorrent_passthrough_account as ensure
raise SystemExit(0 if ensure() else 1)' "$stage"; then
    echo -e "${RED}failed${NC}"
    exit 1
fi
echo -e "${GREEN}done${NC}"

# Replace just the package; preserve adjacent per-instance validators.
echo -n "  Installing mole_pkg to /usr/local/lib/mole... "
if [ -e "$lib/mole_pkg" ]; then
    mv -T -- "$lib/mole_pkg" "$stage/previous"
fi
if ! mv -T -- "$stage/mole_pkg" "$lib/mole_pkg"; then
    if [ -e "$stage/previous" ]; then
        mv -T -- "$stage/previous" "$lib/mole_pkg"
    fi
    exit 1
fi
rm -rf -- "$stage/previous"
echo -e "${GREEN}done${NC}"

# Create wrapper script
echo -n "  Installing /usr/local/bin/mole... "
cat > /usr/local/bin/mole << 'EOF'
#!/usr/bin/env python3
import sys
sys.path.insert(0, '/usr/local/lib/mole')
from mole_pkg.cli import main
sys.exit(main())
EOF
chmod 755 /usr/local/bin/mole
echo -e "${GREEN}done${NC}"

# Install systemd service
echo -n "  Installing systemd service... "
cp "$SCRIPT_DIR/mole.service" /etc/systemd/system/mole.service
systemctl daemon-reload
echo -e "${GREEN}done${NC}"

# Enable service (skipped in --upgrade mode — already enabled)
if [ "$MODE" != "upgrade" ]; then
    echo -n "  Enabling mole service... "
    systemctl enable mole >/dev/null 2>&1
    echo -e "${GREEN}done${NC}"
fi

echo ""
if [ "$MODE" = "upgrade" ]; then
    echo -e "${GREEN}Upgrade complete.${NC}"
    echo ""
    echo "Files in place. To activate the new version:"
    echo "    sudo systemctl restart mole"
    echo ""
    echo "After restart, allow up to ~3 minutes for the watchdog VPN-renewal"
    echo "cycle if the first reconnect attempt races with wg-quick."
else
    echo -e "${GREEN}Installation complete!${NC}"
    echo ""
    # Run interactive setup
    /usr/local/bin/mole init
fi
