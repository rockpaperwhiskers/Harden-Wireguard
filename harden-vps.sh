#!/usr/bin/env bash
# harden-vps.sh — Interactive Ubuntu VPS hardening with WireGuard
# Hardens SSH, UFW, fail2ban, unattended-upgrades, auditd, logwatch, WireGuard
set -euo pipefail

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ── Logging ───────────────────────────────────────────────────────────────────
LOG_FILE="/var/log/harden-vps-$(date +%Y%m%d-%H%M%S).log"

log_info()   { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG_FILE"; }
log_warn()   { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG_FILE"; }
log_error()  { echo -e "${RED}[-]${NC} $1" | tee -a "$LOG_FILE"; }
log_header() { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════════${NC}" | tee -a "$LOG_FILE"
               echo -e "${BOLD}${CYAN}  $1${NC}" | tee -a "$LOG_FILE"
               echo -e "${BOLD}${CYAN}══════════════════════════════════════════${NC}" | tee -a "$LOG_FILE"; }
die()        { log_error "$1"; exit 1; }

run_cmd() {
    echo "[CMD] $*" >> "$LOG_FILE"
    DEBIAN_FRONTEND=noninteractive "$@" >> "$LOG_FILE" 2>&1 \
        || die "Command failed: $*"
}

# ── Trap ─────────────────────────────────────────────────────────────────────
cleanup() {
    local code=$?
    [[ $code -ne 0 ]] && echo -e "\n${RED}Script aborted. Log: ${LOG_FILE}${NC}"
    exit "$code"
}
trap cleanup EXIT SIGINT SIGTERM

# ── Prerequisite checks ───────────────────────────────────────────────────────
check_root() {
    [[ "${EUID}" -eq 0 ]] || die "Run this script as root: sudo $0"
}

check_distro() {
    [[ -f /etc/os-release ]] || die "Cannot detect distro."
    # shellcheck source=/dev/null
    source /etc/os-release
    case "${ID:-}" in
        ubuntu|debian) log_info "Detected: ${PRETTY_NAME}" ;;
        *) die "Unsupported distro: ${PRETTY_NAME:-unknown}. Ubuntu/Debian required." ;;
    esac
}

detect_ssh_client_ip() {
    local ip=""
    if [[ -n "${SSH_CLIENT:-}" ]]; then
        ip=$(echo "$SSH_CLIENT" | awk '{print $1}')
    fi
    if [[ -z "$ip" ]]; then
        ip=$(who am i 2>/dev/null | grep -oE '\(([0-9]{1,3}\.){3}[0-9]{1,3}\)' | tr -d '()' || true)
    fi
    if [[ -z "$ip" ]]; then
        ip=$(ss -tnp 2>/dev/null | awk '/ESTAB.*:22 /{print $5}' | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1 || true)
    fi
    echo "$ip"
}

detect_public_nic() {
    ip -4 route ls | grep default | awk '/dev/{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1
}

# ── Interactive questions ─────────────────────────────────────────────────────
ask_questions() {
    echo ""
    echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${CYAN}║       VPS Hardening Setup Wizard         ║${NC}"
    echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "Answer each question or press ${BOLD}Enter${NC} to accept the default."
    echo ""

    # ── Non-root user ──────────────────────────────────────────────────────
    while true; do
        read -rp "$(echo -e "${YELLOW}[?]${NC} Non-root username to create: ")" NEW_USER
        [[ "${NEW_USER}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && break
        echo "  Invalid username. Use lowercase letters, digits, _ or - (max 32 chars)."
    done

    # ── SSH public key ────────────────────────────────────────────────────
    echo ""
    echo -e "${YELLOW}[?]${NC} SSH public key for ${NEW_USER}."
    echo "    Paste the key inline (ssh-ed25519 ... or ssh-rsa ...) or enter a file path."
    read -rp "    SSH public key: " SSH_KEY_INPUT
    if [[ -f "$SSH_KEY_INPUT" ]]; then
        SSH_PUB_KEY=$(cat "$SSH_KEY_INPUT")
    else
        SSH_PUB_KEY="$SSH_KEY_INPUT"
    fi
    [[ "$SSH_PUB_KEY" =~ ^(ssh-|ecdsa-) ]] || die "Does not look like a valid SSH public key."

    # ── SSH port ──────────────────────────────────────────────────────────
    echo ""
    read -rp "$(echo -e "${YELLOW}[?]${NC} SSH port [default: 22]: ")" SSH_PORT_INPUT
    SSH_PORT="${SSH_PORT_INPUT:-22}"
    [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && [[ "$SSH_PORT" -ge 1 ]] && [[ "$SSH_PORT" -le 65535 ]] \
        || die "Invalid SSH port: $SSH_PORT"

    # ── Safety IP ─────────────────────────────────────────────────────────
    CURRENT_SSH_IP=$(detect_ssh_client_ip)
    echo ""
    if [[ -n "$CURRENT_SSH_IP" ]]; then
        echo -e "${YELLOW}[!]${NC} Detected your current SSH source IP: ${BOLD}${CURRENT_SSH_IP}${NC}"
        read -rp "$(echo -e "${YELLOW}[?]${NC} Always allow SSH from this IP? [Y/n]: ")" SAFETY_CONFIRM
        SAFETY_CONFIRM="${SAFETY_CONFIRM:-Y}"
        [[ "$SAFETY_CONFIRM" =~ ^[Yy]$ ]] && SAFETY_IP="$CURRENT_SSH_IP" || SAFETY_IP=""
    else
        read -rp "$(echo -e "${YELLOW}[?]${NC} Safety IP to always allow SSH from (leave blank to skip): ")" SAFETY_IP
    fi

    # ── WireGuard port ────────────────────────────────────────────────────
    echo ""
    read -rp "$(echo -e "${YELLOW}[?]${NC} WireGuard listen port [default: 51820]: ")" WG_PORT_INPUT
    WG_PORT="${WG_PORT_INPUT:-51820}"
    [[ "$WG_PORT" =~ ^[0-9]+$ ]] && [[ "$WG_PORT" -ge 1 ]] && [[ "$WG_PORT" -le 65535 ]] \
        || die "Invalid WireGuard port: $WG_PORT"

    # ── Server public IP ──────────────────────────────────────────────────
    echo ""
    local hint_ip
    hint_ip=$(ip -4 addr show scope global | awk '/inet /{print $2}' | cut -d/ -f1 | head -1)
    while true; do
        read -rp "$(echo -e "${YELLOW}[?]${NC} Server public IP address [${hint_ip}]: ")" PUBLIC_IP_INPUT
        PUBLIC_IP="${PUBLIC_IP_INPUT:-$hint_ip}"
        [[ "$PUBLIC_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && break
        echo "  Invalid IP address. Enter a valid IPv4 address."
    done

    # ── WireGuard subnet ──────────────────────────────────────────────────
    echo ""
    read -rp "$(echo -e "${YELLOW}[?]${NC} WireGuard IPv4 subnet [default: 10.66.66.0/24]: ")" WG_SUBNET_INPUT
    WG_SUBNET="${WG_SUBNET_INPUT:-10.66.66.0/24}"
    WG_SERVER_IP=$(echo "$WG_SUBNET" | sed 's|0/[0-9]*$|1|')

    # ── WireGuard DNS ─────────────────────────────────────────────────────
    echo ""
    read -rp "$(echo -e "${YELLOW}[?]${NC} DNS for WireGuard clients [default: 1.1.1.1]: ")" WG_DNS_INPUT
    WG_DNS="${WG_DNS_INPUT:-1.1.1.1}"

    # ── WireGuard AllowedIPs ──────────────────────────────────────────────
    echo ""
    echo -e "${YELLOW}[?]${NC} WireGuard AllowedIPs for clients:"
    echo "    1) Full tunnel: 0.0.0.0/0 (all traffic through VPN)"
    echo "    2) Split tunnel: ${WG_SUBNET} (VPN subnet only)"
    read -rp "    Choice [default: 1]: " WG_ALLOWED_INPUT
    case "${WG_ALLOWED_INPUT:-1}" in
        2) WG_ALLOWED_IPS="$WG_SUBNET" ;;
        *) WG_ALLOWED_IPS="0.0.0.0/0" ;;
    esac

    # ── Number of WireGuard peer configs ──────────────────────────────────
    WG_PEER_COUNT=0
    WG_PEER_NAMES=()

    if [[ -f "/etc/wireguard/wg0.conf" ]]; then
        echo ""
        echo -e "${YELLOW}[!]${NC} WireGuard is already configured (/etc/wireguard/wg0.conf exists)."
        echo "    Peer generation will be skipped to preserve existing client configs."
        echo "    To reconfigure from scratch, remove /etc/wireguard/wg0.conf and rerun."
    else
        echo ""
        while true; do
            read -rp "$(echo -e "${YELLOW}[?]${NC} How many WireGuard peer config files to generate? [default: 1]: ")" WG_PEER_COUNT_INPUT
            WG_PEER_COUNT="${WG_PEER_COUNT_INPUT:-1}"
            [[ "$WG_PEER_COUNT" =~ ^[0-9]+$ ]] && [[ "$WG_PEER_COUNT" -ge 1 ]] && [[ "$WG_PEER_COUNT" -le 50 ]] && break
            echo "  Enter a number between 1 and 50."
        done

        echo ""
        echo -e "${CYAN}  Enter a name for each WireGuard peer (alphanumeric, -, _ max 15 chars):${NC}"
        for (( i=1; i<=WG_PEER_COUNT; i++ )); do
            while true; do
                read -rp "    Peer $i name [default: peer${i}]: " pname
                pname="${pname:-peer${i}}"
                [[ "$pname" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] && break
                echo "    Invalid name. Alphanumeric, -, _ only, max 15 chars."
            done
            WG_PEER_NAMES+=("$pname")
        done
    fi

    # ── Auto-reboot for upgrades ──────────────────────────────────────────
    echo ""
    read -rp "$(echo -e "${YELLOW}[?]${NC} Enable auto-reboot after kernel upgrades? [y/N]: ")" AUTOREBOOT_INPUT
    [[ "${AUTOREBOOT_INPUT:-N}" =~ ^[Yy]$ ]] && AUTO_REBOOT="true" || AUTO_REBOOT="false"

    # ── Netdata dashboard ─────────────────────────────────────────────────
    echo ""
    echo -e "${YELLOW}[?]${NC} Install Netdata monitoring dashboard?"
    echo "    Accessible only via WireGuard at http://<wg-server-ip>:19999"
    read -rp "    Install Netdata? [y/N]: " NETDATA_INPUT
    [[ "${NETDATA_INPUT:-N}" =~ ^[Yy]$ ]] && INSTALL_NETDATA="true" || INSTALL_NETDATA="false"

    # Timezone is always forced to UTC — eliminates DST ambiguity in logs
    NEW_TZ="UTC"

    # ── Confirmation ──────────────────────────────────────────────────────
    echo ""
    echo -e "${BOLD}${CYAN}── Configuration Summary ────────────────────${NC}"
    echo -e "  Non-root user  : ${BOLD}${NEW_USER}${NC}"
    echo -e "  SSH port       : ${BOLD}${SSH_PORT}${NC}"
    [[ -n "$SAFETY_IP" ]] && echo -e "  SSH safety IP  : ${BOLD}${SAFETY_IP}${NC}"
    echo -e "  WireGuard port : ${BOLD}${WG_PORT}${NC}"
    echo -e "  Public IP      : ${BOLD}${PUBLIC_IP}${NC}"
    echo -e "  WireGuard net  : ${BOLD}${WG_SUBNET}${NC} (server: ${WG_SERVER_IP})"
    echo -e "  WireGuard DNS  : ${BOLD}${WG_DNS}${NC}"
    echo -e "  AllowedIPs     : ${BOLD}${WG_ALLOWED_IPS}${NC}"
    if [[ "$WG_PEER_COUNT" -gt 0 ]]; then
        echo -e "  Peer configs   : ${BOLD}${WG_PEER_COUNT}${NC} (${WG_PEER_NAMES[*]})"
    else
        echo -e "  Peer configs   : ${BOLD}skipped${NC} (wg0.conf already exists)"
    fi
    echo -e "  Auto-reboot    : ${BOLD}${AUTO_REBOOT}${NC}"
    echo -e "  Netdata        : ${BOLD}${INSTALL_NETDATA}${NC}"
    echo -e "${BOLD}${CYAN}─────────────────────────────────────────────${NC}"
    echo ""
    read -rp "Proceed with hardening? [y/N]: " CONFIRM
    [[ "${CONFIRM}" =~ ^[Yy]$ ]] || die "Aborted by user."
}

# ── Step 1: Prerequisites ─────────────────────────────────────────────────────
step_prereqs() {
    log_header "Step 1: Installing Prerequisites"

    run_cmd apt-get update -qq

    local pkgs=(curl wget ufw fail2ban wireguard wireguard-tools \
                auditd audispd-plugins logwatch unattended-upgrades \
                apt-listchanges qrencode)

    local to_install=()
    for pkg in "${pkgs[@]}"; do
        if dpkg -l "$pkg" 2>/dev/null | grep -q "^ii"; then
            log_info "$pkg already installed"
        else
            to_install+=("$pkg")
        fi
    done

    if [[ ${#to_install[@]} -gt 0 ]]; then
        log_info "Installing: ${to_install[*]}"
        run_cmd apt-get install -y "${to_install[@]}"
    fi

    log_info "All prerequisites satisfied"
}

# ── Step 2: Non-root user + sudo + SSH keys ───────────────────────────────────
step_user() {
    log_header "Step 2: Creating User ${NEW_USER}"

    if id "${NEW_USER}" &>/dev/null; then
        log_warn "User ${NEW_USER} already exists — skipping creation"
    else
        run_cmd useradd -m -s /bin/bash "${NEW_USER}"
        log_info "Created user ${NEW_USER}"
        # Lock password so only SSH key login works
        run_cmd passwd -l "${NEW_USER}"
        log_info "Password login locked for ${NEW_USER} (SSH key only)"
    fi

    run_cmd usermod -aG sudo "${NEW_USER}"
    log_info "User ${NEW_USER} is in the sudo group"

    # Grant passwordless sudo via a drop-in so the locked password doesn't block
    # privilege escalation. The SSH key is the authentication factor for this account.
    local sudoers_drop_in="/etc/sudoers.d/99-harden-${NEW_USER}"
    echo "${NEW_USER} ALL=(ALL:ALL) NOPASSWD:ALL" > "$sudoers_drop_in"
    chmod 440 "$sudoers_drop_in"
    # Validate before leaving it in place
    visudo -c -f "$sudoers_drop_in" >> "$LOG_FILE" 2>&1 \
        || die "sudoers drop-in failed validation: ${sudoers_drop_in}"
    log_info "Passwordless sudo granted via ${sudoers_drop_in}"

    # Deploy SSH key
    local ssh_dir="/home/${NEW_USER}/.ssh"
    local auth_keys="${ssh_dir}/authorized_keys"
    mkdir -p "$ssh_dir"
    chmod 700 "$ssh_dir"
    chown "${NEW_USER}:${NEW_USER}" "$ssh_dir"

    if grep -qF "$SSH_PUB_KEY" "$auth_keys" 2>/dev/null; then
        log_warn "SSH key already present in authorized_keys"
    else
        echo "$SSH_PUB_KEY" >> "$auth_keys"
        log_info "SSH public key added to ${auth_keys}"
    fi

    chmod 600 "$auth_keys"
    chown "${NEW_USER}:${NEW_USER}" "$auth_keys"

    log_info "User setup complete"
}

# ── Step 3: SSH hardening ─────────────────────────────────────────────────────
step_ssh() {
    log_header "Step 3: Hardening SSH"

    local sshd_conf="/etc/ssh/sshd_config"
    local drop_in="/etc/ssh/sshd_config.d/99-harden.conf"

    # Use a drop-in so we don't clobber the main config entirely
    cat > "$drop_in" <<SSHEOF
# Managed by harden-vps.sh
Port ${SSH_PORT}
PermitRootLogin no
PasswordAuthentication no
ChallengeResponseAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitEmptyPasswords no
Protocol 2
AuthorizedKeysFile .ssh/authorized_keys
SSHEOF

    chmod 600 "$drop_in"
    log_info "Wrote SSH drop-in config: ${drop_in}"

    # Ensure Include directive exists in main sshd_config
    if ! grep -q "^Include /etc/ssh/sshd_config.d/\*\.conf" "$sshd_conf" 2>/dev/null; then
        sed -i '1s|^|Include /etc/ssh/sshd_config.d/*.conf\n|' "$sshd_conf"
        log_info "Added Include directive to ${sshd_conf}"
    fi

    # Validate config before restarting
    sshd -t >> "$LOG_FILE" 2>&1 || die "sshd config test failed. Check ${drop_in}"
    log_info "sshd config validated"

    local ssh_svc
    ssh_svc=$(systemctl list-unit-files | grep -E '^ssh(d)?\.service' | awk '{print $1}' | head -1)
    run_cmd systemctl restart "${ssh_svc:-ssh}"
    log_info "SSH service restarted (port ${SSH_PORT})"
}

# ── Step 4: Kernel sysctl hardening ──────────────────────────────────────────
step_sysctl() {
    log_header "Step 4: Kernel Hardening (sysctl)"

    cat > /etc/sysctl.d/99-harden.conf <<'SYSEOF'
# Managed by harden-vps.sh
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
SYSEOF

    run_cmd sysctl --system
    log_info "Kernel hardening applied"
}

# ── Step 5: UFW ───────────────────────────────────────────────────────────────
step_ufw() {
    log_header "Step 5: Configuring UFW Firewall"

    # Reset to known state without prompting
    ufw --force reset >> "$LOG_FILE" 2>&1

    # Allow UFW to forward packets — required for WireGuard to route internet traffic
    sed -i 's/DEFAULT_FORWARD_POLICY="DROP"/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw
    log_info "UFW forward policy set to ACCEPT (required for WireGuard NAT)"

    run_cmd ufw default deny incoming
    run_cmd ufw default allow outgoing

    if [[ -n "$SAFETY_IP" ]]; then
        run_cmd ufw allow from "$SAFETY_IP" to any port "${SSH_PORT}" proto tcp comment "SSH safety IP"
        log_info "Safety rule: SSH from ${SAFETY_IP} always allowed"
    fi

    run_cmd ufw allow "${SSH_PORT}/tcp" comment "SSH"
    run_cmd ufw allow "${WG_PORT}/udp" comment "WireGuard"

    ufw --force enable >> "$LOG_FILE" 2>&1
    log_info "UFW enabled — deny in, allow out, SSH+WireGuard open"
    ufw status verbose >> "$LOG_FILE" 2>&1
}

# ── Step 6: fail2ban ──────────────────────────────────────────────────────────
step_fail2ban() {
    log_header "Step 6: Configuring fail2ban"

    cat > /etc/fail2ban/jail.local <<F2BEOF
# Managed by harden-vps.sh
[DEFAULT]
banaction = ufw
banaction_allports = ufw

[sshd]
enabled  = true
port     = ${SSH_PORT}
maxretry = 3
bantime  = 3h
findtime = 10m
F2BEOF

    chmod 644 /etc/fail2ban/jail.local
    run_cmd systemctl enable fail2ban
    run_cmd systemctl restart fail2ban
    log_info "fail2ban configured: maxretry=3, bantime=3h, action=ufw"
}

# ── Step 7: WireGuard ─────────────────────────────────────────────────────────
step_wireguard() {
    log_header "Step 7: Configuring WireGuard"

    local wg_dir="/etc/wireguard"
    local clients_dir="${wg_dir}/clients"
    local wg_if="wg0"
    local wg_conf="${wg_dir}/${wg_if}.conf"

    mkdir -p "$clients_dir"
    # 711: root can rwx; others can traverse (needed to reach clients/) but cannot list
    # wg0.conf remains 600 root:root so the private key is never exposed
    chmod 711 "$wg_dir"

    # Skip key generation if already configured — regenerating would invalidate all clients
    if [[ -f "$wg_conf" ]]; then
        log_warn "WireGuard config already exists at ${wg_conf} — skipping key generation"
        log_warn "To reconfigure from scratch, remove ${wg_conf} and rerun the script"
        chown -R "${NEW_USER}:${NEW_USER}" "$clients_dir"
        chmod 700 "$clients_dir"
        if systemctl is-active --quiet "wg-quick@${wg_if}" 2>/dev/null; then
            log_info "WireGuard ${wg_if} is already running"
        else
            run_cmd systemctl enable "wg-quick@${wg_if}"
            run_cmd systemctl start  "wg-quick@${wg_if}"
            log_info "WireGuard ${wg_if} started"
        fi
        return 0
    fi

    local pub_nic
    pub_nic=$(detect_public_nic)
    log_info "Public IP: ${PUBLIC_IP}"
    log_info "Public NIC: ${pub_nic}"

    # Generate server keypair
    local srv_priv srv_pub
    srv_priv=$(wg genkey)
    srv_pub=$(echo "$srv_priv" | wg pubkey)

    log_info "Generated server WireGuard keypair"

    # Write server config header
    cat > "$wg_conf" <<WGEOF
# Managed by harden-vps.sh
[Interface]
Address    = ${WG_SERVER_IP}/24
ListenPort = ${WG_PORT}
PrivateKey = ${srv_priv}
PostUp     = iptables -t nat -A POSTROUTING -o ${pub_nic} -j MASQUERADE
PostDown   = iptables -t nat -D POSTROUTING -o ${pub_nic} -j MASQUERADE

WGEOF

    chmod 600 "$wg_conf"

    # Generate peer configs
    local base_octet=1
    for (( i=0; i<WG_PEER_COUNT; i++ )); do
        base_octet=$(( i + 2 ))
        local peer_name="${WG_PEER_NAMES[$i]}"
        local peer_ip
        peer_ip=$(echo "$WG_SUBNET" | sed "s|0/[0-9]*$|${base_octet}|")
        local peer_priv peer_pub peer_psk
        peer_priv=$(wg genkey)
        peer_pub=$(echo "$peer_priv" | wg pubkey)
        peer_psk=$(wg genpsk)

        log_info "Generating peer config: ${peer_name} (${peer_ip})"

        # Append peer block to server config
        cat >> "$wg_conf" <<PEEREOF
### Peer ${peer_name}
[Peer]
PublicKey    = ${peer_pub}
PresharedKey = ${peer_psk}
AllowedIPs   = ${peer_ip}/32

PEEREOF

        # Write client config file
        local client_conf="${clients_dir}/${wg_if}-${peer_name}.conf"
        cat > "$client_conf" <<CLIENTEOF
[Interface]
PrivateKey = ${peer_priv}
Address    = ${peer_ip}/32
DNS        = ${WG_DNS}

[Peer]
PublicKey    = ${srv_pub}
PresharedKey = ${peer_psk}
Endpoint     = ${PUBLIC_IP}:${WG_PORT}
AllowedIPs   = ${WG_ALLOWED_IPS}
PersistentKeepalive = 25
CLIENTEOF

        chmod 600 "$client_conf"
        log_info "Peer config written: ${client_conf}"

        # Print QR code if available
        if command -v qrencode &>/dev/null; then
            echo -e "\n${GREEN}QR code for ${peer_name}:${NC}"
            qrencode -t ansiutf8 -l L < "$client_conf"
        fi
    done

    # Give the new user ownership of the clients directory so they can SCP/SFTP the configs
    chown -R "${NEW_USER}:${NEW_USER}" "$clients_dir"
    chmod 700 "$clients_dir"
    log_info "Client configs owned by ${NEW_USER} — accessible via SCP/SFTP"

    # Enable IP forwarding (also in sysctl but ensure it's live)
    sysctl -w net.ipv4.ip_forward=1 >> "$LOG_FILE" 2>&1

    # Enable and start WireGuard
    run_cmd systemctl enable "wg-quick@${wg_if}"
    run_cmd systemctl start  "wg-quick@${wg_if}"

    if systemctl is-active --quiet "wg-quick@${wg_if}"; then
        log_info "WireGuard ${wg_if} is running"
    else
        log_warn "WireGuard ${wg_if} may need a reboot if the kernel module isn't loaded"
    fi

    log_info "Client configs saved to: ${clients_dir}/"
}

# ── Step 8: Unattended upgrades ───────────────────────────────────────────────
step_upgrades() {
    log_header "Step 8: Unattended Upgrades"

    run_cmd dpkg-reconfigure -plow unattended-upgrades

    local reboot_conf="/etc/apt/apt.conf.d/50unattended-upgrades"

    if [[ "$AUTO_REBOOT" == "true" ]]; then
        if grep -q 'Unattended-Upgrade::Automatic-Reboot "true"' "$reboot_conf" 2>/dev/null; then
            log_info "Auto-reboot already enabled"
        else
            sed -i 's|//Unattended-Upgrade::Automatic-Reboot "false";|Unattended-Upgrade::Automatic-Reboot "true";|' "$reboot_conf" 2>/dev/null \
                || echo 'Unattended-Upgrade::Automatic-Reboot "true";' >> "$reboot_conf"
            sed -i 's|//Unattended-Upgrade::Automatic-Reboot-Time "02:00";|Unattended-Upgrade::Automatic-Reboot-Time "02:00";|' "$reboot_conf" 2>/dev/null \
                || true
            log_info "Auto-reboot enabled at 02:00"
        fi
    fi

    run_cmd systemctl enable unattended-upgrades
    run_cmd systemctl restart unattended-upgrades
    log_info "Unattended upgrades enabled"
}

# ── Step 9: Monitoring (auditd + logwatch) ────────────────────────────────────
step_monitoring() {
    log_header "Step 9: Monitoring — auditd + logwatch"

    # ── auditd rules ───────────────────────────────────────────────────────
    local audit_rules="/etc/audit/rules.d/99-harden.rules"
    cat > "$audit_rules" <<'AUDITEOF'
# Managed by harden-vps.sh

# SSH config changes
-w /etc/ssh/sshd_config -p wa -k ssh_config
-w /etc/ssh/sshd_config.d/ -p wa -k ssh_config

# User/password database
-w /etc/passwd -p wa -k user_db
-w /etc/shadow -p wa -k user_db
-w /etc/group  -p wa -k user_db
-w /etc/gshadow -p wa -k user_db

# Sudoers changes
-w /etc/sudoers    -p wa -k sudoers_changes
-w /etc/sudoers.d/ -p wa -k sudoers_changes

# Firewall config
-w /etc/ufw/ -p wa -k firewall_config

# Cron changes
-w /etc/cron.d/    -p wa -k cron_changes
-w /etc/crontab    -p wa -k cron_changes
-w /var/spool/cron -p wa -k cron_changes

# Login/logout events
-w /var/log/wtmp   -p wa -k login_events
-w /var/log/btmp   -p wa -k login_events
-w /var/log/lastlog -p wa -k login_events

# Privilege escalation
-w /bin/su    -p x -k priv_esc
-w /usr/bin/sudo -p x -k priv_esc

# Make rules immutable (requires reboot to change)
-e 2
AUDITEOF

    chmod 640 "$audit_rules"

    run_cmd systemctl enable auditd
    run_cmd systemctl restart auditd
    log_info "auditd enabled with hardening rules"

    # ── logwatch daily config ─────────────────────────────────────────────
    cat > /etc/logwatch/conf/logwatch.conf <<'LWEOF'
# Managed by harden-vps.sh
Output = mail
Format = html
MailTo = root
MailFrom = logwatch@localhost
Range = yesterday
Detail = Med
Service = All
LWEOF

    chmod 644 /etc/logwatch/conf/logwatch.conf
    log_info "logwatch configured for daily root reports"
}

# ── Step 10: Timezone ─────────────────────────────────────────────────────────
step_timezone() {
    log_header "Step 10: Setting Timezone"
    run_cmd timedatectl set-timezone UTC
    log_info "Timezone set to UTC (consistent log timestamps, no DST ambiguity)"
}

# ── Step 11: Netdata dashboard ────────────────────────────────────────────────
step_netdata() {
    log_header "Step 11: Netdata Dashboard"

    local wg_conf="/etc/wireguard/wg0.conf"

    # Derive WireGuard server IP and subnet wildcard from existing config
    local wg_ip wg_base wg_wildcard
    wg_ip=$(awk '/^Address/{print $3}' "$wg_conf" 2>/dev/null | cut -d/ -f1)
    [[ -n "$wg_ip" ]] || die "Could not read WireGuard IP from ${wg_conf}"
    wg_base=$(echo "$wg_ip" | grep -oE '^([0-9]+\.){2}[0-9]+')
    wg_wildcard="${wg_base}.*"

    # Install Netdata via official kickstart if not already present
    if command -v netdata &>/dev/null; then
        log_info "Netdata already installed — reconfiguring"
    else
        log_info "Downloading and installing Netdata (this may take a minute)"
        local kickstart="/tmp/netdata-kickstart.sh"
        curl -fsSL https://get.netdata.cloud/kickstart.sh -o "$kickstart" \
            >> "$LOG_FILE" 2>&1 || die "Failed to download Netdata kickstart script"
        bash "$kickstart" \
            --stable-channel \
            --disable-telemetry \
            --dont-start-it \
            --non-interactive \
            >> "$LOG_FILE" 2>&1 || die "Netdata installation failed"
        rm -f "$kickstart"
        log_info "Netdata installed"
    fi

    # Bind to the WireGuard interface only — not reachable from the public internet
    local netdata_conf="/etc/netdata/netdata.conf"
    cat > "$netdata_conf" <<NDEOF
# Managed by harden-vps.sh
[web]
    bind to = ${wg_ip}:19999
    allow connections from = ${wg_wildcard}
    allow dashboard from = ${wg_wildcard}
NDEOF
    chmod 644 "$netdata_conf"
    log_info "Netdata bound to ${wg_ip}:19999 (WireGuard interface only)"

    # fail2ban collector — reads /var/log/fail2ban.log via go.d plugin
    local go_d_dir="/etc/netdata/go.d"
    mkdir -p "$go_d_dir"
    cat > "${go_d_dir}/fail2ban.conf" <<'F2BEOF'
# Managed by harden-vps.sh
jobs:
  - name: local
    log_path: /var/log/fail2ban.log
    update_every: 30
F2BEOF
    chmod 644 "${go_d_dir}/fail2ban.conf"

    # Grant netdata read access to system logs (adm group) and systemd journal
    usermod -aG adm netdata
    usermod -aG systemd-journal netdata
    log_info "netdata user added to adm and systemd-journal groups"

    # UFW: allow Netdata only from the WireGuard interface
    # step_ufw resets rules, so this must run after it — which it does
    ufw allow in on wg0 to any port 19999 proto tcp comment "Netdata (WireGuard only)" \
        >> "$LOG_FILE" 2>&1
    log_info "UFW: port 19999 open on wg0 only"

    run_cmd systemctl enable netdata
    run_cmd systemctl restart netdata

    if systemctl is-active --quiet netdata; then
        log_info "Netdata running — connect via WireGuard then open http://${wg_ip}:19999"
    else
        log_warn "Netdata may not have started — check: journalctl -u netdata"
    fi
}

# ── Summary ───────────────────────────────────────────────────────────────────
print_summary() {
    echo ""
    echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${GREEN}║          Hardening Complete!             ║${NC}"
    echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  ${BOLD}Log file:${NC}        ${LOG_FILE}"
    echo -e "  ${BOLD}Non-root user:${NC}   ${NEW_USER}"
    echo -e "  ${BOLD}SSH port:${NC}        ${SSH_PORT}"
    echo -e "  ${BOLD}WireGuard port:${NC}  ${WG_PORT}"
    echo -e "  ${BOLD}WG client configs:${NC} /etc/wireguard/clients/"
    if [[ "${INSTALL_NETDATA:-false}" == "true" ]]; then
        local nd_ip
        nd_ip=$(awk '/^Address/{print $3}' /etc/wireguard/wg0.conf 2>/dev/null | cut -d/ -f1)
        echo -e "  ${BOLD}Netdata dashboard:${NC} http://${nd_ip}:19999 (WireGuard required)"
    fi
    echo ""
    echo -e "${YELLOW}  IMPORTANT — Before closing this session:${NC}"
    echo -e "  1. Open a NEW terminal and verify SSH works:"
    echo -e "     ${BOLD}ssh -p ${SSH_PORT} ${NEW_USER}@<server-ip>${NC}"
    echo -e "  2. Verify WireGuard status:"
    echo -e "     ${BOLD}systemctl status wg-quick@wg0${NC}"
    echo -e "  3. Transfer WireGuard client configs from /etc/wireguard/clients/"
    echo ""
    if [[ "$AUTO_REBOOT" == "false" ]]; then
        echo -e "${YELLOW}  Note: A reboot is recommended to apply all kernel changes.${NC}"
    fi
    echo ""
}

# ── Prior-run detection ───────────────────────────────────────────────────────
detect_prior_run() {
    [[ -f "/etc/ssh/sshd_config.d/99-harden.conf" ]]
}

# ── Add a single WireGuard peer (second-run menu option) ──────────────────────
add_wg_peer() {
    log_header "Add WireGuard Peer"

    local wg_conf="/etc/wireguard/wg0.conf"
    local clients_dir="/etc/wireguard/clients"
    local wg_if="wg0"

    [[ -f "$wg_conf" ]] || die "WireGuard config not found at ${wg_conf}. Run full hardening first."

    # Extract server private key and derive public key
    local srv_priv srv_pub
    srv_priv=$(awk '/^\[Interface\]/{f=1} f && /^PrivateKey/{print $3; exit}' "$wg_conf")
    [[ -n "$srv_priv" ]] || die "Could not extract server private key from ${wg_conf}"
    srv_pub=$(echo "$srv_priv" | wg pubkey)

    # Extract listen port
    local listen_port
    listen_port=$(awk '/^ListenPort/{print $3}' "$wg_conf")
    [[ -n "$listen_port" ]] || die "Could not extract ListenPort from ${wg_conf}"

    # Extract subnet base from server Address (e.g. 10.66.66.1/24 → 10.66.66)
    local server_addr subnet_base
    server_addr=$(awk '/^Address/{print $3}' "$wg_conf")
    subnet_base=$(echo "$server_addr" | grep -oE '^([0-9]+\.){3}' | sed 's/\.$//')
    [[ -n "$subnet_base" ]] || die "Could not determine WireGuard subnet from ${wg_conf}"

    # Find next available peer IP
    local next_octet=2
    while grep -q "${subnet_base}.${next_octet}/32" "$wg_conf" 2>/dev/null; do
        next_octet=$(( next_octet + 1 ))
        [[ $next_octet -gt 254 ]] && die "No available IPs left in the WireGuard subnet"
    done
    local peer_ip="${subnet_base}.${next_octet}"

    # Inherit DNS and AllowedIPs from an existing client config
    local dns="1.1.1.1" allowed_ips="0.0.0.0/0"
    local existing_client
    existing_client=$(ls "${clients_dir}"/*.conf 2>/dev/null | head -1 || true)
    if [[ -n "$existing_client" ]]; then
        dns=$(awk '/^DNS/{print $3}' "$existing_client" 2>/dev/null || echo "1.1.1.1")
        allowed_ips=$(awk '/^AllowedIPs/{print $3}' "$existing_client" 2>/dev/null || echo "0.0.0.0/0")
    fi

    # Read public IP from an existing client config's Endpoint line
    local pub_ip
    pub_ip=$(awk '/^Endpoint/{print $3}' "$existing_client" 2>/dev/null | cut -d: -f1)
    [[ -n "$pub_ip" ]] || die "Could not read server public IP from existing client config"

    # Ask for peer name
    local peer_name
    while true; do
        read -rp "$(echo -e "${YELLOW}[?]${NC} New peer name (alphanumeric, -, _, max 15 chars): ")" peer_name
        [[ "$peer_name" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] || { echo "  Invalid name."; continue; }
        if grep -q "^### Peer ${peer_name}$" "$wg_conf" 2>/dev/null; then
            echo "  A peer named '${peer_name}' already exists."
            continue
        fi
        break
    done

    log_info "Adding peer: ${peer_name} (${peer_ip})"

    # Generate keypair and preshared key
    local peer_priv peer_pub peer_psk
    peer_priv=$(wg genkey)
    peer_pub=$(echo "$peer_priv" | wg pubkey)
    peer_psk=$(wg genpsk)

    # Append peer block to server config
    cat >> "$wg_conf" <<PEEREOF

### Peer ${peer_name}
[Peer]
PublicKey    = ${peer_pub}
PresharedKey = ${peer_psk}
AllowedIPs   = ${peer_ip}/32
PEEREOF

    # Write client config
    mkdir -p "$clients_dir"
    local client_conf="${clients_dir}/${wg_if}-${peer_name}.conf"
    cat > "$client_conf" <<CLIENTEOF
[Interface]
PrivateKey = ${peer_priv}
Address    = ${peer_ip}/32
DNS        = ${dns}

[Peer]
PublicKey    = ${srv_pub}
PresharedKey = ${peer_psk}
Endpoint     = ${pub_ip}:${listen_port}
AllowedIPs   = ${allowed_ips}
PersistentKeepalive = 25
CLIENTEOF

    chmod 600 "$client_conf"

    # Set ownership to whoever owns the clients directory
    local dir_owner
    dir_owner=$(stat -c '%U' "$clients_dir" 2>/dev/null || echo "root")
    chown "${dir_owner}:${dir_owner}" "$client_conf"

    # Hot-reload WireGuard without dropping existing connections
    if systemctl is-active --quiet "wg-quick@${wg_if}" 2>/dev/null; then
        wg syncconf "$wg_if" <(wg-quick strip "$wg_if") >> "$LOG_FILE" 2>&1
        log_info "WireGuard reloaded — existing connections unaffected"
    else
        log_warn "WireGuard is not running; peer will be active after 'systemctl start wg-quick@${wg_if}'"
    fi

    # Print QR code if available
    if command -v qrencode &>/dev/null; then
        echo -e "\n${GREEN}QR code for ${peer_name}:${NC}"
        qrencode -t ansiutf8 -l L < "$client_conf"
    fi

    echo ""
    log_info "Done. Client config: ${client_conf}"
    echo -e "  Download it with:"
    echo -e "  ${BOLD}scp ${dir_owner}@<server-ip>:${client_conf} .${NC}"
    echo ""
}

# ── Reset WireGuard ───────────────────────────────────────────────────────────
reset_wireguard() {
    local wg_conf="/etc/wireguard/wg0.conf"
    local clients_dir="/etc/wireguard/clients"
    local wg_if="wg0"

    echo ""
    echo -e "${RED}  WARNING: This will permanently delete the WireGuard server config${NC}"
    echo -e "${RED}  and all client configs in ${clients_dir}/${NC}"
    echo -e "${RED}  Every existing client connection will stop working immediately.${NC}"
    echo ""
    read -rp "$(echo -e "${YELLOW}[?]${NC} Type 'yes' to confirm: ")" confirm
    if [[ "$confirm" != "yes" ]]; then
        echo "  Aborted — nothing was changed."
        return 1
    fi

    if systemctl is-active --quiet "wg-quick@${wg_if}" 2>/dev/null; then
        systemctl stop "wg-quick@${wg_if}"
        systemctl disable "wg-quick@${wg_if}"
        log_info "WireGuard service stopped and disabled"
    fi

    rm -f  "$wg_conf"
    rm -rf "$clients_dir"
    log_info "Deleted ${wg_conf} and ${clients_dir}/"
    log_info "WireGuard will be reconfigured from scratch"
}

# ── Second-run menu ───────────────────────────────────────────────────────────
show_menu() {
    echo ""
    echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${CYAN}║     Existing installation detected       ║${NC}"
    echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  ${BOLD}1)${NC} Re-run full hardening (re-applies all steps)"
    echo -e "  ${BOLD}2)${NC} Reset WireGuard and reconfigure from scratch"
    echo -e "  ${BOLD}3)${NC} Add a WireGuard peer config"
    echo -e "  ${BOLD}4)${NC} Install / reconfigure Netdata dashboard"
    echo -e "  ${BOLD}5)${NC} Exit"
    echo ""

    local choice
    while true; do
        read -rp "$(echo -e "${YELLOW}[?]${NC} Select an option [1-5]: ")" choice
        case "$choice" in
            1) return 0 ;;   # caller will proceed with ask_questions + run_all_steps
            2) reset_wireguard && return 0 ;;  # deletes wg0.conf then re-runs full wizard
            3) add_wg_peer; exit 0 ;;
            4) INSTALL_NETDATA="true"; step_netdata; exit 0 ;;
            5) echo "Exiting."; exit 0 ;;
            *) echo "  Please enter 1, 2, 3, 4, or 5." ;;
        esac
    done
}

# ── Run all hardening steps ───────────────────────────────────────────────────
run_all_steps() {
    step_prereqs
    step_user
    step_ssh
    step_sysctl
    step_ufw
    step_fail2ban
    step_wireguard
    step_upgrades
    step_monitoring
    step_timezone
    [[ "${INSTALL_NETDATA:-false}" == "true" ]] && step_netdata
    print_summary
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    touch "$LOG_FILE"
    chmod 600 "$LOG_FILE"
    log_info "harden-vps.sh started at $(date -Iseconds)"

    check_root
    check_distro

    if detect_prior_run; then
        show_menu  # exits on option 2/3; returns on option 1
    fi

    ask_questions
    run_all_steps
}

main "$@"
