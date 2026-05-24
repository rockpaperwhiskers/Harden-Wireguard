# harden-vps.sh

An interactive bash script for hardening a freshly installed Ubuntu/Debian VPS. It walks you through a configuration wizard, then applies security hardening in ten sequential steps — SSH lockdown, UFW, fail2ban, kernel sysctl, WireGuard, unattended upgrades, and auditd/logwatch monitoring.

## Features

- Interactive setup wizard — all questions asked upfront, nothing applied until confirmed
- Auto-detects your current SSH session IP to prevent lockout
- Creates a non-root sudo user and deploys your SSH public key
- Hardens SSH: disables root login, password auth, sets MaxAuthTries 3
- UFW: deny incoming / allow outgoing, SSH and WireGuard rules
- fail2ban with UFW integration — 3 retries, 3-hour ban, 10-minute window
- Kernel sysctl hardening (SYN cookies, redirect protection, martian logging)
- WireGuard server setup with configurable number of peer config files
- Preshared keys per peer for additional security
- QR code output for each peer config (if `qrencode` is installed)
- Unattended security upgrades with optional auto-reboot
- auditd with rules covering SSH config, passwd, sudoers, cron, privilege escalation
- logwatch daily digest reports to root
- Optional Netdata dashboard — bound to WireGuard interface only, never exposed to the internet
- Full log written to `/var/log/harden-vps-<timestamp>.log`

## Requirements

- Ubuntu 20.04+ or Debian 10+ (tested on Ubuntu 22.04 LTS)
- Root access (`sudo`)
- Internet access for package installation
- Your SSH public key ready to paste or a path to the `.pub` file

## Second-run menu

If the script detects a previous installation (presence of `/etc/ssh/sshd_config.d/99-harden.conf`) it shows a menu instead of jumping straight into the wizard:

```
╔══════════════════════════════════════════╗
║     Existing installation detected       ║
╚══════════════════════════════════════════╝

  1) Re-run full hardening (re-applies all steps)
  2) Reset WireGuard and reconfigure from scratch
  3) Add a WireGuard peer config
  4) Install / reconfigure Netdata dashboard
  5) Exit
```

**Option 1** proceeds through the full wizard and re-applies every step (safe to run — see Idempotency below). WireGuard is skipped if `wg0.conf` already exists.

**Option 2** deletes `wg0.conf` and the `clients/` directory, stops the WireGuard service, then runs the full wizard so WireGuard is regenerated from scratch with new keys. Requires typing `yes` to confirm — all existing client connections will stop working.

**Option 3** adds a single new WireGuard peer without touching anything else:
- Reads the existing `wg0.conf` to extract the server public key, listen port, and subnet
- Automatically selects the next available IP in the subnet
- Inherits DNS and AllowedIPs settings from the first existing client config
- Prompts only for the new peer's name
- Appends the peer block to `wg0.conf` and writes a new client `.conf` to `/etc/wireguard/clients/`
- Hot-reloads WireGuard with `wg syncconf` so existing connections are not dropped
- Prints a QR code if `qrencode` is installed

**Option 4** installs or reconfigures the Netdata dashboard (see Step 11 below).

**Option 5** exits without making any changes.

## Idempotency

The script is safe to rerun. Each step checks existing state before making changes:

- **User** — skips `useradd` if the user exists; skips SSH key if already in `authorized_keys`
- **SSH** — rewrites the same drop-in config; validates before restarting
- **sysctl / fail2ban / monitoring** — config files are overwritten with the same content
- **UFW** — resets and re-applies all rules (any manually-added rules outside the script will be lost)
- **WireGuard** — if `/etc/wireguard/wg0.conf` already exists, key generation and peer config writing are **skipped entirely** to avoid invalidating existing client connections. The wizard also skips the peer questions in this case. To reconfigure WireGuard from scratch, remove `/etc/wireguard/wg0.conf` before rerunning.
- **Unattended upgrades** — `dpkg-reconfigure` is safe to run multiple times

## Usage

Copy the script to your VPS and run it as root:

```bash
wget https://your-host/harden-vps.sh   # or scp it from your machine
chmod +x harden-vps.sh
sudo bash harden-vps.sh
```

The wizard will prompt for all configuration values before making any changes. A summary is shown for confirmation before anything is applied.

## Wizard Prompts

| Prompt | Default | Notes |
|--------|---------|-------|
| Non-root username | — | Created if it doesn't exist |
| SSH public key | — | Paste key or enter a file path |
| SSH port | 22 | Change to reduce automated scanning noise |
| Safety IP | auto-detected | Your current SSH source IP — always allowed |
| WireGuard port | 51820 | UDP |
| WireGuard subnet | 10.66.66.0/24 | Server gets `.1`, peers get `.2`, `.3`, etc. |
| WireGuard DNS | 1.1.1.1 | Used in peer client configs |
| AllowedIPs | 0.0.0.0/0 | Full tunnel or split tunnel (VPN subnet only) |
| Peer count | 1 | Up to 50 |
| Peer names | peer1, peer2… | Alphanumeric, `-`, `_`, max 15 chars |
| Auto-reboot | no | Reboots at 02:00 after kernel upgrades |

## What Each Step Does

### Step 1 — Prerequisites

Installs required packages if not already present:
`curl`, `wget`, `ufw`, `fail2ban`, `wireguard`, `wireguard-tools`, `auditd`, `audispd-plugins`, `logwatch`, `unattended-upgrades`, `apt-listchanges`, `qrencode`

### Step 2 — Non-root User

- Creates the user with a home directory and bash shell
- Adds the user to the `sudo` group
- Deploys the provided SSH public key to `~/.ssh/authorized_keys`
- Locks password login for the account (SSH key access only)

### Step 3 — SSH Hardening

Writes `/etc/ssh/sshd_config.d/99-harden.conf` (a drop-in so the base config is not overwritten):

```
PermitRootLogin no
PasswordAuthentication no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitEmptyPasswords no
Protocol 2
```

The config is validated with `sshd -t` before the service is restarted.

### Step 4 — Kernel Hardening (sysctl)

Writes `/etc/sysctl.d/99-harden.conf`:

- `tcp_syncookies` — SYN flood protection
- `accept_redirects = 0` — disables ICMP redirect acceptance
- `send_redirects = 0` — disables ICMP redirect sending
- `accept_source_route = 0` — disables source routing
- `log_martians = 1` — logs packets with impossible source addresses
- `icmp_echo_ignore_broadcasts = 1` — ignores broadcast pings
- `rp_filter = 1` — reverse path filtering
- `ip_forward = 1` / `ipv6 forwarding = 1` — required for WireGuard routing
- `kernel.dmesg_restrict = 1` — restricts dmesg access
- `kernel.kptr_restrict = 2` — hides kernel pointers from non-root

### Step 5 — UFW Firewall

```
Default: deny incoming
Default: allow outgoing
Allow: <SSH_PORT>/tcp
Allow: <WG_PORT>/udp
Allow: <SAFETY_IP> → <SSH_PORT>/tcp   (if safety IP was set)
```

The firewall is reset to a clean state before rules are applied.

### Step 6 — fail2ban

Writes `/etc/fail2ban/jail.local`:

```ini
[DEFAULT]
banaction = ufw

[sshd]
enabled  = true
maxretry = 3
bantime  = 3h
findtime = 10m
```

Using `banaction = ufw` means fail2ban inserts UFW deny rules rather than raw iptables rules, keeping firewall management consistent.

### Step 7 — WireGuard

- Detects the server's public IP and primary network interface
- Generates a server keypair (`wg genkey` / `wg pubkey`)
- For each peer: generates a keypair and a preshared key (`wg genpsk`)
- Writes `/etc/wireguard/wg0.conf` (server config, permissions 600)
- Writes one client config per peer to `/etc/wireguard/clients/wg0-<name>.conf`
- Enables NAT masquerading via iptables PostUp/PostDown rules
- Enables and starts `wg-quick@wg0`
- Prints a QR code for each peer config (requires `qrencode`)

**Client config layout:**

```ini
[Interface]
PrivateKey = <peer-private-key>
Address    = 10.66.66.X/32
DNS        = 1.1.1.1

[Peer]
PublicKey    = <server-public-key>
PresharedKey = <preshared-key>
Endpoint     = <server-public-ip>:51820
AllowedIPs   = 0.0.0.0/0
PersistentKeepalive = 25
```

### Step 8 — Unattended Upgrades

- Reconfigures `unattended-upgrades` for automatic security updates
- Optionally enables `Automatic-Reboot "true"` with a reboot time of 02:00

### Step 9 — Monitoring

**auditd** rules written to `/etc/audit/rules.d/99-harden.rules`:

| Rule | Watches |
|------|---------|
| `ssh_config` | `/etc/ssh/sshd_config` and `.d/` |
| `user_db` | passwd, shadow, group, gshadow |
| `sudoers_changes` | sudoers and sudoers.d/ |
| `firewall_config` | /etc/ufw/ |
| `cron_changes` | crontab, cron.d/, spool |
| `login_events` | wtmp, btmp, lastlog |
| `priv_esc` | su, sudo execution |

Rules end with `-e 2` (immutable — requires a reboot to modify).

**logwatch** configured at `/etc/logwatch/conf/logwatch.conf` for a daily HTML digest sent to root.

### Step 11 — Netdata Dashboard (optional)

Netdata is only installed if selected during the wizard (or via the second-run menu option 3).

**Access restriction — two layers:**
1. Netdata binds to the WireGuard server IP only (e.g. `10.66.66.1:19999`) — it does not listen on the public interface at all
2. `allow connections from` in `netdata.conf` restricts the dashboard ACL to the WireGuard subnet

Access: connect to WireGuard first, then open `http://10.66.66.1:19999` in a browser.

**Collectors configured:**

| Collector | Data source | What it shows |
|-----------|-------------|---------------|
| fail2ban | `/var/log/fail2ban.log` | Active jails, banned IPs, ban/unban events |
| systemd-journal | journald (via `systemd-journal` group) | All service logs including SSH, UFW, WireGuard |
| System | built-in | CPU, memory, disk I/O, network throughput |
| iptables/nfacct | built-in | Packet counts per UFW rule |

The `netdata` user is added to the `adm` group (read access to `/var/log/*`) and the `systemd-journal` group (read access to journald) so all log collectors work without elevated privileges.

### Step 10 — Timezone

Sets the system timezone to UTC via `timedatectl set-timezone UTC`. UTC is enforced unconditionally — it eliminates DST-related log ambiguity and ensures consistent timestamps across log correlation tools (auditd, fail2ban, logwatch).

## After Running the Script

**Before closing your current session**, verify SSH access from a new terminal:

```bash
ssh -p <SSH_PORT> <NEW_USER>@<server-ip>
```

Check WireGuard is running:

```bash
sudo systemctl status wg-quick@wg0
sudo wg show
```

Transfer client configs from the server:

```bash
scp -P <SSH_PORT> <NEW_USER>@<server-ip>:/etc/wireguard/clients/* .
```

View the hardening log:

```bash
sudo cat /var/log/harden-vps-<timestamp>.log
```

## File Locations

| Path | Purpose |
|------|---------|
| `/etc/ssh/sshd_config.d/99-harden.conf` | SSH drop-in config |
| `/etc/sysctl.d/99-harden.conf` | Kernel hardening params |
| `/etc/fail2ban/jail.local` | fail2ban jail config |
| `/etc/wireguard/wg0.conf` | WireGuard server config (root:root 600) |
| `/etc/wireguard/clients/` | Per-peer client `.conf` files (owned by the new user, 700) |
| `/etc/audit/rules.d/99-harden.rules` | auditd rules |
| `/etc/logwatch/conf/logwatch.conf` | logwatch config |
| `/etc/apt/apt.conf.d/50unattended-upgrades` | Upgrade / reboot policy |
| `/var/log/harden-vps-<timestamp>.log` | Full run log |

## Sources

This script draws on patterns and techniques from the following open-source projects:

### [vps-harden](https://github.com/ranjith-src/vps-harden) by ranjith-src
The primary structural reference. The modular step layout, idempotency checks, SSH client IP detection logic, fail2ban jail configuration (UFW banaction, 3 retries, 3h ban), sysctl hardening parameters, auditd rule set, logwatch configuration, and unattended-upgrades handling are all adapted from this project.

> License: MIT

### [wireguard-install](https://github.com/angristan/wireguard-install) by angristan
The WireGuard installation and peer config generation approach. Specifically: the pattern for generating server and peer keypairs with `wg genkey`/`wg pubkey`, using `wg genpsk` for preshared keys, the `wg0.conf` server config structure with iptables PostUp/PostDown masquerade rules, the client `.conf` file layout, QR code generation via `qrencode`, and the `wg-quick@wg0` systemd service pattern.

> License: MIT

---

