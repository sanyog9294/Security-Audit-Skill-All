# AUDIT MODULE: OPERATING SYSTEMS & SERVERS (LOCAL & SSH PORT 22)
### Defensive AI Agent Audit Manual for Linux, Windows, macOS, BSD, Container Hosts & Cloud Metadata

> **Audit Scope:** Strictly read-only host posture assessment across Linux, Windows Server/Workstation, macOS, FreeBSD/OpenBSD, container hosts, and cloud VMs via remote SSH (port 22), WinRM/PowerShell, local shell, or offline configuration bundles. Never modify live permissions, plant backdoors, run credential brute-force tools, or crash running daemons.

---

## 0. TAXONOMY & SCOPE INTAKE

- **Parent Weakness Classes / Tactics:** `Insecure Configuration`, `Privilege Escalation`, `Broken Access Control`, `Credential Access`, `Defense Evasion`.
- **Execution Modes:**
  - **Scenario A (SSH Port 22 Remote Audit):** Inspect remote banner, `sshd -T` config, service hardening, OS patches, and privilege boundaries.
  - **Scenario B (Local Interactive Shell Audit):** Execute read-only diagnostics on Linux/macOS/BSD/Windows hosts.
  - **Scenario C (Static Configuration Audit):** Review exported `/etc/`, GPO XML, registry policy exports, and `auditd` rules.

---

## 1. REMOTE SSH PORT 22 HARDENING & SERVICE AUDIT

### 1.1 Effective `sshd` Configuration Audit (`/etc/ssh/sshd_config`)
```sh
# Inspect effective runtime sshd configuration (handles Include drop-in files)
sshd -T 2>/dev/null | grep -iE "permitrootlogin|passwordauthentication|pubkeyauthentication|x11forwarding|maxauthtries|allowusers|allowgroups|ciphers|macs|kexalgorithms|permituserenvironment|allowtcpforwarding"
```

| Directive | Secure Baseline | Risk if Misconfigured | Qualitative Severity |
| :--- | :--- | :--- | :--- |
| `PermitRootLogin` | `no` | Direct root target exposure on port 22 | **HIGH** |
| `PasswordAuthentication` | `no` (SSH keys / hardware FIDO2 / certificates) | Online password guessing / credential stuffing | **MEDIUM** |
| `PubkeyAuthentication` | `yes` | Disables strong asymmetric authentication | **HIGH** |
| `PermitEmptyPasswords` | `no` | Unauthenticated account login | **CRITICAL** |
| `X11Forwarding` | `no` | Local display session exposure | **LOW** |
| `MaxAuthTries` | `3` or `4` | Excessive per-connection auth attempts | **MEDIUM** |
| `AllowUsers` / `AllowGroups` | Explicit least-privilege allowlist | Broad system/domain user login exposure | **MEDIUM** |
| `PermitUserEnvironment` | `no` | Environment injection (`LD_*`) via `~/.ssh/environment` | **HIGH** |
| `Ciphers` / `MACs` | AEAD (`aes256-gcm@openssh.com`, `chacha20-poly1305`) & `hmac-sha2-512-etm` | Weak CBC/3DES/SHA-1 cryptographic exposure | **MEDIUM** |

### 1.2 OpenSSH Version & Prefix-Truncation (Terrapin) Mitigation Check
```sh
ssh -V
sshd -T 2>/dev/null | grep -iE "ciphers|kexalgorithms"
```
- Verify OpenSSH `>= 9.6` (or vendor-backported strict KEX extension `kex-strict-c-v00@openssh.com`) whenever `chacha20-poly1305@openssh.com` or `*-etm@openssh.com` algorithms remain enabled (**MEDIUM**). Verify host private key files (`/etc/ssh/ssh_host_*_key`) carry `0600` root-only permissions.

---

## 2. LINUX LOCAL PRIVILEGE ESCALATION & HARDENING AUDIT

### 2.1 Kernel Version & Distribution Security Patch Currency
```sh
uname -r -m
cat /etc/os-release
```
- Cross-check running kernel build and `sudo` / `polkit` (`pkexec`) / `glibc` package versions against active vendor security advisories for unpatched local privilege escalation exposures (**HIGH–CRITICAL** if out of support or missing security updates).

### 2.2 SUID / SGID Binaries & POSIX Capabilities Audit
```sh
# Read-only inventory of SUID/SGID executables and file capabilities
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null
getcap -r / 2>/dev/null
```
- **Audit Criteria:** Flag non-standard or interactive utilities holding SUID root (`vim`, `find`, `less`, `python`, `perl`, `tar`, `nmap`, `env`) or unnecessary powerful capabilities (`cap_setuid`, `cap_dac_override`, `cap_sys_admin`, `cap_net_raw`) (**HIGH**).

### 2.3 Sudoers & Policy Audit (`/etc/sudoers`, `/etc/sudoers.d/`)
```sh
sudo -l 2>/dev/null
```
- Flag `NOPASSWD:` rules on shells, editors, package managers, scripting runtimes, or wildcards permitting path traversal (**HIGH–CRITICAL**). Confirm `env_reset` is enabled and `LD_PRELOAD` / `LD_LIBRARY_PATH` / `PYTHONPATH` are absent from `env_keep` (**HIGH**).

### 2.4 Scheduled Tasks, Systemd Units & Writable PATHs
```sh
ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null
systemctl list-timers --all
# Identify world-writable directories or files outside sticky /tmp
find /etc /usr /opt /var -xdev -perm -0002 -not -type l 2>/dev/null
```
- Verify all systemd unit files, `ExecStart=` targets, root cron scripts, and `/etc/ld.so.conf*` entries are root-owned and non-writable by unprivileged users or groups (**HIGH**). Confirm root's `$PATH` contains zero `.` or writable directories.

---

## 3. WINDOWS LOCAL OPERATING SYSTEM AUDIT

### 3.1 Unquoted Service Paths & Permissive Service ACLs
```powershell
# Detect unquoted service executable paths containing spaces (read-only)
Get-CimInstance -ClassName Win32_Service |
  Where-Object { $_.PathName -notlike '"*' -and $_.PathName -like '* *' } |
  Select-Object Name, PathName, StartMode, StartName

# Inspect Windows Installer elevated privilege policy
Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
Get-ItemProperty -Path "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
```
- Flag unquoted service paths whose parent intermediate folders allow standard-user write access (**HIGH**). Flag `AlwaysInstallElevated = 1` (**HIGH**). Audit service DACLs (`sc sdshow` / `icacls` on service executables) for non-admin modify rights (**HIGH–CRITICAL**).

### 3.2 Token Privileges, Defender / Firewall & Credential Guard Audit
```powershell
whoami /priv
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, TamperProtection, BehaviorMonitorEnabled
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
  Select-Object SecurityServicesConfigured, SecurityServicesRunning
```
- Flag unnecessary `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, or `SeTakeOwnershipPrivilege` assigned to non-essential service accounts (**HIGH**). Verify Credential Guard / LSA Protection (`RunAsPPL`) and Windows Defender Tamper Protection are active (**MEDIUM–HIGH**).

---

## 4. MACOS SECURITY & HARDENING AUDIT

```sh
csrutil status                                                      # System Integrity Protection (MUST be enabled)
spctl --status                                                      # Gatekeeper assessments (MUST be enabled)
fdesetup status                                                     # FileVault full-disk encryption
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode
```
- **Audit Checks:**
  - Verify **System Integrity Protection (SIP)**, **Gatekeeper**, and **FileVault** are enabled (**HIGH** if disabled on managed endpoints).
  - Inspect third-party `/Library/LaunchDaemons`, `/Library/LaunchAgents`, and `~/Library/LaunchAgents` plist files for root-executed binaries located in user-writable `/tmp` or `/Users` paths (**HIGH**).
  - Review macOS **TCC (Transparency, Consent, Control)** grants (`Full Disk Access`, `Accessibility`, `Screen Recording`, `Camera/Mic`) for stale or overly broad tools (**MEDIUM**). Verify XProtect/MRT signatures update automatically.

---

## 5. BSD (FREEBSD / OPENBSD) HARDENING AUDIT

- **OpenBSD:** Inspect `/etc/doas.conf` for overly permissive `nopass` rules (**HIGH**), review `sysctl kern.securelevel` (`>= 1` on production servers), verify `pf.conf` firewall rules (`pfctl -sr`), and audit custom network daemons for `pledge(2)` syscall restriction and `unveil(2)` filesystem isolation.
- **FreeBSD:** Audit `security.bsd.see_other_uids=0`, `security.bsd.see_other_gids=0`, `security.bsd.unprivileged_read_msgbuf=0` (`sysctl -a | grep security.bsd`), inspect `pf` / `ipfw` rulesets, and verify **Jails** do not expose raw sockets, devfs root mounts, or writable host nullfs paths (**HIGH**).

---

## 6. CLOUD COMPUTE INSTANCE METADATA AUDIT

Verify multi-tenant or internet-facing cloud VMs block unauthorized unprivileged access to instance metadata credential endpoints:
- **AWS EC2:** Require **IMDSv2** (`HttpTokens = required`, `HttpPutResponseHopLimit = 1`) so simple HTTP GET requests cannot obtain IAM role tokens without a PUT session header (**HIGH**).
- **GCP / Azure:** Verify host firewall / network-namespace rules block untrusted local processes from querying `metadata.google.internal` (`169.254.169.254`) without dedicated root/service-user egress rules (e.g., `iptables`/`nftables` UID owner match on `169.254.169.254`) (**MEDIUM–HIGH**).

---

## 7. CONTAINER HOST & KERNEL ISOLATION AUDIT

```sh
# Inspect Docker/containerd socket permissions and security module enforcement
ls -la /var/run/docker.sock /run/containerd/containerd.sock 2>/dev/null
aa-status 2>/dev/null || getenforce 2>/dev/null
sysctl kernel.unprivileged_userns_clone fs.protected_symlinks fs.protected_hardlinks kernel.dmesg_restrict kernel.kptr_restrict
```
- **Audit Requirements:**
  - Zero unprivileged users in the local `docker` group or with write access to `/var/run/docker.sock` (equivalent to root access — **CRITICAL**).
  - AppArmor or SELinux in **Enforcing** mode (**HIGH** if disabled on container hosts).
  - `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`, `kernel.kptr_restrict>=1`, `kernel.dmesg_restrict=1`, and cgroup v2 + user namespace remapping (`userns-remap`) configured where multi-tenant workloads run (**MEDIUM–HIGH**).

---

## 8. NETWORK STACK, FIREWALL, DNS & LOGGING AUDIT

```sh
# Linux listening sockets & firewall verification (read-only)
ss -tulpn
nft list ruleset 2>/dev/null || ufw status verbose 2>/dev/null || iptables -L -n -v
```
- **Network Services:** Flag unnecessary listening services bound to `0.0.0.0` or `::` (database ports, Redis, metrics exporters, RPC portmapper, X11, legacy Telnet/FTP/rsh) (**HIGH**).
- **Firewall & DNS/NTP:** Verify host firewalls default-deny inbound traffic (`DROP`/`REJECT`), `/etc/resolv.conf` points to trusted authenticated resolvers, and NTP (`chronyc tracking`) uses authenticated/trusted sources (**MEDIUM**).
- **Audit Logging:** Verify `auditd` / `journald` / Windows Event Log policies run continuously, forward logs remotely to tamper-resistant SIEM storage, and allocate adequate rotation storage (**MEDIUM**).

---

## 9. INSTALLED PACKAGE CURRENCY, OS EOL & SECURITY PATCH VERIFICATION

Every host OS audit MUST inventory running OS releases, kernels, core security packages, and installed userland software for **End-of-Life (EOL)** or pending security patches using the complete extraction and severity rules in **[`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`](AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md)** (§2–§3) and `scripts/check_versions_eol.py --host-os`:

```sh
# Linux (Debian/Ubuntu/RHEL/Alpine): read-only pending security upgrades & EOL check
cat /etc/os-release && uname -r -m
apt list --upgradable 2>/dev/null || dnf updateinfo list security --available 2>/dev/null || apk version -l '<' 2>/dev/null
```

```powershell
# Windows: read-only OS build, recent hotfixes, and pending WinGet package updates
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, Description, InstalledOn
winget upgrade --source winget 2>$null
```

- **Audit Criteria:** Flag any EOL OS branch (`Ubuntu 18.04/20.04` without ESM, `Debian 10/11`, `RHEL 7`, `Windows Server 2012/earlier`, unsupported Alpine minor releases) or missing critical kernel/TLS/elevation patches (`OpenSSL`, `OpenSSH`, `sudo`, `glibc`, `polkit`) as **`HIGH`** (`CRITICAL` if remotely exposed with active KEV). Record unverified offline checks as **`needs_validation`**.

---

## 10. WINDOWS & LINUX WORKSTATION / SERVER DEEP HARDENING BASELINES

### 10.1 Windows Desktop & Windows Server Baseline (`Workstation` / `Server` Parity)
```powershell
# BitLocker, UAC, LSA Protection (RunAsPPL), SMBv1, RDP NLA & WDAC/AppLocker (read-only)
manage-bde -status 2>$null
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name ConsentPromptBehaviorAdmin,EnableLUA
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -ErrorAction SilentlyContinue
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, RequireSecuritySignature, EncryptData
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name UserAuthentication,SecurityLayer
Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions
```
- **Checks:** Require BitLocker + TPM encryption on laptops/desktops (**HIGH** if disabled on mobile endpoints), `EnableLUA=1` + UAC prompting (`ConsentPromptBehaviorAdmin >= 1`), `RunAsPPL=1` on domain-joined workstations/servers, `EnableSMB1Protocol=$false` + SMB Signing/Encryption required, RDP `UserAuthentication=1` (NLA), WinRM HTTPS-only (`AllowUnencrypted=$false`), and WDAC/AppLocker enforcement on privileged servers/workstations.

### 10.2 Linux Server & Desktop Workstation Hardening
```sh
# LUKS Disk Encryption, Mount Options, Unattended Upgrades & Desktop Display Isolation (read-only)
lsblk -f | grep -iE "crypto_LUKS|lvm"
mount | grep -E " on (/tmp|/var/tmp|/dev/shm) "
systemctl is-enabled unattended-upgrades dnf-automatic.timer 2>/dev/null || true
echo "Session=$XDG_SESSION_TYPE"; xhost 2>/dev/null || true
```
- **Checks:** Verify LUKS encryption on Linux laptops/desktops (**HIGH** if unencrypted), `nodev,nosuid,noexec` on `/tmp` and `/dev/shm` (**MEDIUM**), active security auto-patch timers on servers/workstations, Wayland isolation over raw X11 (or `xhost` strictly closed — zero `SI:localuser` / `+` wildcards on shared workstations), and restrictive `polkit` rules in `/etc/polkit-1/` avoiding passwordless root GUI escalations (**HIGH**).

---

## 11. HYPERVISOR & VIRTUALIZATION MANAGEMENT AUDIT (`VMware vCenter` / `ESXi`)

*(Extracted defensively from `vmware-vcenter-attack` perimeter patterns — read-only inspection only; never upload files or probe unpatched CVE exploits.)*

| Control Surface | Risk / Misconfiguration | Required Hardened Baseline | Severity |
| :--- | :--- | :--- | :---: |
| **Management Interface Exposure** | vCenter (`443`/`5480` VAMI) or ESXi hostd reachable from corporate user LANs or public WAN | Isolate vCenter/ESXi management strictly in a dedicated OOB/Tier-0 admin VLAN behind jump-host bastion + MFA | **CRITICAL** |
| **MOB, SSH & ESXi Shell** | `Managed Object Browser (MOB)` enabled in production, or SSH / ESXi Shell left permanently running | Disable MOB in vpxd advanced settings, disable SSH & ESXi Shell via host lockdown (`Normal`/`Strict` Lockdown Mode) | **HIGH** |
| **vCenter SSO & LDAPS Binding** | Unencrypted LDAP (`389`) AD binding, unverified STS/SAML signing certs, or exposed unauthenticated plugin endpoints | Enforce LDAPS (`636`) with pinned CA certs, validate vCenter SSO/STS cert lifecycles, audit installed vSphere plugins for unused third-party extensions | **HIGH** |
| **VIB Signing & Patch Currency** | ESXi acceptance level downgraded to `CommunitySupported`, or EOSL/unpatched vCenter & ESXi builds | Maintain `PartnerSupported` or `VMwareAccepted` VIB acceptance levels, verify Secure Boot, and track vSphere build EOSL/VMSA security patches | **HIGH–CRITICAL** |

```sh
# ESXi / vCenter read-only posture checks (PowerCLI Get-* or local read-only shell)
esxcli system settings encryption get 2>/dev/null
esxcli software acceptance get 2>/dev/null
vim-cmd hostsvc/hostsummary 2>/dev/null | grep -iE "version|build|lockdown"
```
