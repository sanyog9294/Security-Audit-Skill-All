# AUDIT MODULE: HARDWARE, FIRMWARE & SILICON SECURITY
### Defensive Security Audit Manual for UEFI/BIOS, TPM 2.0, CPU Microarchitecture, DMA Interfaces, and Silicon Hardening

> **Scope & Standards:** Purely defensive verification and architectural hardening across platform firmware (`NIST SP 800-193`, `UEFI 2.10`), hardware root-of-trust (`TCG TPM 2.0`, `ARM PSA`), CPU microarchitectural mitigations, DMA isolation, and embedded constant-time / fault-tolerant code patterns.

---

## 1. UEFI / BIOS & BOOT INTEGRITY AUDIT

### 1.1 Boot Chain & Firmware Integrity Matrix

| Audit Control | Insecure Configuration / Flaw | Parent Weakness / Tactic | Severity | Defensive Verification & Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **UEFI Secure Boot** | Disabled, in Setup/Audit Mode, or enrolled with unauthorized custom keys | **Improper Authentication, Defense Evasion** | **HIGH** | Enforce Secure Boot User Mode with OEM/distro-verified `PK`, `KEK`, and `db` keys |
| **DBX Revocation Currency** | Outdated UEFI Forbidden Signature Database (`dbx`) allowing revoked shims/bootloaders | **Defense Evasion, Privilege Escalation** | **HIGH** | Update `dbx` via LVFS (`fwupdmgr`), vendor BIOS updates, or OS UEFI revocation updates |
| **Firmware Password & Setup Lock** | Unprotected UEFI setup menu permitting runtime boot-order or security toggles | **Broken Access Control** | **HIGH** | Set strong BIOS/UEFI supervisor password and lock setup changes for non-administrators |
| **SPI Flash Write-Protection** | Unlocked firmware flash (`BIOSWE=1`, `BLE=0`) allowing runtime SPI modification | **Privilege Escalation, Persistence** | **CRITICAL** | Verify platform locks SPI flash write enable (`BIOS_CNTL` lock bits) and enforces signed capsule updates |
| **Boot Order & External Boot** | Unauthenticated PXE/HTTP network boot or external USB prioritized over internal disk | **Broken Access Control, Defense Evasion** | **HIGH** | Disable PXE/network and external USB boot in production profiles; require admin auth for one-time boot overrides |

### 1.2 Read-Only Verification Commands (Linux & Windows)
```sh
# Linux: Check Secure Boot state, enrolled keys, DBX count, and fwupd HSI firmware security posture
mokutil --sb-state
mokutil --list-enrolled | grep -E "Subject:|Issuer:"
mokutil --dbx | grep -c "SHA256"
bootctl status | grep -E "Secure Boot|Firmware"
fwupdmgr security --force
```

```powershell
# Windows (PowerShell): Verify Secure Boot state and inspect DBX presence
Confirm-SecureBootUEFI
(Get-SecureBootUEFI -Name dbx).Bytes.Length
```

---

## 2. MEASURED BOOT, TPM 2.0 & HARDWARE ROOT-OF-TRUST AUDIT

### 2.1 Hardware Root-of-Trust Assessment Matrix

| Component | Vulnerability Condition | Parent Weakness / Tactic | Severity | Remediation & Verification |
| :--- | :--- | :--- | :--- | :--- |
| **TPM 2.0 Presence & State** | Discrete or firmware TPM disabled, cleared, or operating in legacy TPM 1.2 mode | **Cryptographic Failure, Defense Evasion** | **HIGH** | Enable TPM 2.0 (`TCG PC Client` profile), verify endorsement key (`EK`) provisioning, and keep TPM firmware patched |
| **Measured Boot & PCR Coverage** | Bootloader/kernel/initrd changes not measured into PCRs `0–11`, breaking attestation | **Defense Evasion, Broken Access Control** | **HIGH** | Verify SHA-256 PCR banks are active and populated (`PCR 0–7` firmware/Secure Boot, `PCR 8–11` bootloader/OS) |
| **FDE Key Protector Policy** | BitLocker using `Tpm`-only protector without pre-boot PIN on portable/high-risk hosts | **Credential Access, Hardware Physical Weakness** | **HIGH** | Require `TpmPin` (TPM + Pre-boot PIN) or `TpmStartupKey` bound to PCR 7/11; on Linux use LUKS2 bound to TPM2 + PIN |
| **Hardware RoT Attestation** | Intel Boot Guard / AMD PSP / Apple SEP / ARM TrustZone unprovisioned or unverified | **Improper Authentication, Persistence** | **CRITICAL** | Verify fused Verified+Measured Boot Guard profile, AMD PSP/Pluton active, Apple Full Security, or ARM TF-A/PSA RoT with anti-rollback counters |

### 2.2 Read-Only Verification Commands
```sh
# Linux: Inspect TPM 2.0 SHA-256 PCR values and fixed hardware capabilities
tpm2_pcrread sha256:0,1,2,3,4,5,6,7
tpm2_getcap properties-fixed | grep -E "TPM2_PT_FAMILY_INDICATOR|TPM2_PT_MANUFACTURER|TPM2_PT_FIRMWARE_VERSION"
systemd-cryptenroll --help >/dev/null 2>&1 && lsblk -f | grep crypto_LUKS
```

```powershell
# Windows (PowerShell): Check TPM health, BitLocker status, and Key Protector strength
Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled, TpmActivated, ManagedAuthLevel
manage-bde -status C:
(Get-BitLockerVolume -MountPoint C:).KeyProtector | Select-Object KeyProtectorType, KeyProtectorId
```

### 2.3 Key Protector Sink -> Safe Replacement Pairs

| Weak Boot / Encryption Pattern | Hardened Defensive Replacement | Protection Achieved |
| :--- | :--- | :--- |
| BitLocker `Tpm`-only protector (silent unlock) | `TpmPin` + PCR 7/11 binding + DMA protection | Blocks cold-boot/bus-sniffing key recovery on stolen devices |
| LUKS passphrase-only without boot integrity check | LUKS2 + `systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7+11 --tpm2-with-pin=yes` | Ties disk decryption to verified Secure Boot state and user PIN |
| Unsigned legacy BIOS/MBR boot | UEFI Secure Boot + Verified Boot Guard / ARM TrustZone RoT | Establishes immutable hardware-rooted verification chain |

---

## 3. CPU SPECULATIVE EXECUTION & MICROARCHITECTURAL MITIGATION AUDIT

### 3.1 Speculative & Transient Execution Verification Matrix

| Mitigation / Surface | Vulnerable Indicator | Parent Weakness / Tactic | Severity | Defensive Action |
| :--- | :--- | :--- | :--- | :--- |
| **Linux Kernel Vulnerability Sysfs** | Any entry reporting `Vulnerable` without active mitigation | **Information Exposure** | **HIGH** | Update CPU microcode (`intel-microcode` / `amd64-microcode`) and BIOS; remove disabling kernel flags (`mitigations=off`) |
| **Cross-Privilege / BHI / Retbleed** | Unmitigated `spectre_v2`, `retbleed`, `srso`, or `spectre_bhi` | **Information Exposure, Privilege Escalation** | **HIGH** | Enforce eIBRS/IBPB/BHI_DIS_S/SRSO mitigations and verify current kernel mitigation status |
| **Vector / Buffer Leakage** | Unmitigated `mds`, `taa`, `mmio_stale_data`, `gather_data_sampling` (Downfall), or `reg_file_data_sampling` | **Information Exposure** | **HIGH** | Apply microcode updates enabling `VERW` buffer clearing and GDS/RFDS silicon mitigations |
| **Microcode Currency** | Outdated BIOS or OS early-load microcode revision | **Information Exposure** | **MEDIUM** | Enforce both OEM BIOS firmware updates and OS early-initramfs microcode loading |
| **SMT / Hyper-Threading Policy** | SMT enabled on multi-tenant/confidential workloads susceptible to cross-sibling leakage (e.g., L1TF/MDS) | **Information Exposure** | **MEDIUM** | Evaluate `nosmt` or kernel Core Scheduling (`PR_SCHED_CORE`) for high-isolation compute nodes |

### 3.2 Read-Only Verification Commands
```sh
# Linux: Inspect all kernel transient execution vulnerability states and active microcode revision
grep -H . /sys/devices/system/cpu/vulnerabilities/*
grep -m 1 "microcode" /proc/cpuinfo
cat /sys/devices/system/cpu/smt/control
grep -o "mitigations=[^ ]*" /proc/cmdline || echo "Default mitigations active"
```

```powershell
# Windows (PowerShell): Audit SpeculationControl module flags (BTI, KVA Shadow, MDS)
Get-SpeculationControlSettings
```

---

## 4. DEBUG INTERFACES & DMA SURFACE AUDIT

### 4.1 Physical Debug & Direct Memory Access (DMA) Matrix

| Interface / Surface | Flaw / Exposure | Parent Weakness / Tactic | Severity | Verification & Hardening Control |
| :--- | :--- | :--- | :--- | :--- |
| **JTAG / SWD / Debug Fuses** | Production silicon shipped with active JTAG/SWD, DCI, or unlocked `DBGEN`/`SPIDEN` | **Broken Access Control, Hardware Physical Weakness** | **CRITICAL** | Permanently blow production debug disable eFuses/OTP bits; disable Intel DCI in FIT/BIOS; depopulate or seal PCB test headers |
| **IOMMU / VT-d / AMD-Vi / SMMU** | IOMMU disabled or running in passthrough mode (`iommu=pt`), permitting rogue PCIe DMA | **Privilege Escalation, Broken Access Control** | **HIGH** | Enable VT-d/AMD-Vi/SMMU in BIOS and enforce strict kernel IOMMU translation (`iommu=force iommu.strict=1`) |
| **Thunderbolt / USB4 External DMA** | External ports permitted unauthenticated PCIe tunneling without pre-boot IOMMU protection | **Hardware Physical Weakness, Privilege Escalation** | **HIGH** | Enable Kernel DMA Protection in UEFI/OS, require device authorization (`boltctl`), and disable PCIe tunneling on untrusted kiosks |
| **PCIe Peer-to-Peer Isolation (ACS)** | Virtualization hosts lacking PCIe Access Control Services (`ACS`) between endpoints | **Broken Access Control, Information Exposure** | **MEDIUM** | Verify PCIe ACS capabilities (`lspci -vvv`) so peer-to-peer DMA routes through the IOMMU for VFIO/VM isolation |

### 4.2 Read-Only Debug & DMA Verification Commands
```sh
# Linux: Verify IOMMU activation, IOMMU groups, Thunderbolt/USB4 authorization, and PCIe ACS
dmesg | grep -i -E "DMAR|IOMMU|AMD-Vi|SMMU" | head -n 20
ls /sys/kernel/iommu_groups/ | wc -l
boltctl list 2>/dev/null
cat /sys/bus/thunderbolt/devices/*/iommu_dma_protection 2>/dev/null
```

```powershell
# Windows: Verify Kernel DMA Protection via System Information / DeviceGuard CIM & single policy check
msinfo32 /report "$env:TEMP\sysinfo.txt" ; Select-String -Path "$env:TEMP\sysinfo.txt" -Pattern "Kernel DMA Protection"
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard | Select-Object SecurityServicesRunning
Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection" -ErrorAction SilentlyContinue
```

---

## 5. HARDWARE FAULT-INJECTION & SIDE-CHANNEL RISK REVIEW

### 5.1 Embedded Silicon, Memory & Firmware Resiliency Matrix

| Review Domain | Risk Indicator | Parent Weakness / Tactic | Severity | Defensive Design & Verification |
| :--- | :--- | :--- | :--- | :--- |
| **Timing Side-Channels in Crypto** | Secret-dependent branching, variable-time comparisons, or unmasked S-box LUTs | **Cryptographic Failure, Information Exposure** | **HIGH** | Audit firmware/smart-card code for constant-time primitives, masked arithmetic, and hardware crypto accelerators |
| **Fault-Injection (Glitch) Hygiene** | Single-check auth gates or unguarded conditional jumps vulnerable to voltage/clock/EM glitches | **Improper Authentication, Hardware Physical Weakness** | **HIGH** | Implement redundant/complementary state checks, loop counters, fail-closed trap states, and enable hardware glitch detectors |
| **DRAM Rowhammer Resilience** | Non-ECC memory or unmitigated DDR modules lacking Target Row Refresh (`TRR`) / `RFM` | **Hardware Physical Weakness, Privilege Escalation** | **MEDIUM** | Mandate multi-bit ECC (`dmidecode -t memory`), double refresh / `RFM`-capable DDR5 on high-assurance hosts, and monitor `edac-util` |
| **Chassis Tamper Sensors** | Absent or unmonitored physical intrusion switches / HSM active tamper meshes | **Hardware Physical Weakness, Defense Evasion** | **MEDIUM** | Verify BMC chassis intrusion alerts (`ipmitool`), audit SEL tamper logs, and enforce zeroization on HSM enclosure breach |
| **Signed Option ROM & Capsules** | Unsigned third-party PCIe Option ROM execution or unauthenticated firmware updates | **Improper Authentication, Persistence** | **HIGH** | Disable external PCIe Option ROM loading in UEFI; mandate cryptographically signed `ESRT` / UEFI capsule updates |

### 5.2 Constant-Time & Anti-Glitch Code Sink -> Safe Replacement Pairs

| Unsafe Embedded / Crypto Sink | Safe Defensive Replacement | Rationale |
| :--- | :--- | :--- |
| `if (memcmp(mac_a, mac_b, len) == 0)` | `if (CRYPTO_memcmp(mac_a, mac_b, len) == 0)` (or `sodium_memcmp`) | Eliminates early-exit timing oracle on MAC/PIN verification |
| `if (secret_bit) { out = a; } else { out = b; }` | `mask = -(uint32_t)(secret_bit & 1); out = (a & mask) \| (b & ~mask);` | Constant-time bitwise selection without branch prediction leaks |
| `uint8_t s = sbox[key_byte ^ pt_byte];` | Hardware AES peripheral or masked bitsliced AES implementation | Prevents cache/power DPA leakage from secret-indexed RAM/ROM lookups |
| `if (verify_sig() == OK) { boot_os(); }` | Dual redundant verification with inverted complement + fail-closed `halt()` | Prevents single voltage/clock glitch from skipping signature check |

### 5.3 Read-Only Memory ECC, Capsule & Tamper Verification Commands
```sh
# Check DRAM ECC capability and hardware error counters (Linux)
sudo dmidecode -t memory | grep -E "Error Correction Type|Total Width|Data Width|Type:"
edac-util -s 2>/dev/null

# Check UEFI Capsule ESRT firmware table and BMC chassis intrusion sensor
ls -la /sys/firmware/efi/esrt/entries/ 2>/dev/null
ipmitool sensor list 2>/dev/null | grep -i -E "intrusion|chassis|tamper"
```

---

## 6. HARDWARE & FIRMWARE AUDIT SIGN-OFF CHECKLIST

- [ ] **Boot & Firmware:** Secure Boot enabled in User Mode, `dbx` current, BIOS setup locked, SPI flash write-protect verified, PXE/USB boot disabled.
- [ ] **Root-of-Trust:** TPM 2.0 active with SHA-256 PCRs populated; portable endpoints enforce `TpmPin` or TPM2+PIN FDE; Boot Guard / PSP / SEP / TrustZone verified.
- [ ] **CPU Microarchitecture:** Zero unmitigated entries in `/sys/devices/system/cpu/vulnerabilities/*` or `Get-SpeculationControlSettings`; microcode current; SMT policy reviewed.
- [ ] **Debug & DMA:** Production JTAG/SWD/DCI fuses blown/locked; IOMMU/VT-d strict mode and Kernel DMA Protection active for PCIe/Thunderbolt/USB4.
- [ ] **Side-Channel & Physical:** Cryptographic code constant-time and glitch-hardened; ECC memory & chassis tamper telemetry verified; Option ROMs restricted.
