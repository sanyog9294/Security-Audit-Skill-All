# AUDIT MODULE: AIR-GAP GOVERNANCE & PHYSICAL SIDE-CHANNEL CONTAINMENT
### Defensive Audit Manual for Air-Gapped Enclaves, Unidirectional Gateways, TEMPEST, and Physical Emanation Controls

> **Scope & Standards:** Purely defensive architectural and physical verification for high-assurance isolated enclaves (`SCIF`, `ICD 705`, `NSTISSAM TEMPEST/1-92`, `SDIP-27`, `NIST SP 800-53` Physical & Media Protection). Focuses on isolation boundaries, emission containment, peripheral controls, and supply-chain onboarding hygiene.

---

## 1. AIR-GAP GOVERNANCE & ZONE ARCHITECTURE AUDIT

### 1.1 Physical vs. Logical Separation Matrix

| Audit Control | Architectural Flaw / Risk | Parent Weakness / Tactic | Severity | Defensive Verification & Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **True Physical Separation** | Enclave relies solely on VLANs, VRFs, or host firewalls over shared switching/KVM fabric | **Broken Access Control, Lateral Movement** | **CRITICAL** | Verify completely separate physical switches, patch panels, power distribution, and dedicated single-zone KVM/console hardware |
| **Zero Wireless & Dual-Homing** | Enclave hosts retain enabled Wi-Fi/Bluetooth radios, cellular modems, or secondary bridged NICs | **Broken Access Control, Exfiltration** | **CRITICAL** | Physically remove wireless/cellular modules or disable in locked UEFI/BIOS + OS kernel; inspect cabling to verify single-enclave NIC attachment |
| **Data Diode Unidirectionality** | Cross-domain transfer relies on bidirectional firewalls, stateful TCP relays, or jump boxes | **Broken Access Control, Exfiltration** | **CRITICAL** | Enforce hardware optical data diodes (TX-only LED to RX-only photodiode without return fiber) coupled with protocol-break schema validation proxies |
| **Staging Kiosk Quarantine** | Media moved directly from untrusted networks to air-gapped workstations without sanitization | **Improper Input Validation, Initial Access** | **HIGH** | Mandate dedicated offline transfer kiosks performing multi-engine AV scanning, Content Disarmament & Reconstruction (CDR), SHA-256 hash verification, Two-Person Integrity (TPI), and non-persistent OS re-imaging |

### 1.2 Data Diode & Staging Transfer Verification Steps
1. **Optical Physics Check:** Confirm single-strand transmit fiber from low-to-high (or high-to-low) with physically absent return-path transceivers/fibers.
2. **Protocol-Break Validation:** Confirm proxy parsers strip non-allowlisted file types, macros, and active scripts before writing to the destination buffer.
3. **Kiosk Lifecycle Check:** Verify transfer kiosks boot from read-only/verified media and perform cryptographic wipe between sessions.

### 1.3 Read-Only Host Isolation & Radio Verification Commands
```sh
# Linux: Verify zero active wireless devices, audio/USB-storage modules, and single-zone interfaces
rfkill list
ip -br link show
lsmod | grep -E "iwlwifi|cfg80211|mac80211|bluetooth|btusb|snd|usb_storage|uas"
lspci -nn | grep -i -E "network|wireless|bluetooth|audio"
```

```powershell
# Windows (PowerShell): Audit disabled/removed status of wireless, Bluetooth, and audio devices
Get-PnpDevice | Where-Object { $_.Class -in @('Bluetooth','Net','MEDIA','AudioEndpoint') } |
  Select-Object Status, Class, FriendlyName, InstanceId
```

---

## 2. ACOUSTIC & THERMAL SIDE-CHANNEL CONTAINMENT AUDIT

### 2.1 Acoustic & Thermal Containment Matrix

| Containment Control | Vulnerability Indicator | Parent Weakness / Tactic | Severity | Defensive Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| **Audio Hardware Removal** | Onboard sound cards, speakers, internal piezo buzzers, or microphones present or enabled | **Information Exposure, Exfiltration** | **HIGH** | Physically desolder/disconnect internal speakers, microphones, and 3.5mm/USB audio jacks; disable HD Audio controllers in locked BIOS/UEFI and blacklist `snd_*` drivers |
| **Ultrasonic & Acoustic Masking** | Sensitive compute rooms lack acoustic dampening or permit proximity to untrusted recording devices | **Information Exposure, Exfiltration** | **MEDIUM** | Enforce acoustic baffling/sound masking in SCIF enclosures and restrict unvetted smartphones/recording electronics outside the perimeter |
| **Thermal Isolation & Rack Spacing** | Air-gapped chassis placed < 2m from untrusted/networked equipment or sharing enclosed thermal paths | **Information Exposure, Exfiltration** | **MEDIUM** | Maintain >= 2 meters physical separation from untrusted systems; segregate HVAC/exhaust ducts and prevent adjacent rack thermal coupling |
| **Fan Telemetry & Power Governors** | Unbounded CPU frequency scaling or variable PWM fan speed profiles tracking workload activity | **Information Exposure** | **LOW** | Configure fixed/constant-RPM chassis fan curves (or acoustic masking fans) and steady power/thermal governors on high-assurance hosts |

### 2.2 Read-Only Audio & Thermal Policy Verification
```sh
# Linux: Confirm zero ALSA audio cards detected and inspect CPU power/thermal governor settings
cat /proc/asound/cards 2>/dev/null || echo "No soundcards active"
cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null
ipmitool sensor list 2>/dev/null | grep -i -E "fan|temp"
```

---

## 3. ELECTROMAGNETIC (TEMPEST), POWER & MAGNETIC ISOLATION AUDIT

### 3.1 EMSEC, Power-Line & Cabling Verification Matrix

| Control Area | Non-Compliant State | Parent Weakness / Tactic | Severity | Required Engineering Control |
| :--- | :--- | :--- | :--- | :--- |
| **TEMPEST / Faraday Zoning** | Sensitive processing situated in unshielded rooms near exterior walls or untrusted tenants | **Information Exposure, Exfiltration** | **HIGH** | Validate room certification against `NSTISSAM TEMPEST/1-92` / `SDIP-27` zone attenuation requirements; inspect RF door gaskets and waveguide-beyond-cutoff vents |
| **Power-Line Filtering & UPS** | Classified systems share unfiltered building mains power circuits with untrusted rooms | **Information Exposure, Exfiltration** | **HIGH** | Route air-gapped circuits through certified TEMPEST power-line filters and dedicated double-conversion isolated UPS units |
| **Shielded & Optical Cabling** | Unshielded copper UTP, HDMI, DisplayPort, or USB cables routed in shared trays or near perimeters | **Information Exposure, Exfiltration** | **HIGH** | Replace copper inter-rack runs with fiber-optic cabling; enforce Red/Black conduit separation (>= 30cm–1m) and double-shielded `S/FTP` for short drops |
| **Magnetic & NFC Isolation** | Magnetic sensors or unshielded chassis adjacent to unmanaged RF/EM probes | **Information Exposure** | **MEDIUM** | Use steel-enclosed TEMPEST-rated chassis and enforce zone distance setbacks from external structural walls |

---

## 4. OPTICAL & VISUAL EMANATION CONTAINMENT AUDIT

### 4.1 Visual, Optical & Print Security Matrix

| Audit Point | Risk Condition | Parent Weakness / Tactic | Severity | Defensive Control & Verification |
| :--- | :--- | :--- | :--- | :--- |
| **Activity LED Baffling** | Unmasked HDD, NIC, power, or keyboard status LEDs (`Caps/Num/Scroll`) visible across sightlines | **Information Exposure, Exfiltration** | **HIGH** | Apply opaque physical baffling, remove/disconnect chassis activity LED headers, and disable software/firmware LED blink triggers in SCIFs |
| **Display Privacy & Placement** | Monitors visible through windows, doorways, glass walls, or lacking micro-louver privacy filters | **Information Exposure** | **MEDIUM** | Install narrow-angle micro-louver privacy filters on all screens; orient displays away from doors/windows and deploy TEMPEST low-emission monitors |
| **CCTV & Optical Line-of-Sight** | Surveillance cameras positioned with resolution/angle capable of reading screens, keystrokes, or LEDs | **Information Exposure** | **HIGH** | Audit CCTV field-of-view masks to cover only perimeter doors/corridors; ban smart glasses, wearables, and personal optical devices inside secure rooms |
| **Printer MIC & Spooler Hygiene** | Network-shared printers or unpurged print buffers retaining sensitive jobs or exposing Machine Identification Codes (MIC) | **Information Exposure, Broken Access Control** | **MEDIUM** | Use dedicated local non-wireless printers with volatile-RAM buffers, automated secure purge after each job, MIC policy review, and cross-cut shred/burn disposal |

---

## 5. PERIPHERAL, USB & SUPPLY-CHAIN PRE-DEPLOYMENT AUDIT

### 5.1 Endpoint Peripheral & Onboarding Matrix

| Control Domain | Exposure / Gap | Parent Weakness / Tactic | Severity | Remediation & Verification |
| :--- | :--- | :--- | :--- | :--- |
| **USB HID & Mass Storage Blocking** | Arbitrary USB flash drives or unapproved programmable HID keyboards accepted by OS/BIOS | **Broken Access Control, Initial Access** | **CRITICAL** | Disable unused USB ports in locked BIOS and install physical port locks; enforce `USBGuard` allowlists (Linux) or Device Installation Restrictions (Windows) blocking `USB Mass Storage` and unapproved `HID` VID/PIDs |
| **Media-Sanitization Kiosks** | Personal or unverified removable media permitted inside enclave boundaries | **Improper Input Validation, Initial Access** | **HIGH** | Enforce facility-owned serialized transfer media exclusively processed through offline write-verified CDR/multi-AV kiosks |
| **Hardware/Firmware Provenance** | Hardware deployed straight from commercial shipping into air-gapped enclave without verification | **Supply Chain Compromise, Persistence** | **CRITICAL** | Require tamper-evident packaging inspection, signed BOM/`SLSA` provenance, TPM Endorsement Key validation, and out-of-band vendor firmware checksum attestation prior to onboarding |
| **RF / Cellular TSCM Sweeps** | Absence of periodic spectrum sweeps allowing concealed RF transmitters inside SCIFs | **Information Exposure, Exfiltration** | **HIGH** | Enforce Faraday device lockers outside room entry and execute scheduled TSCM spectrum sweeps covering cellular, Wi-Fi, BLE, UWB, and sub-GHz bands |

### 5.2 Read-Only Peripheral & Print Policy Verification
```sh
# Linux: Inspect active USBGuard rules, usb-storage restrictions, and verify print spooler state
usbguard list-rules 2>/dev/null
cat /etc/modprobe.d/*usb* 2>/dev/null
lsusb
systemctl is-active cups 2>/dev/null || echo "CUPS disabled"
```

### 5.3 Air-Gap Sink -> Safe Architectural Replacement Pairs

| Unsafe Air-Gap Practice / Sink | Safe Defensive Replacement | Security Benefit |
| :--- | :--- | :--- |
| `Dual-homed jump host` bridging enclave & WAN | `Hardware optical data diode` + offline CDR staging kiosk | Physically prevents reverse-channel signaling across domains |
| Permissive `udev` auto-mounting USB ports | `USBGuard` explicit VID/PID/serial allowlist + physical port locks | Blocks unauthorized mass storage and rogue HID injection devices |
| Unshielded `HDMI/Cat6` along exterior walls | `Fiber-optic display/data extenders` + TEMPEST shielded conduit | Eliminates electromagnetic display/signal emanation |
| Unmasked chassis `HDD/NIC/Keyboard LEDs` | `Physical opaque LED baffles` + disconnected chassis activity headers | Prevents optical modulation leakage across room sightlines |
| Onboard HD Audio + internal speaker intact | `BIOS audio disabled` + physical speaker/mic removal + `snd` blacklist | Eliminates acoustic and ultrasonic covert communication paths |

---

## 6. AIR-GAP PHYSICAL & ADMINISTRATIVE AUDIT CHECKLIST

- [ ] **Zone & Diode Integrity:** Zero shared switching/KVM/power with lower zones; data diodes verified hardware-unidirectional; staging kiosks enforce CDR + TPI.
- [ ] **Acoustic & Thermal:** All speakers, mics, and BIOS audio codecs disabled/removed; >= 2m spacing from untrusted hardware; steady thermal/fan profiles verified.
- [ ] **EMSEC & Cabling:** TEMPEST zoning, power-line filters, isolated UPS, Red/Black cable separation, and optical/shielded cabling verified.
- [ ] **Optical & Print:** HDD/NIC/keyboard LEDs baffled or disconnected; privacy screens fitted; CCTV sightlines masked; printers volatile-RAM purged and offline.
- [ ] **USB, Provenance & TSCM:** Unauthorized USB Mass Storage/HID classes blocked by OS and physical locks; hardware provenance/TPM EK attested pre-deployment; TSCM sweeps scheduled.
