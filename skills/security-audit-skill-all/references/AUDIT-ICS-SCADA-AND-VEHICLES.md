# AUDIT MODULE: ICS, SCADA, AUTOMOTIVE & AEROSPACE/MARITIME
### Defensive Security Audit Manual for Operational Technology, Vehicles, Avionics, and Maritime Navigation

> **Auditor Safety Mandate:** Never execute active scanning, fuzzing, or unscheduled writes against live PLCs, RTUs, safety controllers, ECUs, or avionics buses. Perform verification exclusively via offline configuration exports, passive network captures (`PCAP`), architecture reviews, and read-only firewall/ACL queries.

---

## 0. SEVERITY & TAXONOMY CONVENTIONS

- **Severity Tiers:** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`
- **Taxonomy Mapping:** Every finding category maps to 2–3 high-level parent weakness classes or tactics (e.g., `Broken Access Control`, `Cryptographic Failure`, `Insecure Design`, `Privilege Escalation`, `Defense Evasion`, `Tampering`, `Impact`).
- **Primary Standards:** `IEC 62443`, `NIST SP 800-82`, `IEC 62351`, `IEEE 1815`, `ISO/SAE 21434`, `ISO 15118`, `DO-326A / ED-202A`, `IMO MSC.428(98)`.

---

## 1. INDUSTRIAL PROTOCOL SECURITY AUDIT

### 1.1 Protocol Audit Matrix

| Protocol & Port | Core Architectural Flaw | Read-Only Verification Check | Taxonomy | Severity | Required Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Modbus TCP** (`502/tcp`) & **Modbus Security** (`802/tcp`) | Cleartext protocol; zero native authentication or role enforcement on `502/tcp` | Verify firewall ACLs block `502/tcp` from IT/DMZ; inspect OT DPI rules for function-code allowlisting; confirm `802/tcp` TLS adoption | `Cryptographic Failure`, `Broken Access Control`, `Impact` | **CRITICAL** (IT-exposed) / **HIGH** | Isolate behind IEC 62443 DPI firewalls; allowlist read-only `FC 01–04` for historians, restrict write `FC 05/06/15/16` to engineering/master IPs; migrate to Modbus Security (`802/tcp` mTLS + RBAC) |
| **DNP3** (`20000/tcp`) | Legacy framing permits unauthenticated control (`Direct Operate`, `Cold Restart`) | Verify `IEEE 1815` SAv5/SAv6 enabled in outstation/master configs; check link-layer source/destination address ACLs; verify TLS wrapper | `Broken Access Control`, `Cryptographic Failure`, `Impact` | **CRITICAL** (unauthenticated control) / **HIGH** | Enforce DNP3 SAv5 (HMAC challenge-response) or SAv6 on critical function codes (`FC 3–6`, `13–18`, `20–21`); enforce link-layer address ACLs and TLS transport |
| **Siemens S7 / ISO-TSAP** (`102/tcp`) & **S7comm+** | Legacy S7comm lacks session integrity and allows unauthorized CPU `STOP`/block writes | Audit TIA Portal PLC protection level, physical key-switch position, `PUT/GET` flag, and S7comm+ TLS session config | `Broken Access Control`, `Cryptographic Failure`, `Tampering` | **CRITICAL** (unprotected `RUN-P`) / **HIGH** | Set PLC to **Complete Protection** (separate Read/Write/HMI passwords); lock key-switch to `RUN`; disable legacy `PUT/GET`; enforce S7comm+ TLS on S7-1200/1500 |
| **OPC UA** (`4840/tcp`) | `SecurityPolicy#None` or `Anonymous` tokens expose plant tags and write methods | Inspect server `SecurityPolicies`, `UserTokenPolicies`, `AutoAcceptUntrustedCertificates`, and node RBAC mappings | `Cryptographic Failure`, `Broken Access Control` | **CRITICAL** (`None` + writes) / **HIGH** | Disable `None`, `Basic128Rsa15`, and `Anonymous` tokens; enforce `Basic256Sha256` or `Aes256_Sha256_RsaPss` (`SignAndEncrypt`), manual cert trust lists, and per-node RBAC |
| **EtherNet/IP (CIP)** (`44818/tcp`, `2222/udp`) | Cleartext explicit messaging (`44818`) allows unauthenticated PLC config/logic changes | Inspect CIP Security TLS/DTLS status, firewall ACLs on `44818/tcp`, and IGMP snooping / VLAN scope on `2222/udp` multicast | `Broken Access Control`, `Cryptographic Failure`, `Impact` | **HIGH** | Restrict `44818/tcp` via stateful/DPI ACLs to authorized HMIs/EWS; enable CIP Security (TLS/DTLS + X.509); bound implicit I/O multicast to dedicated Control VLAN |
| **BACnet/IP** (`47808/udp`) | Unrestricted `BBMD`/`BDT` peers expose building HVAC/power controllers across subnets | Review `BBMD` Broadcast Distribution Tables, BMS VLAN isolation, and BACnet/SC (`TLS 1.3` WebSocket) deployment | `Broken Access Control`, `Insecure Design` | **HIGH** | Restrict `BDT` entries to trusted BMS gateways; segment BMS onto dedicated OT VLANs; adopt BACnet/SC for inter-building and IT-adjacent links |
| **IEC 61850** (`102/tcp` MMS, L2 GOOSE/SV) | Unauthenticated Layer-2 GOOSE/SV multicast frames risk false breaker trip commands | Audit Process Bus VLAN isolation (`802.1Q`), multicast MAC ACLs (`01:0C:CD:01:*`), and `IEC 62351` HMAC/TLS enforcement | `Cryptographic Failure`, `Tampering`, `Impact` | **CRITICAL** (unprotected protection bus) | Isolate GOOSE/SV onto dedicated Process Bus VLANs with switch MAC/VLAN filtering; enforce `IEC 62351-6` (HMAC/GMAC) for GOOSE/SV and `IEC 62351-3/4` (TLS) for MMS |

### 1.2 Modbus DPI Function-Code Allowlisting Policy

| Function Code Group | Modbus Codes | Authorized Sources | Policy Action |
| :--- | :--- | :--- | :--- |
| **Read Coils / Discrete / Registers** | `FC 01`, `02`, `03`, `04` | Local Area HMI, Level 3 Historian Collector | `ALLOW` (Read-Only Zone Rule) |
| **Single / Multiple Writes** | `FC 05`, `06`, `15`, `16`, `22`, `23` | Designated Control Master / Approved EWS only | `ALLOW` strictly per master-slave pair; `DENY` from Historian/IT |
| **Diagnostics & Device Management** | `FC 08`, `17`, `43` (MEI) | Offline Maintenance EWS during change window | `DENY` in steady-state DPI profile |
| **Legacy / Vendor Custom Codes** | Undocumented `FC 65–72`, `100–110` | Explicitly verified vendor engineering traffic | `DENY` by default; alert on occurrence |

### 1.3 OPC UA Configuration Verification (Unsafe vs. Safe)

Inspect the OPC UA server XML/JSON configuration export for weak policies, anonymous auth, and automatic certificate trust:

```xml
<!-- UNSAFE CONFIGURATION (Flag as CRITICAL / HIGH) -->
<SecurityPolicyUris>
  <String>http://opcfoundation.org/UA/SecurityPolicy#None</String>
</SecurityPolicyUris>
<UserTokenPolicies><UserTokenPolicy><TokenType>Anonymous_0</TokenType></UserTokenPolicy></UserTokenPolicies>
<AutoAcceptUntrustedCertificates>true</AutoAcceptUntrustedCertificates>

<!-- SAFE HARDENED CONFIGURATION -->
<SecurityPolicyUris>
  <String>http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256</String>
  <String>http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss</String>
</SecurityPolicyUris>
<UserTokenPolicies><UserTokenPolicy><TokenType>Certificate_2</TokenType></UserTokenPolicy></UserTokenPolicies>
<AutoAcceptUntrustedCertificates>false</AutoAcceptUntrustedCertificates>
```

### 1.4 Passive PCAP & Offline Verification Commands

Execute only against mirrored SPAN/TAP captures or offline device config exports:

```sh
# 1. Passive Modbus function-code inventory (verify only expected FC codes per master IP)
tshark -r ot_span_capture.pcap -Y "modbus" -T fields -e ip.src -e ip.dst -e modbus.func_code | sort -u

# 2. Detect cleartext OPC UA SecurityPolicy#None or Anonymous token negotiation
tshark -r ot_span_capture.pcap -Y "opcua" -T fields -e ip.src -e ip.dst -e opcua.security.policyuri | sort -u

# 3. Inventory IEC 61850 GOOSE publishers and verify expected VLAN IDs / APPIDs
tshark -r substation_span.pcap -Y "goose" -T fields -e eth.src -e vlan.id -e goose.appid -e goose.gocbRef | sort -u

# 4. Verify DNP3 source/destination link-layer pairs and Secure Auth objects
tshark -r dnp3_capture.pcap -Y "dnp3" -T fields -e ip.src -e dnp3.src -e dnp3.dst -e dnp3.al.func | sort -u
```

- [ ] **Siemens S7 / TIA Portal:** Confirm hardware key-switch is physically locked in `RUN` (never `RUN-P`) on production PLCs, Protection Level enforces separate Read/Write/HMI passwords, `PUT/GET` is disabled, and `S7comm+` TLS certificates are active.
- [ ] **DNP3 SAv5/SAv6:** Confirm `Aggressive Mode` is disabled on critical outstations, session keys rotate within policy intervals, and link-layer ACLs drop unapproved master addresses.
- [ ] **OPC UA RBAC:** Confirm read-only operator/historian identities cannot invoke `Write`, `Call`, or `AddNodes` services in the server address space.

---

## 2. OT NETWORK ARCHITECTURE & PURDUE MODEL SEGMENTATION AUDIT

**Taxonomy:** `Insecure Design`, `Broken Access Control`, `Lateral Movement`

```
[Level 4/5: Enterprise IT] ──X (Zero Direct L3 Route)──> [Level 1/2: Control & Supervisory]
         │                                                            ▲
         ▼                                                            │
[Level 3.5: Industrial DMZ (IDMZ)]                                    │
  ├── Bastion / Jump Host (MFA + Session Recording + Protocol Break)
  ├── Patch / AV Staging Server (Pull-Only Updates to Level 3)
  └── Unidirectional Data Diode (Outward-Only Historian & Log Replication)
```

### 2.1 Purdue Level Zone & Conduit Verification Matrix

| Purdue Level | Representative Assets | Permitted Conduits | Audit Failure Condition | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **Level 0–1 (Process & Basic Control)** | Sensors, actuators, PLCs, RTUs, IEDs, VFDs | Deterministic control traffic within cell; DPI-filtered supervisory polling from Level 2 | Direct routes from Enterprise IT, cloud VPNs, or multi-cell flat bridging | **CRITICAL** |
| **Level 2 (Area Supervisory)** | Local HMIs, SCADA servers, area alarms | Level 1 PLC polling; read-only replication to Level 3 Historian | Unencrypted VNC/RDP from IT; shared Windows domain controllers with IT | **HIGH** |
| **Level 3 (Site Operations)** | Site Historian, EWS, OT Patch/AV repository | Level 2 telemetry aggregation; pull-only staging from Level 3.5 IDMZ | Direct internet access for OS updates; dual-homed NICs bridging IT and OT | **HIGH** |
| **Level 3.5 (IDMZ)** | MFA Jump Hosts, Data Diodes, AV Kiosks | Protocol-terminated RDP/SSH bastions; outward-only optical data diode links | Pass-through Layer-3 routing between IT and OT subnets (`IP forwarding` enabled) | **CRITICAL** |
| **Level 4–5 (Enterprise IT / Cloud)** | ERP, BI analytics, Corporate AD, Email | Receive-only historian/log feeds via Level 3.5 IDMZ | Enterprise credentials valid in OT; IT vulnerability scanners hitting Level 1/2 | **CRITICAL** |

### 2.2 Read-Only Firewall, Routing & Identity Audit Checks

```sh
# Verify zero direct forwarding or IT CIDR routes leaking across OT firewall interfaces
nft list ruleset                 # Linux/OT firewall appliance read-only policy check
ip route show table all          # Verify strict VRF isolation between IDMZ and Control zones
```

- [ ] **Identity Plane Separation:** Confirm zero Active Directory forest trusts, shared Kerberos realms, or shared service accounts span Level 4/5 IT and Levels 0–3 OT.
- [ ] **Remote Vendor Access:** Confirm zero cellular/LTE modems or third-party cloud agents sit directly on PLC cabinets; all vendor access traverses IDMZ jump hosts with hardware MFA, time-bound approval, and full session recording.
- [ ] **Data Diodes:** Confirm enterprise historian mirrors and SIEM syslog forwarders traverse hardware-enforced optical unidirectional gateways with no inbound TCP return path.

---

## 3. HMI, ENGINEERING WORKSTATION (EWS) & SAFETY INSTRUMENTED SYSTEM (SIS) AUDIT

**Taxonomy:** `Broken Access Control`, `Privilege Escalation`, `Impact`

### 3.1 Workstation, HMI, Backup & SIS Hardening Checklist

| Asset / Control | Audit Verification Point | Unsafe Condition | Severity | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **Default Credentials** | Inspect HMI panels, RTUs, managed OT switches, and EWS software accounts | Factory vendor passwords or auto-login admin sessions in operator runtime | **CRITICAL** | Rotate all defaults, enforce role-separated operator vs. engineer accounts, configure kiosk auto-lock |
| **Remote Desktop (VNC / RDP)** | Inspect active listening services (`ss -tulnp` / `Get-NetTCPConnection`) and remote access configs | Unencrypted VNC (`5900/tcp`) or non-NLA RDP (`3389/tcp`) reachable outside local EWS rack | **HIGH** | Disable VNC; require TLS + NLA + MFA via IDMZ jump host; enforce view-only mode for monitoring |
| **USB & Physical Ports** | Inspect EWS/HMI BIOS settings, OS removable-storage policies, and chassis ports | Unlocked/active USB ports allowing unvetted flash drives on EWS/HMI | **HIGH** | Install physical USB port locks, disable USB mass storage in BIOS/GPO, mandate scan-kiosk workflow |
| **PLC Logic Backups** | Verify backup inventory, checksums, offline air-gapped storage, and restore test logs | Backups stored solely on online EWS or lacking integrity hashes and test restores | **HIGH** | Maintain offline encrypted + `SHA-256` signed golden backups of ladder logic, firmware, and switch configs |
| **SIS Physical Isolation** | Inspect network topology, wiring, and key-switch state of ESD / Fire & Gas / BMS controllers | SIS sharing switches, VLANs, or EWS engineering stations with BPCS networks | **CRITICAL** | Physically separate SIS controllers from BPCS; lock SIS key-switch to `RUN`; use dedicated SIS EWS and unidirectional read-only links to HMI |

### 3.2 Read-Only EWS / HMI Host Inspection Commands

```powershell
# Windows EWS/HMI: Inspect USB mass storage driver policy and active remote desktop listeners (read-only)
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -Name Start
Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -in @(3389, 5900, 5901, 22, 23) }
```

```sh
# Linux HMI/Gateway: Verify usb-storage kernel module is blacklisted and VNC/Telnet ports are absent
grep -rn "usb-storage" /etc/modprobe.d/
ss -tulnp | grep -E ":(23|5900|5901|3389)\b"
```

---

## 4. AUTOMOTIVE & EVSE SECURITY AUDIT (`ISO/SAE 21434`)

**Taxonomy:** `Insecure Design`, `Broken Access Control`, `Cryptographic Failure`

### 4.1 In-Vehicle Network, Gateway ECU & EVSE Audit Matrix

| Component / Standard | Audit Verification Criteria | Architectural Flaw / Risk | Severity | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **Central Gateway ECU** | Verify physical/logical bus partitioning between Infotainment/Telematics (`IVI`/`TCU`) and Safety-Critical CAN/CAN-FD (Powertrain, Steering, Braking, ADAS) | IVI or TCU shares raw CAN bus or gateway forwards unauthenticated frames to safety buses | **CRITICAL** | Enforce strict Central Gateway ECU routing tables with Arbitration ID allowlisting, rate-limiting, and domain isolation |
| **AUTOSAR SecOC** | Verify CMAC/HMAC cryptographic authentication and Freshness Value (`FV`) counters on actuator/safety PDUs | Safety-critical CAN/Ethernet frames accepted without cryptographic MAC verification | **CRITICAL** | Enable `SecOC` (`AES-128-CMAC` + synchronized monotonic `FV`) on critical ECUs with HSM key storage |
| **UDS (`ISO 14229`) & OBD-II** | Audit `0x02` Programming, `0x27` SecurityAccess, `0x2E` Write, `0x31` RoutineControl, and OBD-II gateway filtering | Predictable static seed-key XOR, missing vehicle-state gates, or unfiltered OBD-II bus access | **HIGH** | Enforce HSM-backed asymmetric/derived challenge-response for `0x27`, vehicle-stationary preconditions, and authenticated OBD-II firewalling |
| **Vehicle OTA Updates** | Inspect bootloader/OTA updater for asymmetric signature verification, encryption, and rollback protection | Unsigned/CRC-only packages, `HTTP` delivery, or missing monotonic version counter | **CRITICAL** | Enforce `ECDSA`/`Ed25519` verification in immutable HSM/Secure Boot prior to flash commit, `mTLS` transport, A/B partitions, and anti-rollback counters |
| **EVSE OCPP (`1.6J` / `2.0.1`)** | Inspect charger CSMS endpoint URL, TLS profile, auth credentials, and enclosure tamper sensors | Cleartext `ws://` WebSocket endpoint, shared charger password, or unsigned charger firmware | **HIGH** | Enforce `wss://` (`TLS 1.2+/1.3`) with `Security Profile 2/3` (`mTLS`), unique per-EVSE credentials, signed firmware, and physical tamper switches |
| **EVSE `ISO 15118`** | Verify V2G IPv6 communication enforces TLS, valid PKI chain validation (`OEM`/`MO`/`CPO`), and HomePlug GreenPHY isolation | Cleartext V2G session fallback (`ISO 15118-2` non-TLS) or unvalidated V2G certificates | **HIGH** | Enforce `TLS 1.2+/1.3` unconditionally (`ISO 15118-20`), strict PKI trust-chain/OCSP checks, and PLC link isolation |

### 4.2 Firmware & ECU Diagnostic Sink -> Safe Replacement Patterns

| Unsafe Implementation Sink | Security Impact | Safe Defensive Replacement |
| :--- | :--- | :--- |
| Static XOR or fixed-constant UDS `0x27` SecurityAccess key derivation | Trivial unauthorized flash/diagnostic escalation | HSM-backed `AES-CMAC` or `ECDSA` challenge-response using per-ECU unique keys + state preconditions (`speed == 0`) |
| Consuming safety-critical CAN signals directly in actuator logic without MAC checks | Unauthenticated bus frames alter physical vehicle behavior | Validate `AUTOSAR SecOC` truncated CMAC + monotonic `FreshnessValue` before passing PDU to application SWC |
| Verifying OTA image via `CRC32` / `SHA-256` hash without asymmetric signature | Tampered firmware images accepted on flash | Verify `ECDSA P-256/P-384` or `Ed25519` signature inside immutable BootROM/HSM before slot activation |
| EVSE configuration `"CentralSystemUrl": "ws://csms.example/ocpp"` | Cleartext OCPP tokens, telemetry, and remote start/stop commands | Enforce `"wss://csms.example/ocpp"` with `SecurityProfile: 3` (TLS + client X.509 certificate pinning) |

### 4.3 EVSE TLS & PKI Verification Checks

```sh
# Read-only check of OCPP CSMS or ISO 15118 TLS server endpoint cipher suites and certificate chain
openssl s_client -connect csms.example.com:443 -tls1_3 -showcerts </dev/null
```

- [ ] **OBD-II Port Gating:** Confirm physical OBD-II connector terminates at the Central Gateway ECU rather than directly wiring onto Powertrain/ADAS CAN buses.
- [ ] **EVSE Physical & Local Interface:** Confirm service Ethernet, UART, and USB ports inside the charger pedestal are disabled or locked behind tamper-monitored enclosures.

---

## 5. AVIONICS & MARITIME NAVIGATION INTEGRITY AUDIT

**Taxonomy:** `Insecure Design`, `Tampering`, `Impact`

### 5.1 Avionics Domain Isolation & Sensor Integrity (`DO-326A / ED-202A`)

| Audit Control | Verification Criteria | Failure Condition | Severity | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **IFE vs. Avionics Isolation** | Verify physical air-gap or certified unidirectional `ARINC 429` / `ARINC 664 (AFDX)` data diodes between `PIESD` (Passenger IFE/Wi-Fi) and `ACD`/`AISD` | Shared switches, bidirectional gateways, or unpoliced routing from cabin Wi-Fi to core avionics | **CRITICAL** | Enforce physical separation or DO-326A-certified unidirectional data diodes toward cabin domains |
| **ARINC 664 (AFDX) VL Policing** | Audit AFDX switch tables for strict Virtual Link (`VL`) Bandwidth Allocation Gap (`BAG`) policing and static routing | Unpoliced multicast or missing per-VL ingress rate limits on non-critical LRUs | **HIGH** | Enforce deterministic per-VL ingress policing and static AFDX switch configuration tables |
| **Maintenance Port Gating** | Verify onboard dataloading/maintenance Ethernet ports and `ARINC 665` load signatures | Maintenance ports active in flight or unsigned software part loads accepted | **HIGH** | Gate maintenance ports via Weight-on-Wheels (`WoW`) discrete hardware interlocks and require `ARINC 665` digital signatures |
| **GNSS & ADS-B Resilience** | Verify Flight Management System (`FMS`) cross-checks `GNSS` against `INS/IRS`, `DME/VOR/ILS`, and fuses `ADS-B` with `PSR`/`SSR`/`MLAT`/`TCAS` | Blind single-source `GNSS` or uncorroborated `ADS-B` (`1090ES`/`UAT`) feeding primary guidance | **HIGH** | Require multi-sensor navigation sanity voting (`RAIM` + inertial coasting) and radar/TCAS correlation |

### 5.2 Maritime Bridge & Navigation Systems (`IMO MSC.428(98)`)

| Maritime Asset | Audit Verification Criteria | Failure Condition | Severity | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **Bridge Network Segmentation** | Inspect network diagrams and switch configs separating `ECDIS`, Radar/ARPA, and Autopilot from crew/passenger `VSAT` | Crew Wi-Fi or corporate shipboard LAN routed to bridge navigation subnet | **CRITICAL** | Enforce physical air-gap or dedicated maritime firewalling between bridge navigation and VSAT/IT networks |
| **ECDIS Chart Update Hygiene** | Verify `S-57`/`S-63` `ENC` update workflow, OS USB lockdown, and application allowlisting on ECDIS consoles | Crew plugging personal/unscanned USB drives directly into ECDIS terminals | **HIGH** | Lock ECDIS USB ports to authorized hardware IDs; mandate multi-engine AV scan kiosk sanitization prior to chart ingestion |
| **AIS Anomaly Monitoring** | Verify bridge software validates `AIS` targets against `X/S-band` radar ARPA tracks and kinematic plausibility | Blind reliance on `AIS` coordinates without radar correlation or duplicate-`MMSI`/jump alerts | **MEDIUM** | Enable kinematic plausibility checks (impossible speed/turn rate, heading mismatch) and require radar corroboration |
