# AUDIT MODULE: TELECOMMUNICATIONS, RF & NETWORK INFRASTRUCTURE
### Defensive Security Audit Manual for Cellular Core, Wi-Fi, Short-Range RF, and Layer 2/3 Networks

> **Scope & Standards:** Purely defensive verification and architectural hardening across cellular signaling (`3GPP TS 33.501`, `GSMA FS.11/FS.19/FS.20/FS.21`), enterprise/consumer wireless (`IEEE 802.11`, `IEEE 802.1X`), short-range RF (`Bluetooth Core v5.x`, `IEEE 802.15.4`, `IEEE 802.15.4z`, `LoRaWAN 1.1`), and campus/edge switching & routing (`RFC 6105`, `RFC 6811`, `RFC 8915`).

---

## 1. CELLULAR CORE & SIGNALING SECURITY AUDIT

### 1.1 Control-Plane, User-Plane & Subscriber Protection Matrix

| Audit Area | Architectural Flaw / Risk | Parent Weakness / Tactic | Severity | Defensive Verification & Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **SS7 MAP/CAP Border Filtering** | Unfiltered roaming STP accepting unauthenticated location, subscriber info, or call-routing queries from external GT prefixes | **Broken Access Control, Information Exposure** | **CRITICAL** | Enforce GSMA FS.11 Category 1/2/3 signaling firewall rules; block inbound MAP queries (`ATI`, `PSI`, `SRI-SM` from non-home networks) and validate SCCP Calling Party GT against roaming partner allowlists |
| **Diameter IPX Anomaly Screening** | Diameter Edge Agent (DEA) exposing internal HSS topology or accepting forged `Origin-Host`/`Origin-Realm` S6a/S6d queries | **Broken Access Control, Improper Authentication** | **CRITICAL** | Enforce GSMA FS.19 Diameter screening: enable topology hiding, correlate `Origin-Realm` with peer TLS/IP identity, and perform cross-layer IMSI/VPLMN consistency validation |
| **GTP-U / GTP-C Tunnel Anti-Spoofing** | Direct external routing to internal EPC/5GC interfaces (`S1-U`, `N3`, `S5/S8`) or unvalidated TEIDs permitting injected user-plane frames | **Broken Access Control, Spoofing** | **HIGH** | Deploy stateful GTP firewalls at roaming borders (`S8`/`N9`); drop GTP packets on non-roaming perimeter interfaces, validate TEID state against active GTP-C sessions, and verify source IP against peer SGW/UPF prefixes |
| **5G SA SUPI-to-SUCI Concealment** | 5G Standalone USIM/UDM provisioned with Null protection scheme, exposing permanent SUPI over the air during initial registration | **Cryptographic Failure, Information Exposure** | **HIGH** | Audit `3GPP TS 33.501` UDM/AUSF profiles; enforce ECIES Profile A (`Curve25519`) or Profile B (`P-256`) home-network public keys on USIMs and disable unauthenticated 2G/3G fallback where policy allows |
| **5G SBA TLS & OAuth 2.0 mTLS** | Service-Based Architecture (HTTP/2 over NFs) running cleartext HTTP/2 or omitting NRF OAuth 2.0 scope validation | **Cryptographic Failure, Lateral Movement** | **CRITICAL** | Mandate mutual TLS 1.3 between all Network Functions (`NF`) via NRF/SCP; enforce signed OAuth 2.0 JWT bearer tokens scoped to exact NF type, producer instance, and S-NSSAI |
| **SIM-Swap & Port-Out Controls** | Weak caller/agent verification or unprotected provisioning APIs enabling unauthorized IMSI/ICCID re-mapping | **Broken Access Control, Credential Access** | **CRITICAL** | Require hardware MFA or out-of-band confirmation before SIM re-provisioning; enforce subscriber port-out PIN locks, immutable audit trails, and cooling-off alerts on high-risk account changes |

### 1.2 Signaling & 5G Core Read-Only Verification Checklist
- [ ] **SS7 / Diameter Boundary:** Confirm Signaling Transfer Points (STP) and Diameter Edge Agents (DEA) drop internal-only message opcodes originating from IPX interconnects.
- [ ] **5G SUCI Enforcement:** Verify home network public key identifiers (`HN PubKey ID`) are non-zero (`Protection Scheme != 0`) across production USIM batches and UDM subscription records.
- [ ] **SBA Mutual Authentication:** Verify SCP/NRF logs confirm zero non-mTLS NF registrations and strict JWT expiration/audience checks per `3GPP TS 33.501` Clause 13.
- [ ] **GTP Rate-Limiting & Isolation:** Confirm management (`OAM`) and control-plane (`N2`/`N11`) VRFs are strictly isolated from GTP-U forwarding VRFs.

```sh
# Read-only 5G Core / NF configuration inspection (on containerized SBA / Open5GS / free5GC nodes)
grep -rnE "scheme|ecies|tls|oauth|mtls|verify_client" /etc/open5gs/ /etc/free5gc/ 2>/dev/null
kubectl get networkpolicies --all-namespaces 2>/dev/null
```

### 1.3 Cellular & Telecom API Sink -> Safe Replacement Pairs

| Unsafe Configuration / API Sink | Safe Defensive Replacement | Security Rationale |
| :--- | :--- | :--- |
| `SUCI Protection Scheme = 0 (Null)` | `ECIES Profile A (X25519) or Profile B (secp256r1)` | Prevents cleartext SUPI disclosure over radio interface |
| `SBA HTTP/2 h2c (Cleartext)` | `HTTP/2 over mTLS 1.3 + NRF OAuth 2.0 JWT` | Ensures mutual NF identity and least-privilege API calls |
| `Stateless IP-only ACL on Roaming Edge` | `Stateful GSMA FS.19/FS.20 GTP/Diameter Firewall` | Validates session state, TEID binding, and roaming plausibility |
| `KBA-only Agent SIM Replacement` | `Out-of-Band Cryptographic Approval + Port-Out PIN` | Eliminates social-engineered account takeover via SIM swap |

---

## 2. WI-FI SECURITY AUDIT (`IEEE 802.11` / `802.1X`)

### 2.1 Enterprise & AP Wireless Hardening Matrix

| Setting / Parameter | Insecure State | Secure Baseline | Parent Weakness / Tactic | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **Key Management (`wpa_key_mgmt`)** | `NONE`, `WPA-PSK` (legacy), or `WPS` enabled | `SAE` / `SAE-EXT-KEY` (Personal) or `WPA-EAP-SHA256` / `SUITE-B-192` (Enterprise) | **Cryptographic Failure, Credential Access** | **HIGH** |
| **Protected Mgmt Frames (`ieee80211w`)** | `0` (Disabled) or `1` (Optional on sensitive SSIDs) | `2` (Required for WPA3-SAE/Enterprise) | **Improper Authentication, Defense Evasion** | **MEDIUM** |
| **Cipher Suite (`rsn_pairwise`)** | `WEP`, `TKIP`, or `WPA1` (`wpa=1`/`3`) | `CCMP` (AES-128) or `GCMP-256` (`wpa=2` RSN only) | **Cryptographic Failure** | **HIGH** |
| **WPS (`wps_state`)** | `1` or `2` (PIN or Push-Button enabled) | `0` (Completely disabled) | **Improper Authentication** | **HIGH** |
| **EAP Method (`802.1X`)** | `PEAP/MSCHAPv2` without server cert validation | `EAP-TLS` with mutual X.509 certificates and pinned RADIUS CA/SAN | **Cryptographic Failure, Credential Access** | **HIGH** |
| **Guest Open Networks** | Unencrypted open SSID without isolation | Opportunistic Wireless Encryption (`OWE`) + client/VLAN isolation | **Information Exposure** | **MEDIUM** |

### 2.2 Read-Only Verification Commands (`iw`, `nmcli`, `hostapd`, `wpa_supplicant`)
```sh
# 1. Inspect local wireless interface capabilities, regulatory domain, and active link cipher/PMF
iw dev
iw list | grep -A 15 "Supported Ciphers"

# 2. Audit visible SSIDs, security modes, and encryption capabilities (NetworkManager)
nmcli -f SSID,BSSID,MODE,CHAN,SIGNAL,SECURITY dev wifi list
nmcli -s connection show "<SSID-PROFILE>" | grep -E "802-11-wireless-security|802-1x"

# 3. Read-only audit of hostapd and wpa_supplicant configs on APs/endpoints
grep -E "^(interface|ssid|auth_algs|wpa|wpa_key_mgmt|wpa_pairwise|rsn_pairwise|ieee80211w|sae_require_mfp|wps_state)" /etc/hostapd/hostapd.conf 2>/dev/null
grep -E "key_mgmt|eap=|ca_cert|subject_match|altsubject_match|ieee80211w" /etc/wpa_supplicant/*.conf 2>/dev/null
```

### 2.3 Wireless Sink -> Safe Replacement & Rogue AP Monitoring

| Unsafe Setting / Code Pattern | Safe Defensive Replacement | Verification / Control |
| :--- | :--- | :--- |
| `wpa_key_mgmt=WPA-PSK` + short passphrase | `wpa_key_mgmt=SAE` + `sae_require_mfp=1` (or `WPA-EAP` `EAP-TLS`) | Eliminates offline handshake capture risks and PMF downgrade |
| `ieee80211w=0` / `pmf=disable` | `ieee80211w=2` / `pmf=required` | Cryptographically signs deauth/disassoc management frames |
| `eap=PEAP` without RADIUS CA pinning | `eap=TLS` with client certs + MDM-enforced `ca_cert` & SAN pinning | Prevents Evil Twin credential harvesting |
| Unmonitored RF airspace | WIDS/WIPS authorized BSSID inventory + switch-port 802.1X NAC | Detects unauthorized APs bridged onto corporate wired ports |

---

## 3. BLUETOOTH & SHORT-RANGE RF AUDIT

### 3.1 Protocol Security Assessment Matrix

| Technology | Critical Flaw to Flag | Parent Weakness / Tactic | Severity | Required Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **BLE Pairing Mode** | `JustWorks` (`NoInputNoOutput`) used on devices handling commands or PII | **Improper Authentication, Cryptographic Failure** | **HIGH** | Enforce LE Secure Connections (`LESC`) with Numeric Comparison, Passkey Entry, or Out-of-Band (`OOB`) pairing |
| **BLE Key Size & Downgrade** | Accepting < 16-octet link encryption keys during SMP negotiation | **Cryptographic Failure** | **HIGH** | Enforce minimum encryption key size of 16 bytes (`128-bit`) in controller/host SMP policy |
| **BLE GATT Permissions** | Sensitive characteristics readable/writable on unencrypted or unauthenticated links | **Broken Access Control** | **HIGH** | Require encrypted + MITM-authenticated link permissions on all privileged GATT attributes |
| **Zigbee (`IEEE 802.15.4`)** | Reliance on well-known default Trust Center Link Key (`ZigBeeAlliance09`) | **Cryptographic Failure, Credential Access** | **HIGH** | Mandate Zigbee 3.0 unique per-device Install Codes to derive isolated Trust Center Link Keys |
| **Z-Wave** | Legacy Security 0 (`S0`) or unencrypted device inclusion for locks/alarms | **Cryptographic Failure** | **HIGH** | Require Z-Wave Security 2 (`S2 Access Control` / `S2 Authenticated`) with out-of-band ECDH Device Specific Key (`DSK`) |
| **LoRaWAN** | Static `ABP` deployment without persistent frame counters or shared `AppKey` across fleet | **Cryptographic Failure, Improper Authentication** | **HIGH** | Migrate to LoRaWAN 1.1+ `OTAA` with unique per-device root keys (`AppKey`, `NwkKey`) and strict monotonic `DevNonce`/`FCnt` verification |
| **NFC / RFID Access Control** | Access decisions based solely on cleartext ISO 14443 UID or deprecated Crypto-1 tags | **Improper Authentication** | **CRITICAL** | Deploy mutual AES-128/AES-256 cryptographic challenge-response (`DESFire EV2/EV3`) with diversified per-card keys |
| **Automotive Keyless / RKE** | Passive UHF/LF proximity checks without Time-of-Flight bounding or stale rolling codes | **Improper Authentication, Spoofing** | **HIGH** | Enforce `IEEE 802.15.4z` Ultra-Wideband (`UWB`) distance bounding, authenticated rolling codes, and motion-sleeping key fobs |

### 3.2 Read-Only Bluetooth & Short-Range Verification Commands
```sh
# Inspect local Bluetooth controller capabilities, Secure Connections, and Privacy settings
bluetoothctl show
btmgmt info
grep -E "^(ControllerMode|Privacy|JustWorksRepairing|MinEncryptionKeySize)" /etc/bluetooth/main.conf 2>/dev/null

# Audit Zigbee / LoRaWAN gateway config hygiene (verify install codes & OTAA enforcement)
grep -rnE "install_code|trust_center|otaa|abp|dev_nonce|s2_access" /etc/zigbee* /etc/chirpstack* 2>/dev/null
```

### 3.3 Embedded RF Code Sink -> Safe Replacement Pairs

| Unsafe Embedded API / Pattern | Safe Defensive Replacement | Platform Context |
| :--- | :--- | :--- |
| `BT_GATT_PERM_READ \| BT_GATT_PERM_WRITE` | `BT_GATT_PERM_READ_AUTHEN \| BT_GATT_PERM_WRITE_AUTHEN` | Zephyr RTOS BLE GATT characteristic definition |
| `BT_IO_NO_INPUT_NO_OUTPUT` (forces JustWorks) | `BT_IO_DISPLAY_YESNO` + LESC (`BT_SMP_OOB` / Numeric Comparison) | BLE Security Manager pairing capabilities |
| `{"encrypt-read", "encrypt-write"}` without MITM | `{"encrypt-authenticated-read", "encrypt-authenticated-write"}` | BlueZ D-Bus GATT characteristic flags |
| `if (memcmp(scanned_uid, ALLOW_UID, 4) == 0)` | `desfire_authenticate_aes_ev2(card_ctx, diversified_key)` | NFC/RFID physical access reader firmware |
| `LoRaWAN ABP` with hardcoded `DevAddr` & static `AppSKey` | `LoRaWAN 1.1 OTAA` with hardware-backed unique `DevEUI`/`AppKey` | LPWAN sensor firmware provisioning |

---

## 4. NETWORK LAYER 2 & LAYER 3 HARDENING AUDIT

### 4.1 Switching, Routing & Core Infrastructure Matrix

| Control Domain | Risk if Unconfigured | Parent Weakness / Tactic | Severity | Hardening Standard & Control |
| :--- | :--- | :--- | :--- | :--- |
| **Switch Port Security** | Arbitrary MAC flooding or unauthorized endpoint attachment to access ports | **Broken Access Control** | **MEDIUM** | Enable `switchport port-security` with `maximum 1-2`, violation `restrict`/`shutdown`, and shut down unused ports assigned to a non-routed parking VLAN |
| **DHCP Snooping & DAI** | Rogue DHCP assignment and ARP cache poisoning on local Layer 2 broadcast domains | **Spoofing, Lateral Movement** | **HIGH** | Enable `ip dhcp snooping` (`trust` on uplinks only) coupled with Dynamic ARP Inspection (`ip arp inspection vlan <id>`) validating IP-to-MAC bindings |
| **Native VLAN & DTP Pruning** | Double-tagged frame injection or dynamic trunk negotiation enabling VLAN hopping | **Broken Access Control, Defense Evasion** | **HIGH** | Explicitly set `switchport mode access` or `trunk`, enforce `switchport nonegotiate` (disable DTP), assign an unused non-VLAN-1 native VLAN, and prune allowed VLANs |
| **STP BPDU & Root Guard** | Rogue switches injecting superior BPDUs to hijack spanning-tree root topology | **Privilege Escalation, Defense Evasion** | **MEDIUM** | Enable `spanning-tree portfast` + `bpduguard enable` on all edge ports and `spanning-tree guard root` on distribution-to-access downlinks |
| **IPv6 RA Guard (`RFC 6105`)** | Unauthorized Router Advertisements hijacking default IPv6 gateway even on IPv4-primary LANs | **Spoofing, Lateral Movement** | **HIGH** | Enforce `ipv6 nd raguard` and DHCPv6 Guard policies on all switch access ports; allow RAs strictly on verified router uplinks |
| **BGP RPKI ROV (`RFC 6811`)** | Acceptance of hijacked or misoriginated BGP prefixes lacking valid ROAs | **Spoofing, Improper Input Validation** | **HIGH** | Configure RPKI validator cache (`RTR`) on eBGP edge routers, drop `RPKI Invalid` announcements, enforce strict prefix lists, and enable GTSM (`ttl-security`) |
| **DNSSEC & Resolver RRL** | Cache poisoning or open-resolver traffic amplification via forged/unbounded DNS responses | **Improper Input Validation, Cryptographic Failure** | **HIGH** | Enforce `dnssec-validation auto` on recursive resolvers, sign authoritative zones with ECDSA, scope `allow-recursion`, and apply Response Rate Limiting (`RRL`) |
| **Authenticated NTP / NTS** | Time-manipulation skewing certificate/Kerberos validation or `monlist` UDP reflection | **Improper Authentication, Integrity Failure** | **MEDIUM** | Migrate to Network Time Security (`NTS`, `RFC 8915`) in Chrony, restrict NTP `mode 6`/`mode 7` management queries, and disable `monitor` |

### 4.2 Read-Only L2/L3 Verification Commands
```sh
# --- Switch / Router (Cisco IOS-XE / NX-OS Read-Only Audit) ---
show port-security
show ip dhcp snooping
show ip arp inspection
show interfaces trunk
show spanning-tree summary
show ipv6 nd raguard policy
show bgp ipv4 unicast summary
show ip bgp rpki servers

# --- Linux / Edge Resolver / Time Services (Read-Only Audit) ---
ip -6 neigh show
chronyc tracking && chronyc authdata
grep -E "^(server|pool|nts)" /etc/chrony/chrony.conf 2>/dev/null
dig +dnssec @127.0.0.1 cloudflare.com A +multi | grep -E "flags:|RRSIG"
named-checkconf -p 2>/dev/null | grep -E "dnssec-validation|allow-recursion|rate-limit"
unbound-checkconf 2>/dev/null
```

### 4.3 L2/L3 Configuration Sink -> Safe Replacement Pairs

| Vulnerable Network Config | Safe Hardened Replacement | Protection Achieved |
| :--- | :--- | :--- |
| `switchport mode dynamic auto` (DTP active) | `switchport mode access` + `switchport nonegotiate` | Eliminates unauthorized trunk negotiation & VLAN hopping |
| `switchport trunk native vlan 1` + all VLANs | `switchport trunk native vlan 999` + `allowed vlan <list>` | Prevents native VLAN ambiguity and cross-VLAN leaks |
| `allow-recursion { any; };` in `named.conf` | `allow-recursion { trusted_subnets; };` + `rate-limit` | Stops open-resolver amplification and unauthorized recursion |
| Plain UDP `server time.example.com iburst` | `server time.example.com iburst nts` (Chrony NTS) | Authenticates time synchronization via TLS + AEAD cookies |
| Unfiltered `neighbor <peer> route-map ALLOW_ALL` | `rpki` Invalid-drop + strict IRR `prefix-list` + `ttl-security` | Mitigates BGP prefix hijacking and off-path TCP resets |

- **Audit Criteria:** (see Section 5 below)

---

## 4B. ENTERPRISE NETWORK APPLIANCES, NGFWs, ADCs & VPN CONCENTRATORS

Inspect router, switch, next-generation firewall (NGFW), load balancer/ADC, and VPN concentrator configurations strictly **read-only** across **Cisco IOS/IOS-XE/NX-OS/ASA/FTD, Palo Alto PAN-OS, Fortinet FortiOS/FortiGate, Juniper JunOS, Arista EOS, MikroTik RouterOS, Ubiquiti UniFi/EdgeOS, pfSense/OPNsense, VyOS, F5 BIG-IP, and Citrix NetScaler**:

| Control Surface | Unsafe Configuration (Flag in Audit) | Hardened Control & Baseline | Severity |
| :--- | :--- | :--- | :---: |
| **Management Plane Exposure** | WebUI/SSH/REST (`iControl`, FortiGate HTTPS, PAN-OS mgmt, RouterOS Winbox/API) reachable on untrusted WAN interfaces or `0.0.0.0/0` | Isolate mgmt in dedicated OOB VRF/interface with strict admin bastion ACLs & MFA | **CRITICAL** |
| **SNMP & Telemetry Authentication** | `snmp-server community public RO/RW` (SNMPv1/v2c plaintext) or SNMPv3 `noAuthNoPriv` | Disable SNMPv1/v2c; require SNMPv3 `authPriv` (SHA-256 + AES-128+) scoped by view ACLs | **HIGH** |
| **Admin Auth & Credential Storage** | Cleartext/Type-7 reversible passwords, local-only shared accounts, unencrypted Telnet/HTTP/TFTP/FTP | `username ... algorithm-type scrypt` (Type 8/9), central TACACS+/RADIUS with local fallback locked down, SSHv2 only | **HIGH** |
| **VPN & IPSec Suites** | IKEv1 Aggressive Mode PSK, weak DH groups (`Group 1/2/5`), 3DES/DES/MD5, SSL VPN TLS `< 1.2`, default OpenVPN static keys | Enforce IKEv2 (`AES-GCM`, `SHA-256`, `ECDH Group 19/20/14+`), WireGuard per-peer keys, SAML+MFA + device posture | **HIGH** |
| **Firmware & PSIRT Currency** | Unsupported EOSL firewall/ADC OS or unpatched edge CVEs (`PAN-OS`, `FortiOS`, `IOS-XE WebUI`, `NetScaler`, `BIG-IP`) | Verify firmware versions against vendor PSIRT & EOL schedules; track unverified offline firmware as `needs_validation` | **HIGH–CRITICAL** |

```sh
# Read-only Cisco / Firewall config grep (offline exported running-config)
grep -rnE "snmp-server community|password 7 |transport input (telnet|all)|ip http server|ikev1|aggressive|dh-group (1|2|5)" router_configs/ 2>/dev/null
```

---

## 5. FINAL TELECOM & NETWORK AUDIT CHECKLIST

- [ ] **Cellular Interconnects:** SS7/Diameter/GTP border firewalls verified against GSMA FS.11/FS.19/FS.20/FS.21; 5G SA uses SUCI ECIES + SBA mTLS/OAuth2.
- [ ] **Wi-Fi Posture:** Zero WEP/TKIP/WPS/unauthenticated open networks; WPA3-SAE or 802.1X EAP-TLS enforced with mandatory 802.11w PMF.
- [ ] **Short-Range RF:** BLE rejects `JustWorks` for privileged actions and enforces 128-bit keys; Zigbee/Z-Wave/LoRaWAN/NFC enforce cryptographic mutual authentication.
- [ ] **Layer 2 Isolation:** Port security, DHCP Snooping, DAI, BPDU Guard, RA Guard, and explicit DTP deactivation verified across all access switches.
- [ ] **Layer 3 & Core Services:** BGP RPKI ROV drops invalid origins; DNSSEC validation and NTS time synchronization verified active.
