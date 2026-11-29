# AUDIT MODULE: ACTIVE DIRECTORY & ENTERPRISE IDENTITY
### Defensive AI Agent Audit Manual for Kerberos, NTLM, AD CS, Directory ACLs, and Hybrid Cloud IAM

---

## 0. AUDIT PROTOCOL, TAXONOMY & SEVERITY MODEL

AI agents auditing Active Directory (AD), AD Certificate Services (AD CS), and Cloud Identity Providers (Entra ID / Okta) MUST execute strictly **read-only** inspection workflows. Never extract credential hashes, request forged certificates, modify ACLs, or spray passwords during audit verification.

### Qualitative Severity Tiers & Taxonomy Constraints
- **Parent Weakness / Tactic Mapping:** Map each finding to 2–3 high-level parent weakness classes or tactics (e.g., `Cryptographic Failure`, `Broken Access Control`, `Privilege Escalation`, `Credential Access`, `Lateral Movement`, `Defense Evasion`, `Injection`, `Insecure Configuration`) using the qualitative severity tiers below.
- **Qualitative Severity Scale:**
  - **CRITICAL:** Unauthenticated or standard-user path to Tier-0 / Domain Admin / Global Admin takeover, or widespread credential exposure across all directory assets.
  - **HIGH:** Direct privilege escalation to privileged groups/hosts, weak signing/channel binding enabling relay, or unapproved high-privilege OAuth/service principal exposure.
  - **MEDIUM:** Legacy protocol support, missing defense-in-depth controls, stale credential rotation, or partial policy enforcement gaps.
  - **LOW:** Minor hardening deviations, informational hygiene gaps, or isolated non-privileged configuration drift.
  - **INFORMATIONAL:** Baseline observations, inventory metrics, and architectural recommendations without direct weakness exposure.

---

## 1. ARCHITECTURAL FLAWS & UNSAFE SINK -> SAFE REPLACEMENT PAIRS

Directory and identity vulnerabilities frequently originate in unsafe application/script API sinks and insecure architectural defaults. Agents reviewing directory-integrated code, IaC templates, or GPO baselines should check these sink-to-replacement pairs:

| Domain | Unsafe Sink / Pattern | Safe Replacement / Control | Parent Weakness Classes |
| :--- | :--- | :--- | :--- |
| **Directory Queries** | String-concatenated LDAP filters (`"(uid=" + userInput + ")"`) via `DirectorySearcher` / `ldapsearch` | RFC 4515 hex-escaped parameters or typed SDK query builders + strict base DN scoping | `Injection`, `Broken Access Control` |
| **LDAP Transport** | Cleartext `LDAP://` (`389`) binds or `AuthenticationTypes.None` / disabled cert validation | `LDAPS://` (`636`) or StartTLS with `LDAPServerIntegrity=2` and `LdapEnforceChannelBinding=2` | `Cryptographic Failure`, `Credential Access` |
| **Service Auth** | Static AD user accounts holding SPNs with RC4 (`0x4`) or long-lived passwords | Group Managed Service Accounts (`gMSA` / `dMSA`) enforcing AES-256 (`0x18` / `0x10`) | `Cryptographic Failure`, `Credential Access` |
| **Delegation** | Unconstrained delegation (`TrustedForDelegation`) or unconstrained KCD with protocol transition | Resource-Based Constrained Delegation (RBCD) or Kerberos-only KCD scoped to Tier-matched targets | `Privilege Escalation`, `Lateral Movement` |
| **AD CS Templates** | `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x1`) with Client Auth EKU & no approval | Directory-sourced subject (`CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN` / UPN), `CT_FLAG_PEND_ALL_REQUESTS`, and RA signatures | `Broken Access Control`, `Privilege Escalation` |
| **Cloud App Auth** | Long-lived static `PasswordCredentials` (client secrets) or shared API tokens | Workload Identity Federation (`FederatedIdentityCredentials`), Managed Identities, or short-lived mTLS certs | `Credential Access`, `Insecure Configuration` |
| **OAuth Consent** | Broad `Application` Graph scopes (`Directory.ReadWrite.All`) + unrestricted user consent | Admin-approved consent workflow + resource-scoped / least-privilege permissions (`Sites.Selected`, delegated scopes) | `Broken Access Control`, `Privilege Escalation` |

---

## 2. KERBEROS AUTHENTICATION AUDIT

**Parent Weakness / Tactic Classes:** `Cryptographic Failure`, `Credential Access`, `Privilege Escalation`

### 2.1 Service Account SPN Hygiene, gMSA Adoption & Encryption Types
**Audit Rule:** Standard user accounts with Service Principal Names (SPNs) expose service ticket material to offline cracking if encrypted with RC4 or weak passwords. Service workloads should use Managed Service Accounts (`gMSA`) and enforce AES-128/AES-256.

**Read-Only Diagnostic Commands (PowerShell):**
```powershell
# Inspect standard user accounts with SPNs, password age, and supported encryption bitmasks
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName, PasswordLastSet, msDS-SupportedEncryptionTypes, Enabled, AdminCount |
  Select-Object SamAccountName, Enabled, AdminCount, PasswordLastSet, msDS-SupportedEncryptionTypes, @{N='SPNCount';E={$_.ServicePrincipalName.Count}}

# Verify Group Managed Service Account (gMSA) adoption and encryption settings
Get-ADServiceAccount -Filter * -Properties PrincipalsAllowedToRetrieveManagedPassword, msDS-SupportedEncryptionTypes, Enabled |
  Select-Object Name, Enabled, msDS-SupportedEncryptionTypes, PrincipalsAllowedToRetrieveManagedPassword
```

**Verification & Baseline Criteria:**
- **SPN Accounts:** Zero privileged/Tier-0 human accounts holding SPNs; non-gMSA SPN accounts must have password age `< 180` days and `>= 25`-character random passwords until migrated to `gMSA`.
- **Encryption Bitmask (`msDS-SupportedEncryptionTypes`):** Baseline is `16` (`0x10` AES256 only) or `24` (`0x18` AES128 + AES256). Values `0` (unset, defaulting to RC4 fallback in legacy configs), `4` (`0x4` RC4-HMAC), or `1`/`2` (DES) indicate cryptographic weakness (**HIGH** if privileged or RC4-only, **MEDIUM** otherwise).
- **Remediation:** Migrate eligible services to `gMSA`, rotate legacy SPN passwords, set `msDS-SupportedEncryptionTypes` to `24` (`0x18`) or `16` (`0x10`), and restrict domain Kerberos policy to AES-only (`SupportedEncryptionTypes` via GPO).

### 2.2 Kerberos Pre-Authentication Configuration Audit
**Audit Rule:** Every account must require Kerberos pre-authentication (`AS-REQ` timestamp proof) so unauthenticated requesters cannot obtain encrypted pre-auth material for offline guessing.

**Read-Only Diagnostic Command (PowerShell):**
```powershell
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} -Properties DoesNotRequirePreAuth, Enabled, PasswordLastSet, AdminCount |
  Select-Object SamAccountName, Enabled, AdminCount, DoesNotRequirePreAuth, PasswordLastSet
```

**Verification & Remediation:**
- **Baseline:** Command returns `0` enabled accounts. Any returned account is **HIGH** (**CRITICAL** if `AdminCount -eq 1`).
- **Remediation:** Enforce pre-authentication (`Set-ADAccountControl -Identity <Account> -DoesNotRequirePreAuth $false`) and immediately rotate the account password.

### 2.3 `krbtgt` Key Rotation Cadence & Ticket Lifetime Policies
**Audit Rule:** `krbtgt` password age determines the maximum validity window of compromised TGT signing keys. Ticket lifetimes must balance usability against stolen-ticket exposure.

**Read-Only Diagnostic Commands (PowerShell):**
```powershell
# Inspect krbtgt password rotation timestamp and key version
Get-ADUser -Identity krbtgt -Properties PasswordLastSet, msDS-KeyVersionNumber |
  Select-Object Name, PasswordLastSet, msDS-KeyVersionNumber

# Read-only extraction of Default Domain Policy Kerberos ticket lifetimes
[xml]$ddp = Get-GPOReport -Name "Default Domain Policy" -ReportType Xml
$ddp.GPO.Computer.ExtensionData.Extension.Account |
  Where-Object { $_.Type -eq 'Kerberos' -and $_.Name -in @('MaxTicketAge','MaxRenewAge','MaxServiceAge','MaxClockSkew') } |
  Select-Object Name, SettingNumber
```

**Baseline & Severity:**
- **`krbtgt` Age:** Must be rotated `< 180` days (`HIGH` if `> 365` days or never rotated since domain creation; `MEDIUM` if `180–365` days). Post-incident recovery requires **two** rotations separated by `> MaxTicketAge` (minimum 10–12 hours) to purge both current and prior keys (`N` and `N-1`).
- **Ticket Lifetimes:** `MaxTicketAge <= 10` hours (Tier-0 via Auth Policy `<= 4` hours), `MaxRenewAge <= 7` days, `MaxServiceAge <= 600` minutes, `MaxClockSkew <= 5` minutes (`MEDIUM` if exceeded).

### 2.4 Kerberos Delegation Audit (Unconstrained, Constrained & RBCD)
**Audit Rule:** Delegation controls define which services can impersonate users across hosts. Unconstrained delegation caches forwarded TGTs in memory; overly broad KCD or writable RBCD attributes enable lateral privilege escalation.

**Read-Only Diagnostic Commands (PowerShell):**
```powershell
# 1. Unconstrained Delegation (excluding Domain Controllers PrimaryGroupID 516)
Get-ADObject -Filter {(TrustedForDelegation -eq $true) -and (PrimaryGroupID -ne 516)} -Properties TrustedForDelegation, ObjectClass, ServicePrincipalName, userAccountControl |
  Select-Object Name, ObjectClass, TrustedForDelegation, userAccountControl

# 2. Classic Constrained Delegation (KCD) & Protocol Transition (S4U2Self)
Get-ADObject -Filter {msDS-AllowedToDelegateTo -like "*"} -Properties msDS-AllowedToDelegateTo, TrustedToAuthForDelegation, ObjectClass |
  Select-Object Name, ObjectClass, TrustedToAuthForDelegation, msDS-AllowedToDelegateTo

# 3. Resource-Based Constrained Delegation (RBCD)
Get-ADComputer -Filter * -Properties PrincipalsAllowedToDelegateToAccount |
  Where-Object { $_.PrincipalsAllowedToDelegateToAccount } |
  Select-Object Name, PrincipalsAllowedToDelegateToAccount
Get-ADObject -Filter {msDS-AllowedToActOnBehalfOfOtherIdentity -like "*"} -Properties msDS-AllowedToActOnBehalfOfOtherIdentity, ObjectClass |
  Select-Object Name, ObjectClass, DistinguishedName

# 4. Verify Tier-0 / privileged accounts block delegation
Get-ADUser -Filter {(AdminCount -eq 1) -and (AccountNotDelegated -eq $false)} -Properties AdminCount, AccountNotDelegated |
  Select-Object SamAccountName, AdminCount, AccountNotDelegated
```

**Verification & Remediation:**
- **Unconstrained Delegation (`CRITICAL`):** Zero non-DC hosts/accounts may hold `TrustedForDelegation = True`. Replace immediately with RBCD or KCD.
- **Constrained Delegation (`HIGH`):** Review `TrustedToAuthForDelegation = True` (protocol transition) and ensure `msDS-AllowedToDelegateTo` never targets Tier-0 services (`ldap`, `cifs`, `host`, `krbtgt` on DCs).
- **RBCD (`HIGH`):** Verify `PrincipalsAllowedToDelegateToAccount` contains only authorized front-end servers and audit directory ACLs so non-admins cannot write `msDS-AllowedToActOnBehalfOfOtherIdentity` (e.g., restrict `MachineAccountQuota` to `0` at domain level).
- **Privileged Protection (`HIGH`):** Set `AccountNotDelegated = True` and enforce `Protected Users` membership on all Tier-0 identities.

---

## 3. NTLM & LEGACY PROTOCOL HARDENING AUDIT

**Parent Weakness / Tactic Classes:** `Lateral Movement`, `Credential Access`, `Insecure Configuration`

### 3.1 SMB Signing, LDAP Signing & Channel Binding Audit
**Audit Rule:** Unsigned SMB/LDAP connections and absent LDAP Channel Binding allow active on-path tampering and cross-protocol NTLM authentication relay to Domain Controllers and servers.

**Read-Only Diagnostic Commands (PowerShell):**
```powershell
# SMB Server & Client Signing Verification
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, EnableSecuritySignature, EncryptData, EnableSMB1Protocol
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, EnableSecuritySignature

# Domain Controller LDAP Signing & Channel Binding (run on DC or inspect via GPO XML)
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name LDAPServerIntegrity, LdapEnforceChannelBinding -ErrorAction SilentlyContinue
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LDAP" -Name LDAPClientIntegrity -ErrorAction SilentlyContinue
```

**Secure Baseline Table:**

| Control / Setting | Secure Baseline | Misconfigured Risk | Severity | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `SmbServer` `RequireSecuritySignature` | `True` | SMB relay & packet tampering | **HIGH** (**CRITICAL** on DCs) | Enforce via GPO: `Microsoft network server: Digitally sign communications (always)` = Enabled |
| `SmbClient` `RequireSecuritySignature` | `True` | Client SMB downgrade/tampering | **MEDIUM** | Enforce via GPO: `Microsoft network client: Digitally sign communications (always)` = Enabled |
| `EnableSMB1Protocol` | `False` | Legacy SMBv1 protocol vulnerabilities | **HIGH** | Disable SMBv1 feature and driver via GPO/PowerShell |
| `LDAPServerIntegrity` | `2` (Require) | Unsigned LDAP binds / relay | **CRITICAL** | Set DC GPO `Domain controller: LDAP server signing requirements` = `Require signing` (`2`) |
| `LdapEnforceChannelBinding` | `2` (Always) | LDAPS NTLM relay lacking CBT | **CRITICAL** | Set DC GPO `Domain controller: LDAP server channel binding token requirements` = `Always` (`2`) |

### 3.2 NTLMv1 Restriction, RPC Coercion Surface & Legacy Protocol Deprecation
**Audit Rule:** Multicast name resolution (LLMNR, NetBIOS, mDNS), NTLMv1 responses, and unneeded RPC services (e.g., Print Spooler on DCs, WebClient) expand the NTLM coercion and credential capture surface.

**Read-Only Diagnostic Commands (PowerShell):**
```powershell
# NTLM Compatibility Level & Restrict NTLM Traffic
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name LmCompatibilityLevel, RestrictSendingNTLMTraffic -ErrorAction SilentlyContinue

# LLMNR and mDNS Status
Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name EnableMulticast -ErrorAction SilentlyContinue
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name EnableMDNS -ErrorAction SilentlyContinue

# NetBIOS over TCP/IP Options (2 = Disabled)
Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled = 'True'" |
  Select-Object Description, TcpipNetbiosOptions

# RPC Coercion Surface: Print Spooler & WebClient Service Status
Get-Service -Name Spooler, WebClient -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType
```

**Baseline & Remediation Criteria:**
- **`LmCompatibilityLevel`:** Must be `5` (*Send NTLMv2 response only. Refuse LM & NTLM*). Values `< 5` permit NTLMv1/LM downgrade (**CRITICAL** if `<= 2`, **HIGH** if `3–4`). Pair with NTLM audit mode transitioning toward `RestrictSendingNTLMTraffic` / NTLM block policies.
- **LLMNR & mDNS:** `EnableMulticast = 0` and `EnableMDNS = 0` (**MEDIUM** if enabled, **HIGH** on servers/Tier-0 subnets). Disable via Computer Configuration GPO and registry policy.
- **NetBIOS (`TcpipNetbiosOptions`):** Baseline `2` (Disabled) via DHCP vendor option `001` (`2`) or adapter configuration (**MEDIUM**).
- **RPC Coercion Reduction:** `Spooler` MUST be `Stopped` and `Disabled` on all Domain Controllers and AD CS servers (**HIGH**); disable `WebClient` on servers and hosts not requiring WebDAV (**MEDIUM**); enforce Extended Protection for Authentication (EPA) across IIS/HTTP endpoints and RPC firewall restrictions on Tier-0 hosts.

---

## 4. ACTIVE DIRECTORY CERTIFICATE SERVICES (AD CS) AUDIT

**Parent Weakness / Tactic Classes:** `Broken Access Control`, `Privilege Escalation`, `Insecure Configuration`

AD CS misconfigurations permit identity impersonation, unauthorized enrollment, or PKI takeover. Agents MUST audit both AD-stored configuration objects and local CA/IIS host settings.

### 4.1 Read-Only AD CS Configuration & Host Verification Commands
```powershell
# 1. Enumerate Enterprise CAs, Templates, and Enrollment Flags from AD Configuration Partition
$configNC = (Get-ADRootDSE).configurationNamingContext
Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC" -Filter * -Properties dNSHostName, certificateTemplates, flags |
  Select-Object Name, dNSHostName, certificateTemplates

Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC" -Filter * -Properties `
  msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag, pKIExtendedKeyUsage, msPKI-RA-Signature, msPKI-RA-Application-Policies, msPKI-Certificate-Policy, msPKI-Template-Schema-Version |
  Select-Object Name, msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag, msPKI-RA-Signature, pKIExtendedKeyUsage, msPKI-Certificate-Policy

# 2. Check OIDs linked to AD Security Groups (ESC13) & Template/PKI Object ACLs (ESC4/ESC5)
Get-ADObject -SearchBase "CN=OID,CN=Public Key Services,CN=Services,$configNC" -Filter {msDS-OIDToGroupLink -like "*"} -Properties DisplayName, msDS-Cert-Template-OID, msDS-OIDToGroupLink |
  Select-Object DisplayName, msDS-Cert-Template-OID, msDS-OIDToGroupLink

Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC" -Filter * | ForEach-Object {
  $tpl = $_
  (Get-Acl "AD:$($tpl.DistinguishedName)").Access |
    Where-Object { $_.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty" -and $_.IdentityReference -notmatch "Domain Admins|Enterprise Admins|SYSTEM|Administrators" } |
    Select-Object @{N='Template';E={$tpl.Name}}, IdentityReference, ActiveDirectoryRights
}

# 3. Inspect Domain Controller Certificate Binding & Schannel Mapping Registries (ESC9/ESC10)
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel" -Name CertificateMappingMethods -ErrorAction SilentlyContinue
```

```cmd
:: 4. Read-only Issuing CA Registry & Flag Inspection via certutil (run on CA or remotely targeting CA config)
certutil -config "<CAHost>\<CAName>" -getreg policy\EditFlags
certutil -config "<CAHost>\<CAName>" -getreg ca\InterfaceFlags
certutil -config "<CAHost>\<CAName>" -getreg ca\Security
```

```powershell
# 5. Read-only IIS Web Enrollment HTTPS & Extended Protection Audit (ESC8, run on Web Enrollment host)
Get-WebConfigurationProperty -PSPath "IIS:\Sites\Default Web Site\CertSrv" -Filter "system.webServer/security/access" -Name "sslFlags" -ErrorAction SilentlyContinue
Get-WebConfigurationProperty -PSPath "IIS:\Sites\Default Web Site\CertSrv" -Filter "system.webServer/security/authentication/windowsAuthentication/extendedProtection" -Name "tokenChecking" -ErrorAction SilentlyContinue
```

### 4.2 Comprehensive ESC1 – ESC13 Audit & Remediation Matrix

| Risk ID | Auditable Vulnerable Condition (Read-Only Check) | Severity | Defensive Remediation Control |
| :--- | :--- | :--- | :--- |
| **ESC1** | Low-priv Enroll ACL + `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x1` in `msPKI-Certificate-Name-Flag`) + Client Auth / Smart Card EKU + missing `CT_FLAG_PEND_ALL_REQUESTS` (`0x2`) or RA signature | **CRITICAL** | Remove `ENROLLEE_SUPPLIES_SUBJECT` (derive identity from AD), require CA Manager approval (`0x2`), or restrict Enroll ACL to dedicated computer/admin groups |
| **ESC2** | Low-priv Enroll ACL + `Any Purpose` EKU (`2.5.29.37.0`) or empty `pKIExtendedKeyUsage` (SubCA behavior) without manager approval | **CRITICAL** | Remove `Any Purpose`/empty EKU templates from low-priv enrollment; assign explicit purpose EKUs and require approval |
| **ESC3** | Enrollment Agent template (`1.3.6.1.4.1.311.20.2.1` EKU) open to low-priv users without approval, paired with target template accepting `msPKI-RA-Signature >= 1` without Application Policy limits | **CRITICAL** | Restrict Enrollment Agent templates to designated RA accounts, require manager approval, and enforce Application Policy constraints on target templates |
| **ESC4** | Non-Tier-0 principals hold `GenericAll`, `WriteDacl`, `WriteOwner`, or `WriteProperty` on Certificate Template AD objects | **CRITICAL** | Strip non-Tier-0 write/control ACEs from `CN=Certificate Templates`; limit ownership to `Domain Admins` / `Enterprise Admins` |
| **ESC5** | Non-Tier-0 principals control PKI infrastructure: CA server computer ACL, `NTAuthCertificates`, `Enrollment Services`, `OID` container, or local CA Admins | **CRITICAL** | Tier-0 isolate CA servers; restrict PKI AD containers (`Public Key Services`) strictly to `Enterprise Admins` / `Domain Admins` |
| **ESC6** | CA `policy\EditFlags` contains `EDITF_ATTRIBUTESUBJECTALTNAME2` (`0x40000`) combined with Client Auth templates | **CRITICAL** | Run `certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2` and restart `certsvc`; audit SAN issuance logs |
| **ESC7** | Non-Tier-0 principals hold `ManageCA` or `ManageCertificates` in CA `Security` ACL | **HIGH** | Remove non-Tier-0 `ManageCA`/`ManageCertificates` permissions; separate Officer vs. CA Admin roles |
| **ESC8** | AD CS Web Enrollment (`/certsrv`), CES, CEP, or NDES accessible over HTTP or missing IIS `RequireSSL` + `ExtendedProtection tokenChecking=Require` | **HIGH** | Enforce HTTPS + `Extended Protection for Authentication` (`Require`), disable NTLM on IIS enrollment sites, or remove unused Web Enrollment |
| **ESC9** | Template sets `CT_FLAG_NO_SECURITY_EXTENSION` (`0x80000` in `msPKI-Enrollment-Flag`) AND DC `StrongCertificateBindingEnforcement < 2` | **HIGH** | Remove `CT_FLAG_NO_SECURITY_EXTENSION` flag so SID security extension is embedded; set DC `StrongCertificateBindingEnforcement = 2` |
| **ESC10** | DC `StrongCertificateBindingEnforcement = 0` or Schannel `CertificateMappingMethods` permits weak UPN mapping (`0x4`) alongside writable `UPN`/`altSecurityIdentities` | **HIGH** | Enforce `StrongCertificateBindingEnforcement = 2` on all DCs; remove weak `0x4` flag from `CertificateMappingMethods`; lock down attribute write ACLs |
| **ESC11** | CA `InterfaceFlags` missing `IF_ENFORCEENCRYPTICERTREQUEST` (`0x200`) allowing unencrypted RPC certificate requests | **HIGH** | Enable `certutil -setreg ca\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST` and restart `certsvc` |
| **ESC12** | CA private key or HSM (e.g., YubiHSM) configuration/secrets readable by non-administrators or unencrypted on CA host | **CRITICAL** | Restrict CA file/HSM config permissions to `SYSTEM` & Tier-0 CA admins; enforce hardware-backed key protection and encrypted configs |
| **ESC13** | Template carries an Issuance Policy OID (`msPKI-Certificate-Policy`) linked via `msDS-OIDToGroupLink` to a security group without RA/manager approval | **HIGH** | Audit `msDS-OIDToGroupLink` mappings; require CA manager approval and restrict template enrollment to authorized principals only |

---

## 5. GROUP POLICY, DELEGATION & DIRECTORY ACL AUDIT

**Parent Weakness / Tactic Classes:** `Broken Access Control`, `Privilege Escalation`, `Defense Evasion`

### 5.1 Writable GPO Objects & SYSVOL Permissions Audit
**Audit Rule:** Any non-Tier-0 principal able to modify a GPO or its underlying SYSVOL files (`GptTmpl.inf`, logon scripts, immediate tasks) can execute code on all linked systems.

**Read-Only Diagnostic Commands (PowerShell):**
```powershell
# Audit GPO edit/security modification permissions across all GPOs
Get-GPO -All | ForEach-Object {
  $gpo = $_
  Get-GPPermission -Guid $gpo.Id -All |
    Where-Object { $_.Permission -in @('GpoEdit','GpoEditDeleteModifySecurity') } |
    Select-Object @{N='GPOName';E={$gpo.DisplayName}}, @{N='Owner';E={$gpo.Owner}}, @{N='Trustee';E={$_.Trustee.Name}}, Permission
}

# Audit SYSVOL Policies folder for unexpected Write/Modify/FullControl ACEs
$sysvol = "\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN\Policies"
Get-ChildItem -Path $sysvol -Directory | ForEach-Object {
  $path = $_.FullName
  (Get-Acl -Path $path).Access |
    Where-Object { $_.FileSystemRights -match "Write|Modify|FullControl" -and $_.IdentityReference -notmatch "Domain Admins|Enterprise Admins|SYSTEM|CREATOR OWNER" } |
    Select-Object @{N='PolicyPath';E={$path}}, IdentityReference, FileSystemRights
}
```

**Baseline & Remediation:** Only `Domain Admins`, `Enterprise Admins`, `SYSTEM`, and tightly scoped Tier-matched GPO owners may hold `GpoEdit` or `Modify` rights (**CRITICAL** for DC/Root GPOs, **HIGH** for workstation GPOs). Remove delegated edit rights from non-Tier-0 users/groups and verify GPO ownership.

### 5.2 Directory Replication Privilege Audit
**Audit Rule:** Non-Domain Controller accounts holding AD replication extended rights (`DS-Replication-Get-Changes` & `DS-Replication-Get-Changes-All`) can synchronize directory password hashes and secrets remotely.

**Read-Only Diagnostic Command (PowerShell):**
```powershell
$domDN = (Get-ADDomain).DistinguishedName
$replGuids = @(
  '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', # DS-Replication-Get-Changes
  '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', # DS-Replication-Get-Changes-All
  '89e95b76-444d-4c62-991a-0facbeda640c'  # DS-Replication-Get-Changes-In-Filtered-Set
)
(Get-Acl "AD:$domDN").Access |
  Where-Object { $_.ObjectType.ToString() -in $replGuids -and $_.AccessControlType -eq 'Allow' } |
  Select-Object IdentityReference, ObjectType, ActiveDirectoryRights
```

**Baseline & Remediation:** Only `Domain Controllers`, `Enterprise Domain Controllers`, `Administrators`, and (only if Entra Connect Password Hash Sync is required) a strictly isolated Tier-0 `MSOL_` sync account may hold replication rights. Any other identity is **CRITICAL** — revoke ACEs immediately and rotate `krbtgt` twice plus sensitive secrets if unauthorized replication occurred.

### 5.3 High-Risk Directory ACLs & `AdminSDHolder` Protection Audit
**Audit Rule:** `GenericAll`, `WriteDacl`, `WriteOwner`, `GenericWrite`, or `ResetPassword` permissions held by lower-tier principals over Tier-0 OUs, privileged groups, or `AdminSDHolder` enable silent privilege escalation.

**Read-Only Diagnostic Commands (PowerShell):**
```powershell
$domDN = (Get-ADDomain).DistinguishedName
$riskyRights = "GenericAll|WriteDacl|WriteOwner|GenericWrite"

# Inspect AdminSDHolder ACL and Domain Controllers OU ACL
@("AD:CN=AdminSDHolder,CN=System,$domDN", "AD:OU=Domain Controllers,$domDN") | ForEach-Object {
  $target = $_
  (Get-Acl $target).Access |
    Where-Object { $_.ActiveDirectoryRights -match $riskyRights -and $_.IdentityReference -notmatch "Domain Admins|Enterprise Admins|SYSTEM|Administrators" } |
    Select-Object @{N='Target';E={$target}}, IdentityReference, ActiveDirectoryRights, AccessControlType
}

# Inspect privileged groups and detect stale AdminCount=1 objects
@("Domain Admins","Enterprise Admins","Schema Admins","Account Operators","Backup Operators","DnsAdmins") | ForEach-Object {
  $grp = Get-ADGroup -Identity $_ -ErrorAction SilentlyContinue
  if ($grp) {
    (Get-Acl "AD:$($grp.DistinguishedName)").Access |
      Where-Object { $_.ActiveDirectoryRights -match $riskyRights -and $_.IdentityReference -notmatch "Domain Admins|Enterprise Admins|SYSTEM|Administrators" } |
      Select-Object @{N='Group';E={$grp.Name}}, IdentityReference, ActiveDirectoryRights
  }
}
Get-ADUser -Filter {adminCount -eq 1} -Properties adminCount, Enabled, MemberOf | Select-Object SamAccountName, Enabled, DistinguishedName, @{N='GroupCount';E={$_.MemberOf.Count}}
```

**Baseline & Remediation:**
- Remove non-Tier-0 ACEs from `AdminSDHolder`, `Domain Controllers` OU, and privileged groups (**CRITICAL**).
- Empty or decommission `Account Operators`, `Backup Operators`, `Print Operators`, and `Server Operators` (**HIGH**).
- Restrict `DnsAdmins` membership to Tier-0 administrators only (**HIGH**).
- Clear `adminCount` and reset ACL inheritance (`Protect` checked) on former privileged accounts no longer in protected groups (**MEDIUM**).

---

## 6. PASSWORD POLICY, LAPS & TIERED ADMINISTRATION AUDIT

**Parent Weakness / Tactic Classes:** `Insecure Configuration`, `Credential Access`, `Privilege Escalation`

### 6.1 Domain & Fine-Grained Password Policy Audit
**Read-Only Diagnostic Commands (PowerShell):**
```powershell
Get-ADDefaultDomainPasswordPolicy |
  Select-Object MinPasswordLength, PasswordHistoryCount, ComplexityEnabled, LockoutThreshold, LockoutDuration, ReversibleEncryptionEnabled

Get-ADFineGrainedPasswordPolicy -Filter * |
  Select-Object Name, Precedence, MinPasswordLength, PasswordHistoryCount, LockoutThreshold, ReversibleEncryptionEnabled, AppliesTo
```

**Baseline Criteria:**
- `ReversibleEncryptionEnabled` MUST be `False` (**HIGH** if `True`).
- `MinPasswordLength`: `>= 14` characters for standard users (paired with banned-password filtering via Entra Password Protection), `>= 20` characters for privileged/service FGPPs (**MEDIUM** if `< 12` standard or `< 16` privileged).
- `LockoutThreshold`: `5–10` invalid attempts with `>= 15` min duration (**MEDIUM** if `0` / disabled).

### 6.2 Windows LAPS Deployment Coverage Audit
**Read-Only Diagnostic Commands (PowerShell):**
```powershell
# Measure Windows LAPS vs Legacy LAPS coverage across enabled non-DC computers
$computers = Get-ADComputer -Filter {(Enabled -eq $true) -and (PrimaryGroupID -ne 516)} -Properties msLAPS-PasswordExpirationTime, ms-Mcs-AdmPwdExpirationTime
[PSCustomObject]@{
  TotalActiveHosts  = $computers.Count
  WindowsLAPSCount  = ($computers | Where-Object { $_.'msLAPS-PasswordExpirationTime' }).Count
  LegacyLAPSCount   = ($computers | Where-Object { $_.'ms-Mcs-AdmPwdExpirationTime' -and -not $_.'msLAPS-PasswordExpirationTime' }).Count
  UncoveredCount    = ($computers | Where-Object { -not $_.'msLAPS-PasswordExpirationTime' -and -not $_.'ms-Mcs-AdmPwdExpirationTime' }).Count
}
```

**Baseline & Remediation:**
- **Coverage (`HIGH` if `< 95%`):** Deploy native **Windows LAPS** with AD/Entra password encryption (`EnablePasswordEncryption = 1`) across 100% of workstations and member servers, and enable DSRM rotation on Domain Controllers.
- **Migration & ACL Check (`HIGH`):** Migrate off legacy `ms-Mcs-AdmPwd` (which stores cleartext passwords in AD) and audit `msLAPS-EncryptedPassword` / `ms-Mcs-AdmPwd` read permissions so only authorized Tier-1/Tier-0 helpdesk groups can retrieve secrets.

### 6.3 Tiered Administration & `Protected Users` Logon Isolation
**Read-Only Diagnostic Commands (PowerShell):**
```powershell
# Compare Tier-0 admins against Protected Users membership
$t0 = @("Domain Admins","Enterprise Admins","Schema Admins") | ForEach-Object { Get-ADGroupMember $_ -Recursive } | Select-Object -Unique SamAccountName
$pu = (Get-ADGroupMember "Protected Users" -Recursive).SamAccountName
$t0 | ForEach-Object { [PSCustomObject]@{ Account=$_.SamAccountName; InProtectedUsers=($_.SamAccountName -in $pu) } }

# Verify Authentication Policies & Silos
Get-ADAuthenticationPolicy | Select-Object Name, UserTGTLifetimeMins, Enforced
Get-ADAuthenticationPolicySilo | Select-Object Name, UserAuthenticationPolicy, ComputerAuthenticationPolicy, Enforced
```

**Baseline & Remediation:**
- **Protected Users (`HIGH`):** All human Tier-0 accounts must belong to `Protected Users` (disables NTLM, DES/RC4, delegation, and Credential Manager caching).
- **Tier Separation (`CRITICAL` if violated):** Enforce GPO `Deny log on locally` and `Deny log on through Remote Desktop Services` for Tier-0 accounts on Tier-1 servers and Tier-2 workstations; enable Credential Guard (`LsaCfgFlags = 1` or `2`) and enforce Authentication Policy Silos (`Enforced = True`) binding Tier-0 accounts strictly to Dedicated PAWs/DCs.

---

## 7. HYBRID IDENTITY, ENTRA ID & CLOUD IdP AUDIT (ENTRA ID / OKTA)

**Parent Weakness / Tactic Classes:** `Broken Access Control`, `Credential Access`, `Defense Evasion`

### 7.1 Device-Bound PRT & Conditional Access Policy Gap Audit
**Read-Only Diagnostic Commands (Local Host, Microsoft Graph PowerShell & Okta REST):**
```cmd
:: Local Endpoint: Verify Hybrid/Entra Join, TPM-Bound PRT, and Device Auth Status
dsregcmd /status
```

```powershell
# Entra ID (Read-Only Scopes: Policy.Read.All, Directory.Read.All)
Get-MgIdentityConditionalAccessPolicy |
  Select-Object DisplayName, State, @{N='ClientApps';E={$_.Conditions.ClientAppTypes}}, @{N='AuthStrength';E={$_.GrantControls.AuthenticationStrength.DisplayName}}, @{N='GrantBuiltIn';E={$_.GrantControls.BuiltInControls}}

Get-MgPolicyAuthenticationStrengthPolicy | Select-Object DisplayName, AllowedCombinations
```

```sh
# Okta Read-Only API Inspection (GET only; replace $OKTA_DOMAIN and read-only token)
curl -s -H "Authorization: SSWS $OKTA_READ_TOKEN" "https://$OKTA_DOMAIN/api/v1/policies?type=ACCESS_POLICY"
curl -s -H "Authorization: SSWS $OKTA_READ_TOKEN" "https://$OKTA_DOMAIN/api/v1/authenticators"
```

**Baseline & Remediation Criteria:**
- **Device-Bound PRT:** `dsregcmd /status` must show `AzureAdPrt : YES` and `TpmProtected : YES` on managed endpoints (**MEDIUM** if missing TPM binding).
- **Legacy Auth Blocking (`HIGH`):** Enforced (`enabled`, not `enabledForReportingButNotEnforced`) Conditional Access policy blocking `exchangeActiveSync` and `other` legacy protocols across all users and apps.
- **Phishing-Resistant MFA (`CRITICAL` for Admins, `HIGH` for Users):** Require `Phishing-resistant MFA` authentication strength (FIDO2, Windows Hello for Business, or Certificate-Based Auth) for privileged roles and Okta FastPass/WebAuthn for Okta admins; avoid SMS/Voice MFA.
- **Hybrid Sync & Break-Glass Isolation (`CRITICAL`):** On-prem synced accounts must not hold standing Global Admin / Privileged Role Admin; maintain cloud-only break-glass accounts protected by hardware FIDO2 keys with real-time alerting.

### 7.2 Enterprise App & OAuth User Consent Governance
**Read-Only Diagnostic Commands (Microsoft Graph PowerShell & Okta):**
```powershell
# Inspect tenant-wide user consent policy (must NOT allow unrestricted user consent)
(Get-MgPolicyAuthorizationPolicy).DefaultUserRolePermissions |
  Select-Object AllowedToCreateApps, PermissionGrantPoliciesAssigned

Get-MgPolicyPermissionGrantPolicy | Select-Object Id, DisplayName

# Audit granted OAuth2 delegated permissions, AppRole assignments, and Okta App Grants
Get-MgOauth2PermissionGrant -All | Select-Object ClientId, ConsentType, Scope, PrincipalId
Get-MgServicePrincipal -All | Where-Object { $_.AppRoleAssignmentRequired -eq $false } |
  Select-Object DisplayName, AppId, ServicePrincipalType
Get-MgServicePrincipal -Filter "servicePrincipalType eq 'Application'" -All | ForEach-Object {
  Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $_.Id |
    Select-Object @{N='App';E={$_.PrincipalDisplayName}}, ResourceDisplayName, AppRoleId
}
```

```sh
# Okta Read-Only OAuth App & Token Auth Method Audit (GET only)
curl -s -H "Authorization: SSWS $OKTA_READ_TOKEN" "https://$OKTA_DOMAIN/api/v1/apps?limit=200"
curl -s -H "Authorization: SSWS $OKTA_READ_TOKEN" "https://$OKTA_DOMAIN/api/v1/apps/<APP_ID>/grants"
```

**Baseline & Remediation:**
- **User Consent (`HIGH`):** Remove `ManagePermissionGrantsForSelf.microsoft-user-default-legacy` from `PermissionGrantPoliciesAssigned`; require Admin Consent Workflow or limit user consent strictly to verified publishers with low-impact scopes (`User.Read`, `openid`, `profile`).
- **Overly Broad Graph / Okta Scopes (`CRITICAL` / `HIGH`):** Flag and revoke unused or over-privileged application permissions (`Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All`, `Mail.ReadWrite`, or Okta `okta.users.manage` / `okta.roles.manage` on non-IAM apps); enforce `AppRoleAssignmentRequired = True` on sensitive enterprise apps.

### 7.3 Service Principal Secrets vs. Workload Identity Federation & Certificate Expiry
**Read-Only Diagnostic Commands (Azure CLI & Microsoft Graph PowerShell):**
```sh
# Enumerate App Registrations with static secrets or expiring certificates
az ad app list --all --query "[].{Name:displayName, AppId:appId, Secrets:passwordCredentials[].endDateTime, Certs:keyCredentials[].endDateTime}" -o table

# Inspect Workload Identity Federation adoption and Managed Identities
az ad app federated-credential list --id <APP_OBJECT_ID> -o table
az identity list --query "[].{Name:name, ResourceGroup:resourceGroup, PrincipalId:principalId}" -o table
```

```powershell
# Microsoft Graph: Flag apps with active static secrets, >180-day lifetimes, or expiring certificates
Get-MgApplication -All | ForEach-Object {
  $app = $_
  foreach ($s in $app.PasswordCredentials) {
    [PSCustomObject]@{ Type='Secret'; AppName=$app.DisplayName; AppId=$app.AppId; End=$s.EndDateTime; DaysValid=($s.EndDateTime - $s.StartDateTime).Days }
  }
  foreach ($c in $app.KeyCredentials) {
    [PSCustomObject]@{ Type='Certificate'; AppName=$app.DisplayName; AppId=$app.AppId; End=$c.EndDateTime; DaysValid=($c.EndDateTime - $c.StartDateTime).Days }
  }
}
```

**Baseline & Remediation:**
- **Static Secrets (`HIGH` if `> 180` days or unrotated; `MEDIUM` if short-lived without federation):** Replace static `PasswordCredentials` and Okta static `SSWS` API tokens with **Managed Identities**, **Workload Identity Federation** (`FederatedIdentityCredentials` for GitHub Actions/Kubernetes/AWS), or short-lived asymmetric certificates (`private_key_jwt` / mTLS).
- **Expired / Orphaned Credentials (`LOW` / `MEDIUM`):** Purge expired secrets/certs (`EndDateTime < Get-Date`) and decommission stale service principals.

### 7.4 M365 Perimeter, Okta Edge Flows & On-Prem SharePoint Hardening
*(Defensive audit rules extracted from `m365-entra-attack`, `okta-attack`, and `hunt-sharepoint` perimeter models — inspect read-only without spraying or brute-forcing endpoints.)*

- **M365 / Entra Perimeter Controls (`HIGH`–`CRITICAL`):**
  - Confirm **Smart Lockout** & IP ban thresholds are active, legacy protocols (SMTP Auth, IMAP/POP, Basic Auth) are disabled tenant-wide, and external inbox **auto-forwarding rules** (`RemoteDomain` / transport rules) are restricted.
  - Ensure SAML/OIDC federation trusts validate signed assertions/audiences strictly and do not permit fallback ROPC grants (`Resource Owner Password Credentials`).
- **Okta Edge & Factor Hardening (`HIGH`):**
  - Audit Okta OIDC apps for exact `redirect_uri` matching (zero wildcard subdomains/open redirects), enforce **Okta FastPass / WebAuthn + Number Matching** to defeat push fatigue, restrict IdP routing rules against domain/email spoofing, and rotate SCIM bearer tokens + scoped read-only API tokens.
- **On-Premises SharePoint Hardening (`CRITICAL`):**
  - Inspect `web.config` across SharePoint web applications to verify unique, rotated `<machineKey>` attributes (ViewState MAC validation active, never shared/default dev keys), enforce `FormDigest` validation on state-changing requests, lock down anonymous SOAP/`_layouts` web-service exposure, and confirm Cumulative Update (CU) security patch currency.

---

## 8. CROSS-SECTION SUMMARY CHECKLIST & SEVERITY MAPPING TABLE

| Audit Domain | Check Item / Control Failure | Parent Weakness / Tactic Classes | Severity | Primary Read-Only Verification | Remediation Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Kerberos** | Privileged / weak-password user accounts with SPNs or RC4 (`0x4`) encryption | `Cryptographic Failure`, `Credential Access` | **HIGH** | `Get-ADUser -Filter {ServicePrincipalName -ne "$null"}` | Migrate to `gMSA`; enforce AES-256 (`0x18`/`0x10`) |
| **Kerberos** | Account configured with `DoesNotRequirePreAuth = True` | `Credential Access`, `Insecure Configuration` | **HIGH** / **CRITICAL** | `Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}` | Enable Kerberos pre-auth; rotate password |
| **Kerberos** | `krbtgt` password older than 180–365 days or excessive TGT lifetimes | `Credential Access`, `Insecure Configuration` | **MEDIUM** / **HIGH** | `Get-ADUser krbtgt -Properties PasswordLastSet` | Rotate `krbtgt` twice post-incident / every 180d; enforce `<=10h` TGT |
| **Kerberos** | Unconstrained delegation on non-DC hosts (`TrustedForDelegation`) | `Privilege Escalation`, `Lateral Movement` | **CRITICAL** | `Get-ADObject -Filter {(TrustedForDelegation -eq $true) -and (PrimaryGroupID -ne 516)}` | Disable unconstrained delegation; migrate to RBCD/KCD |
| **Kerberos** | Constrained delegation targeting Tier-0 SPNs or writable RBCD attributes | `Privilege Escalation`, `Broken Access Control` | **HIGH** | `Get-ADObject` on `msDS-AllowedToDelegateTo` & RBCD ACLs | Scope KCD targets; set `MachineAccountQuota=0`; `AccountNotDelegated=True` |
| **NTLM / SMB** | SMB signing disabled (`RequireSecuritySignature = False`) or SMBv1 enabled | `Lateral Movement`, `Insecure Configuration` | **HIGH** / **CRITICAL** | `Get-SmbServerConfiguration` / `Get-SmbClientConfiguration` | Require SMB signing on server & client; remove SMBv1 |
| **LDAP** | Unsigned LDAP (`LDAPServerIntegrity < 2`) or missing CBT (`LdapEnforceChannelBinding < 2`) | `Lateral Movement`, `Broken Access Control` | **CRITICAL** | `Get-ItemProperty ...\NTDS\Parameters` | Enforce `LDAPServerIntegrity=2` and `LdapEnforceChannelBinding=2` |
| **Legacy / RPC** | `LmCompatibilityLevel < 5`, active LLMNR/NetBIOS/mDNS, or DC Spooler running | `Credential Access`, `Lateral Movement` | **HIGH** | `Get-ItemProperty ...\Lsa`, `DNSClient`, `Get-Service Spooler` | Set `LmCompatibilityLevel=5`; disable LLMNR/mDNS/NetBIOS/DC Spooler |
| **AD CS** | ESC1–ESC5 & ESC12: Permissive templates, Enrollment Agent chains, PKI ACLs, CA key exposure | `Broken Access Control`, `Privilege Escalation` | **CRITICAL** | `Get-ADObject` on PKI NC (`msPKI-*` flags & ACLs) | Remove `ENROLLEE_SUPPLIES_SUBJECT` / `Any Purpose`; lock PKI ACLs to Tier-0 |
| **AD CS** | ESC6: CA `EDITF_ATTRIBUTESUBJECTALTNAME2` enabled | `Privilege Escalation`, `Broken Access Control` | **CRITICAL** | `certutil -getreg policy\EditFlags` | Remove flag via `certutil -setreg`; restart `certsvc` |
| **AD CS** | ESC7–ESC11 & ESC13: Dangerous CA ACLs, HTTP Web Enrollment lacking EPA, weak cert mapping, unencrypted RPC, OID group links | `Broken Access Control`, `Defense Evasion` | **HIGH** | `certutil -getreg`, IIS EPA check, `StrongCertificateBindingEnforcement` | Enforce IIS HTTPS+EPA, `IF_ENFORCEENCRYPTICERTREQUEST`, `StrongCertificateBindingEnforcement=2` |
| **GPO / SYSVOL** | Non-Tier-0 users holding `GpoEdit` or SYSVOL write/modify permissions | `Privilege Escalation`, `Broken Access Control` | **CRITICAL** / **HIGH** | `Get-GPPermission`, `Get-Acl` on SYSVOL `Policies` | Restrict GPO edit & SYSVOL write ACLs to Tier-0 admins |
| **Directory ACL** | Non-DC principals holding AD Replication rights (`Get-Changes-All`) | `Credential Access`, `Privilege Escalation` | **CRITICAL** | `(Get-Acl "AD:$domDN").Access` filtered by replication GUIDs | Remove unauthorized replication ACEs; rotate `krbtgt` twice |
| **Directory ACL** | High-risk write ACLs (`GenericAll`/`WriteDacl`) on Tier-0 OUs, groups, or `AdminSDHolder` | `Broken Access Control`, `Privilege Escalation` | **CRITICAL** | `Get-Acl` on `AdminSDHolder`, `Domain Controllers`, Tier-0 groups | Strip unauthorized ACEs; sanitize stale `adminCount=1` accounts |
| **Passwords / Tiering** | Missing Windows LAPS, reversible encryption, or Tier-0 admins absent from `Protected Users` | `Credential Access`, `Insecure Configuration` | **HIGH** | `Get-ADComputer` LAPS props, `Get-ADGroupMember "Protected Users"` | Deploy encrypted Windows LAPS; enforce Tiered PAWs, Silos & `Protected Users` |
| **Cloud IdP** | Missing legacy auth block, missing phishing-resistant MFA, or untrusted device PRT | `Broken Access Control`, `Defense Evasion` | **CRITICAL** / **HIGH** | `Get-MgIdentityConditionalAccessPolicy`, `dsregcmd /status`, Okta policies | Block legacy auth; require FIDO2/WHfB/FastPass; bind PRTs via TPM |
| **Cloud Apps** | Unrestricted OAuth user consent, broad Graph scopes, or static client secrets | `Broken Access Control`, `Credential Access` | **HIGH** | `Get-MgPolicyAuthorizationPolicy`, `az ad app list` | Restrict user consent to admin workflow; adopt Managed Identity / Federation |

---

### Final Audit Execution Checklist
- [ ] **Zero Destructive Actions:** Confirm all PowerShell, `certutil`, `az`, and REST API calls used read-only verbs (`Get-*`, `-getreg`, `list`, `GET`).
- [ ] **Tier-0 Boundary Verified:** Confirm `krbtgt`, AD CS CAs, Replication ACLs, `AdminSDHolder`, GPOs, and Cloud Global Admins have zero lower-tier write paths.
- [ ] **Legacy Surface Closed:** Confirm SMB signing, LDAP signing/CBT, `LmCompatibilityLevel=5`, and AD CS strong certificate binding are enforced domain-wide.
- [ ] **Identity Resilience Verified:** Confirm Windows LAPS, `Protected Users`, Authentication Policy Silos, phishing-resistant MFA, and Workload Identity Federation cover all production workloads.
