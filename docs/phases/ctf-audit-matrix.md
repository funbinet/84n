# CTF Phase Audit Matrix (generated baseline)

Scope: CTF phase only. No capability/action removals. This matrix is the baseline for hardening commands/timeouts/parsers/chaining and for the action-by-action phase blueprint.

- Capabilities: 15
- Actions: 307

## ctf.web-app-security - WEB APP SECURITY

- Summary: Challenge web targets: content discovery, parameter fuzzing, injection probes and flag extraction
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Content Discovery | `gobuster` | 180 | lines | pending |  |
| 2 | Big Wordlist Discovery | `gobuster` | 180 | lines | pending |  |
| 3 | Virtual Host Enum | `gobuster` | 180 | lines | pending |  |
| 4 | Path Fuzz | `ffuf` | 120 | lines | pending |  |
| 5 | Parameter Fuzz | `ffuf` | 120 | lines | pending |  |
| 6 | Recursive Discovery | `feroxbuster` | 300 | lines | pending | review-timeout |
| 7 | Baseline Crawl | `dirb` | 180 | lines | pending |  |
| 8 | Quiet Dir Scan | `dirsearch` | 180 | lines | pending |  |
| 9 | Extension Sweep | `dirsearch` | 180 | lines | pending |  |
| 10 | Baseline Scan | `nikto` | 300 | lines | pending | review-timeout |
| 11 | Fingerprint | `whatweb` | 60 | lines | pending |  |
| 12 | WordPress Enum | `wpscan` | 300 | lines | pending | review-timeout |
| 13 | Template Scan | `nuclei` | 300 | lines | pending | review-timeout |
| 14 | Hidden Param Discovery | `arjun` | 180 | lines | pending |  |
| 15 | WAF Detect | `wafw00f` | 30 | lines | pending |  |
| 16 | File Extension Fuzz | `wfuzz` | 300 | lines | pending | review-timeout |
| 17 | Hidden Parameter Fuzz | `x8` | 180 | lines | pending |  |
| 18 | Light Vulnerability Scan | `wapiti` | 300 | lines | pending | review-timeout |
| 19 | Tech Probe | `httpx-pd` | 60 | lines | pending |  |
| 20 | Discovered Path Probe | `httpx-pd` | 120 | lines | pending |  |
| 21 | Header Recon | `curl` | 60 | lines | pending |  |
| 22 | Robots And Sitemap | `curl` | 60 | lines | pending |  |
| 23 | Passive Injection Probe | `sqlmap` | 300 | lines | pending | review-timeout |
| 24 | OS Command Injection Probe | `commix` | 300 | lines | pending | review-timeout |
| 25 | Reflected XSS Crawl | `xsstrike` | 300 | lines | pending | review-timeout |
| 26 | Discovered Url Extract | `grep` | 60 | lines | pending |  |
| 27 | Backup Path Sweep | `grep` | 60 | lines | pending |  |

## ctf.network-recon-service - NETWORK RECON

- Summary: Challenge network targets: port discovery, service identification and protocol probing
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Top Ports Service Scan | `nmap` | 240 | nmap | pending |  |
| 2 | Full Range Service Scan | `nmap` | 240 | nmap | pending |  |
| 3 | Default Script Scan | `nmap` | 240 | nmap | pending |  |
| 4 | Udp Top Ports | `nmap` | 240 | nmap | pending |  |
| 5 | Fast Port Sweep | `masscan` | 180 | lines | pending |  |
| 6 | Quick Port Sweep | `rustscan` | 120 | lines | pending |  |
| 7 | Port Probe | `naabu` | 180 | lines | pending |  |
| 8 | Banner Grab | `amap` | 60 | lines | pending |  |
| 9 | Share Inventory | `smbmap` | 60 | lines | pending |  |
| 10 | Baseline Enum | `enum4linux-ng` | 180 | lines | pending |  |
| 11 | Anonymous Share List | `smbclient` | 60 | lines | pending |  |
| 12 | Anonymous User Enum | `rpcclient` | 60 | lines | pending |  |
| 13 | Snmp Community Sweep | `onesixtyone` | 60 | lines | pending |  |
| 14 | System Walk | `snmpwalk` | 60 | lines | pending |  |
| 15 | Reverse Dns | `dig` | 30 | lines | pending |  |
| 16 | Tls Audit | `testssl` | 300 | lines | pending | review-timeout |
| 17 | Cipher Enum | `sslscan` | 60 | lines | pending |  |
| 18 | Port Ping | `hping3` | 120 | lines | pending |  |
| 19 | Banner Grab | `ncat` | 30 | lines | pending |  |
| 20 | Http Probe | `httpx-pd` | 60 | lines | pending |  |
| 21 | Http Header Recon | `curl` | 60 | lines | pending |  |
| 22 | Service Fingerprint | `whatweb` | 60 | lines | pending |  |
| 23 | Open Service Extract | `grep` | 30 | lines | pending |  |
| 24 | Version Banner Extract | `grep` | 30 | lines | pending |  |

## ctf.active-directory - ACTIVE DIRECTORY

- Summary: Challenge directory targets: anonymous enumeration, kerberos abuse and credential extraction
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Smb Baseline | `nxc` | 120 | lines | pending |  |
| 2 | Share Enum | `nxc` | 120 | lines | pending |  |
| 3 | User Enum | `nxc` | 120 | lines | pending |  |
| 4 | Rid Cycling | `nxc` | 120 | lines | pending |  |
| 5 | Password Spray | `nxc` | 120 | lines | pending |  |
| 6 | Baseline Enum | `enum4linux-ng` | 180 | lines | pending |  |
| 7 | Share Permissions | `smbmap` | 60 | lines | pending |  |
| 8 | Anonymous Share List | `smbclient` | 60 | lines | pending |  |
| 9 | Domain User Enum | `rpcclient` | 60 | lines | pending |  |
| 10 | Endpoint Mapper Dump | `rpcdump.py` | 60 | lines | pending |  |
| 11 | Anonymous User Pull | `GetADUsers.py` | 60 | lines | pending |  |
| 12 | Rid Cycling | `lookupsid.py` | 60 | lines | pending |  |
| 13 | Asrep Roast | `GetNPUsers.py` | 120 | lines | pending |  |
| 14 | Kerberoast Request | `GetUserSPNs.py` | 120 | lines | pending |  |
| 15 | Remote Credential Dump | `secretsdump.py` | 180 | lines | pending |  |
| 16 | Cert Template Find | `certipy` | 120 | lines | pending |  |
| 17 | Certificate Auth | `certipy` | 120 | lines | pending |  |
| 18 | Smoke Credential Check | `evil-winrm` | 60 | lines | pending |  |
| 19 | Service Shell Attempt | `psexec.py` | 60 | lines | pending |  |
| 20 | Wmic Command Check | `wmiexec.py` | 60 | lines | pending |  |
| 21 | Credential artefact Sweep | `grep` | 60 | lines | pending |  |

## ctf.mobile-app-security - MOBILE APP SECURITY

- Summary: Challenge mobile packages: static analysis, manifest disassembly and embedded flag hunting
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Source Decompile | `jadx` | 120 | lines | pending |  |
| 2 | Resource Decode | `apktool` | 120 | lines | pending |  |
| 3 | Package Dump | `aapt` | 30 | lines | pending |  |
| 4 | Manifest Xml | `aapt` | 30 | lines | pending |  |
| 5 | Packer Detection | `apkid` | 60 | lines | pending |  |
| 6 | Permission Analysis | `androguard` | 60 | lines | pending |  |
| 7 | Class List | `androguard` | 60 | lines | pending |  |
| 8 | Dex To Jar | `d2j-dex2jar` | 60 | lines | pending |  |
| 9 | Signature Verify | `apksigner` | 30 | lines | pending |  |
| 10 | Certificate Print | `keytool` | 30 | lines | pending |  |
| 11 | Entry List | `unzip` | 60 | lines | pending |  |
| 12 | Assets Extract | `unzip` | 60 | lines | pending |  |
| 13 | Dex String Sweep | `strings` | 60 | lines | pending |  |
| 14 | Resource Metadata | `exiftool` | 60 | lines | pending |  |
| 15 | Extracted Metadata Sweep | `exiftool` | 120 | lines | pending |  |
| 16 | Patch apk For Frida | `objection` | 120 | lines | pending |  |
| 17 | Attached Device List | `frida-ps` | 30 | lines | pending |  |
| 18 | Connected Devices | `adb` | 60 | lines | pending |  |
| 19 | Install Challenge Apk | `adb` | 60 | lines | pending |  |
| 20 | Archive Content List | `7z` | 60 | lines | pending |  |
| 21 | Embedded Data Scan | `binwalk` | 120 | lines | pending |  |
| 22 | Extracted Tree Listing | `ls` | 15 | lines | pending |  |
| 23 | Embedded Secret Sweep | `grep` | 60 | lines | pending |  |

## ctf.cloud-security - CLOUD SECURITY

- Summary: Challenge cloud environments: cli enumeration, posture scans and exposed-secret hunting
- Risk: R1 | Default timeout: 900s | Default parser: json

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Sts Caller Identity | `aws` | 60 | json | pending |  |
| 2 | List S3 Buckets | `aws` | 60 | json | pending |  |
| 3 | List Iam Users | `aws` | 60 | json | pending |  |
| 4 | Account Show | `az` | 60 | json | pending |  |
| 5 | Subscription Enum | `az` | 60 | json | pending |  |
| 6 | Resource Group List | `az` | 60 | json | pending |  |
| 7 | Config List | `gcloud` | 60 | json | pending |  |
| 8 | Project List | `gcloud` | 60 | json | pending |  |
| 9 | Storage Buckets List | `gcloud` | 60 | json | pending |  |
| 10 | Posture Scan | `scout` | 300 | lines | pending | review-timeout |
| 11 | Baseline Assessment | `prowler` | 300 | lines | pending | review-timeout |
| 12 | Iam Policy Scan | `cloudsplaining` | 60 | lines | pending |  |
| 13 | Report Create | `cloudsplaining` | 60 | lines | pending |  |
| 14 | Cluster Hunt | `kube-hunter` | 300 | json | pending | review-timeout |
| 15 | Infrastructure Scan | `checkov` | 240 | lines | pending |  |
| 16 | Terraform Scan | `terrascan` | 60 | lines | pending |  |
| 17 | Misconfiguration Scan | `trivy` | 300 | lines | pending | review-timeout |
| 18 | Node Probe | `kubeletctl` | 60 | lines | pending |  |
| 19 | Cloud Secret Sweep | `grep` | 60 | lines | pending |  |

## ctf.reverse-engineering - REVERSE ENGINEERING

- Summary: Challenge binaries: structure inspection, disassembly and embedded-string analysis
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Type Identify | `file` | 15 | lines | pending |  |
| 2 | Protection Check | `checksec` | 15 | lines | pending |  |
| 3 | Full Header Dump | `readelf` | 15 | lines | pending |  |
| 4 | Symbol Table | `readelf` | 15 | lines | pending |  |
| 5 | Disassemble Text | `objdump` | 60 | lines | pending |  |
| 6 | Symbol Table | `nm` | 15 | lines | pending |  |
| 7 | String Sweep | `strings` | 60 | lines | pending |  |
| 8 | Unicode String Sweep | `strings` | 60 | lines | pending |  |
| 9 | Analysis Summary | `radare2` | 60 | lines | pending |  |
| 10 | Function List | `radare2` | 60 | lines | pending |  |
| 11 | Entry Analysis | `rizin` | 60 | lines | pending |  |
| 12 | Gadget Search | `ROPgadget` | 60 | lines | pending |  |
| 13 | Gadget Enum | `ropper` | 60 | lines | pending |  |
| 14 | Gadget Hunt | `one_gadget` | 60 | lines | pending |  |
| 15 | Batch Function List | `gdb` | 120 | lines | pending |  |
| 16 | Syscall Trace | `strace` | 60 | lines | pending |  |
| 17 | Library Call Trace | `ltrace` | 60 | lines | pending |  |
| 18 | Packer Check | `upx` | 60 | lines | pending |  |
| 19 | Unpack To Artifact | `upx` | 60 | lines | pending |  |
| 20 | Interpreter Print | `patchelf` | 15 | lines | pending |  |
| 21 | Hex Head | `xxd` | 30 | lines | pending |  |
| 22 | Checksum | `md5sum` | 30 | lines | pending |  |
| 23 | Metadata Sweep | `exiftool` | 60 | lines | pending |  |
| 24 | Interesting String Mine | `grep` | 60 | lines | pending |  |

## ctf.binary-exploitation - BINARY EXPLOITATION

- Summary: Challenge pwn targets: protection checks, gadget harvesting, offset discovery and exploit crafting
- Risk: R4 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Protection Check | `checksec` | 15 | lines | pending |  |
| 2 | Type Identify | `file` | 15 | lines | pending |  |
| 3 | Program Headers | `readelf` | 15 | lines | pending |  |
| 4 | Dynamic Section | `readelf` | 15 | lines | pending |  |
| 5 | Disassemble Text | `objdump` | 60 | lines | pending |  |
| 6 | Rop Gadget Search | `ROPgadget` | 60 | lines | pending |  |
| 7 | Syscall Gadget Search | `ROPgadget` | 60 | lines | pending |  |
| 8 | Gadget Enum | `ropper` | 60 | lines | pending |  |
| 9 | Gadget Hunt | `one_gadget` | 60 | lines | pending |  |
| 10 | Function Inventory | `gdb` | 120 | lines | pending |  |
| 11 | Segfault Offset Probe | `gdb` | 120 | lines | pending |  |
| 12 | Syscall Trace | `strace` | 60 | lines | pending |  |
| 13 | Library Call Trace | `ltrace` | 60 | lines | pending |  |
| 14 | Symbol Table | `nm` | 15 | lines | pending |  |
| 15 | String Sweep | `strings` | 60 | lines | pending |  |
| 16 | Packer Check | `upx` | 60 | lines | pending |  |
| 17 | Cyclic Offset Find | `python3` | 60 | lines | pending |  |
| 18 | Service Banner | `ncat` | 30 | lines | pending |  |
| 19 | Interpreter Print | `patchelf` | 15 | lines | pending |  |
| 20 | Local Service Mirror | `socat` | 60 | lines | pending |  |

## ctf.network-forensics - NETWORK FORENSICS

- Summary: Challenge packet captures: protocol dissection, stream reassembly and credential recovery
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Capture Summary | `capinfos` | 30 | lines | pending |  |
| 2 | Conversation Summary | `tshark` | 60 | lines | pending |  |
| 3 | Protocol Hierarchy | `tshark` | 60 | lines | pending |  |
| 4 | Http Object Export | `tshark` | 60 | lines | pending |  |
| 5 | Credentials Extract | `tshark` | 60 | lines | pending |  |
| 6 | Dns Query Timeline | `tshark` | 60 | lines | pending |  |
| 7 | Ftp Data Extract | `tshark` | 60 | lines | pending |  |
| 8 | Time Window Slice | `editcap` | 30 | lines | pending |  |
| 9 | Merge Captures | `mergecap` | 30 | lines | pending |  |
| 10 | Stream Reconstruction | `tcpflow` | 120 | lines | pending |  |
| 11 | Pattern Search | `ngrep` | 60 | lines | pending |  |
| 12 | Packet Summary Read | `tcpdump` | 120 | lines | pending |  |
| 13 | Log Generation | `zeek` | 120 | lines | pending |  |
| 14 | Flow Records | `argus` | 60 | lines | pending |  |
| 15 | Key Derive Check | `openssl` | 60 | lines | pending |  |
| 16 | Embedded Payload Scan | `binwalk` | 120 | lines | pending |  |
| 17 | Carved Secret Sweep | `grep` | 60 | lines | pending |  |
| 18 | Carved Object Listing | `ls` | 15 | lines | pending |  |

## ctf.digital-forensics - DIGITAL FORENSICS

- Summary: Challenge disk and memory images: volume carving, file recovery, registry and artifact analysis
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Image Identify | `file` | 15 | lines | pending |  |
| 2 | Partition Table | `mmls` | 15 | lines | pending |  |
| 3 | Filesystem Stats | `fsstat` | 30 | lines | pending |  |
| 4 | Filesystem Timeline | `fls` | 60 | lines | pending |  |
| 5 | Inode Recover | `icat` | 60 | lines | pending |  |
| 6 | Image Info | `img_stat` | 30 | lines | pending |  |
| 7 | Inode Detail | `istat` | 60 | lines | pending |  |
| 8 | Deleted File Recovery | `tsk_recover` | 300 | lines | pending | review-timeout |
| 9 | Signature Carve | `foremost` | 240 | lines | pending |  |
| 10 | Carve Sweep | `scalpel` | 300 | lines | pending | review-timeout |
| 11 | Carve Recover | `photorec` | 300 | lines | pending | review-timeout |
| 12 | Feature Extract | `bulk_extractor` | 300 | lines | pending | review-timeout |
| 13 | Registry Dump | `reglookup` | 60 | lines | pending |  |
| 14 | Memory Pslist | `vol` | 240 | lines | pending |  |
| 15 | Process List | `vol` | 240 | lines | pending |  |
| 16 | Signature Scan | `binwalk` | 120 | lines | pending |  |
| 17 | Carve Extraction | `binwalk` | 120 | lines | pending |  |
| 18 | Schema Dump | `sqlite3` | 60 | lines | pending |  |
| 19 | Table Dump | `sqlite3` | 60 | lines | pending |  |
| 20 | Metadata Sweep | `exiftool` | 60 | lines | pending |  |
| 21 | Exif Read | `exiv2` | 30 | lines | pending |  |
| 22 | Pdf Info | `pdfinfo` | 30 | lines | pending |  |
| 23 | Macro Extract | `olevba` | 60 | lines | pending |  |
| 24 | Archive List | `7z` | 60 | lines | pending |  |
| 25 | Archive Extract | `7z` | 60 | lines | pending |  |
| 26 | String Sweep | `strings` | 60 | lines | pending |  |
| 27 | Evidence Checksum | `md5sum` | 30 | lines | pending |  |
| 28 | Carved Flag Sweep | `grep` | 120 | lines | pending |  |

## ctf.cryptography - CRYPTO CHALLENGES

- Summary: Challenge crypto material: encoding layers, hash cracking, cipher analysis and token decoding
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Encode Decode | `openssl` | 60 | lines | pending |  |
| 2 | X509 Inspect | `openssl` | 60 | lines | pending |  |
| 3 | Rsa Private Dump | `openssl` | 60 | lines | pending |  |
| 4 | Rsa Factor Check | `openssl` | 60 | lines | pending |  |
| 5 | Decode Pass | `base64` | 30 | lines | pending |  |
| 6 | Decode Attempt | `base32` | 30 | lines | pending |  |
| 7 | Hex Dump | `xxd` | 30 | lines | pending |  |
| 8 | Integer Factor | `factor` | 30 | lines | pending |  |
| 9 | Hash Identify | `hashid` | 30 | lines | pending |  |
| 10 | Hash Classify | `hash-identifier` | 30 | lines | pending |  |
| 11 | Dictionary Crack | `john` | 300 | lines | pending | review-timeout |
| 12 | Dictionary Attack | `hashcat` | 300 | lines | pending | review-timeout |
| 13 | Key Hash Extract | `ssh2john` | 30 | lines | pending |  |
| 14 | Archive Hash Extract | `zip2john` | 30 | lines | pending |  |
| 15 | Zip Brute | `fcrackzip` | 300 | lines | pending | review-timeout |
| 16 | Encrypted Archive List | `7z` | 60 | lines | pending |  |
| 17 | String Sweep | `strings` | 60 | lines | pending |  |
| 18 | Key Material Sweep | `grep` | 30 | lines | pending |  |

## ctf.steganography - STEGO ANALYSIS

- Summary: Challenge media files: steganography extraction, metadata sweep and embedded payload carving
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Type Identify | `file` | 15 | lines | pending |  |
| 2 | Metadata Sweep | `exiftool` | 60 | lines | pending |  |
| 3 | Exif Read | `exiv2` | 30 | lines | pending |  |
| 4 | Png Structure Check | `pngcheck` | 30 | lines | pending |  |
| 5 | Image Identify | `identify` | 30 | lines | pending |  |
| 6 | Signature Scan | `binwalk` | 120 | lines | pending |  |
| 7 | Carve Extraction | `binwalk` | 120 | lines | pending |  |
| 8 | Embedded Data Check | `steghide` | 60 | lines | pending |  |
| 9 | Passphrase Extract | `steghide` | 60 | lines | pending |  |
| 10 | Lsb Channel Scan | `zsteg` | 60 | lines | pending |  |
| 11 | Stego Extract | `outguess` | 60 | lines | pending |  |
| 12 | Passphrase Crack | `stegseek` | 300 | lines | pending | review-timeout |
| 13 | Embedded File Carve | `foremost` | 240 | lines | pending |  |
| 14 | Audio Stats | `sox` | 60 | lines | pending |  |
| 15 | Spectrogram Render | `sox` | 60 | lines | pending |  |
| 16 | String Sweep | `strings` | 60 | lines | pending |  |
| 17 | Hex Head | `xxd` | 30 | lines | pending |  |
| 18 | Carved Evidence Listing | `ls` | 15 | lines | pending |  |

## ctf.privilege-escalation - PRIVILEGE ESCALATION

- Summary: Challenge host footholds: suid hunting, capability audit, cron and permission misconfiguration analysis
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Suid Sweep | `find` | 60 | lines | pending |  |
| 2 | Sgid Sweep | `find` | 60 | lines | pending |  |
| 3 | World Writable Hunt | `find` | 60 | lines | pending |  |
| 4 | Capability Audit | `getcap` | 15 | lines | pending |  |
| 5 | Acl Sweep | `getfacl` | 30 | lines | pending |  |
| 6 | Current Identity | `id` | 10 | lines | pending |  |
| 7 | Environment Dump | `env` | 10 | lines | pending |  |
| 8 | Process Snapshot | `ps` | 15 | lines | pending |  |
| 9 | Listening Sockets | `ss` | 15 | lines | pending |  |
| 10 | Cron Enum | `crontab` | 15 | lines | pending |  |
| 11 | Sudo List | `sudo` | 15 | lines | pending |  |
| 12 | Suid Syscall Trace | `strace` | 60 | lines | pending |  |
| 13 | Suid Binary Disasm | `objdump` | 60 | lines | pending |  |
| 14 | Suid String Sweep | `strings` | 60 | lines | pending |  |
| 15 | Library Trace | `ltrace` | 60 | lines | pending |  |
| 16 | History Db Dump | `sqlite3` | 60 | lines | pending |  |
| 17 | Key Inspect | `openssl` | 60 | lines | pending |  |
| 18 | Acl Audit | `getfacl` | 30 | lines | pending |  |

## ctf.wireless-iot - WIRELESS IOT

- Summary: Challenge wireless targets: capture analysis, handshake cracking and bluetooth enumeration
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Capture Analysis | `aircrack-ng` | 300 | lines | pending | review-timeout |
| 2 | Handshake Crack | `aircrack-ng` | 300 | lines | pending | review-timeout |
| 3 | Capture Decrypt | `airdecap-ng` | 60 | lines | pending |  |
| 4 | Monitor Sweep | `airodump-ng` | 120 | lines | pending |  |
| 5 | Rogue Ap | `airbase-ng` | 120 | lines | pending |  |
| 6 | Capture Start | `hcxdumptool` | 120 | lines | pending |  |
| 7 | Hash Extraction | `hcxpcapngtool` | 60 | lines | pending |  |
| 8 | Wps Scan | `wash` | 60 | lines | pending |  |
| 9 | Wps Pixie Dust | `reaver` | 300 | lines | pending | review-timeout |
| 10 | Wps Brute | `bully` | 300 | lines | pending | review-timeout |
| 11 | Deauth Probe | `mdk4` | 120 | lines | pending |  |
| 12 | Module Probe | `bettercap` | 120 | lines | pending |  |
| 13 | Device List | `bluetoothctl` | 30 | lines | pending |  |
| 14 | Interface Info | `wavemon` | 30 | lines | pending |  |
| 15 | Capture Dissect | `tshark` | 60 | lines | pending |  |
| 16 | Beacon Survey | `tshark` | 60 | lines | pending |  |
| 17 | Handshake Export | `tshark` | 60 | lines | pending |  |
| 18 | Packet Summary | `tcpdump` | 120 | lines | pending |  |
| 19 | Capture Summary | `capinfos` | 30 | lines | pending |  |

## ctf.scripting-misc - SCRIPTING MISC

- Summary: Challenge odds and ends: encoding ladders, archive layers, sql archaeology and file identification
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Type Identify | `file` | 15 | lines | pending |  |
| 2 | Decode Pass | `base64` | 30 | lines | pending |  |
| 3 | Decode Attempt | `base32` | 30 | lines | pending |  |
| 4 | Hex Dump | `xxd` | 30 | lines | pending |  |
| 5 | Decompress Check | `gzip` | 30 | lines | pending |  |
| 6 | Archive List | `7z` | 60 | lines | pending |  |
| 7 | Archive Extract | `7z` | 60 | lines | pending |  |
| 8 | Zip List | `unzip` | 60 | lines | pending |  |
| 9 | Zip Extract | `unzip` | 60 | lines | pending |  |
| 10 | Schema Dump | `sqlite3` | 60 | lines | pending |  |
| 11 | Table Dump | `sqlite3` | 60 | lines | pending |  |
| 12 | String Sweep | `strings` | 60 | lines | pending |  |
| 13 | Metadata Sweep | `exiftool` | 60 | lines | pending |  |
| 14 | Extracted Metadata Sweep | `exiftool` | 60 | lines | pending |  |
| 15 | Signature Scan | `binwalk` | 120 | lines | pending |  |
| 16 | Script Execute | `python3` | 60 | lines | pending |  |
| 17 | Cert Inspect | `openssl` | 60 | lines | pending |  |
| 18 | Der To Pem | `openssl` | 60 | lines | pending |  |
| 19 | Json Probe | `jq` | 30 | lines | pending |  |
| 20 | Checksum | `md5sum` | 30 | lines | pending |  |
| 21 | Strong Checksum | `sha256sum` | 30 | lines | pending |  |
| 22 | Integer Factor | `factor` | 30 | lines | pending |  |
| 23 | Endpoint Fetch | `curl` | 60 | lines | pending |  |
| 24 | Resource Mirror | `wget` | 60 | lines | pending |  |
| 25 | Capture Dissect | `tshark` | 60 | lines | pending |  |
| 26 | Extracted Flag Sweep | `grep` | 30 | lines | pending |  |

## ctf.flag-scanning - FLAG SCANNING

- Summary: Hunt the flag across finished runs: sweep recorded raw evidence for the flag value, its bare prefix, and any flag-shaped string
- Risk: R1 | Default timeout: 900s | Default parser: lines

| # | Action | Binary | Timeout | Output | Status | Notes |
|---:|---|---|---:|---|---|---|
| 1 | Braced Value Sweep | `grep` | 120 | lines | pending | needs-flag-input |
| 2 | Bare Prefix Sweep | `grep` | 120 | lines | pending |  |
| 3 | Flag Shape Sweep | `grep` | 180 | lines | pending | needs-flag-input |
| 4 | Ripgrep Braced Sweep | `rg` | 120 | lines | pending | needs-flag-input |
