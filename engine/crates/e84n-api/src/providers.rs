use serde_json::json;
use std::process::Stdio;
use tokio::process::Command;

#[derive(Clone, Debug)]
pub struct InstallResult {
    pub name: String,
    pub status: String,
    pub method: String,
    pub log: String,
    pub path: Option<String>,
}

pub fn resolve_binary(name: &str) -> String {
    match name {
        "httpx-pd" => "httpx".to_string(),
        _ => name.to_string(),
    }
}

fn map_pacman(name: &str) -> Option<&'static str> {
    let n = resolve_binary(name);
    match n.as_str() {
        "dig" | "nslookup" | "host" => Some("bind"),
        "whois" => Some("whois"),
        "nmap" => Some("nmap"),
        "curl" => Some("curl"),
        "wget" => Some("wget"),
        "git" => Some("git"),
        "jq" => Some("jq"),
        "tcpdump" => Some("tcpdump"),
        "sqlmap" => Some("sqlmap"),
        "nikto" => Some("nikto"),
        "ffuf" => Some("ffuf"),
        "gobuster" => Some("gobuster"),
        "hydra" => Some("hydra"),
        "john" => Some("john"),
        "hashcat" => Some("hashcat"),
        "masscan" => Some("masscan"),
        "radare2" | "r2" => Some("radare2"),
        "binwalk" => Some("binwalk"),
        "smbclient" => Some("smbclient"),
        "openssl" => Some("openssl"),
        "python3" | "python" => Some("python"),
        "go" => Some("go"),
        "ruby" => Some("ruby"),
        "aws" => Some("aws-cli-v2"),
        "az" => Some("azure-cli"),
        "kubectl" => Some("kubectl"),
        "docker" => Some("docker"),
        "traceroute" => Some("traceroute"),
        "netcat" | "nc" => Some("openbsd-netcat"),
        "socat" => Some("socat"),
        "ncat" => Some("nmap"),
        "tshark" | "wireshark" => Some("wireshark-cli"),
        "aircrack-ng" | "airmon-ng" | "airodump-ng" | "aireplay-ng" => Some("aircrack-ng"),
        "dirb" => Some("dirb"),
        "wfuzz" => Some("wfuzz"),
        "whatweb" => Some("whatweb"),
        "enum4linux" => Some("enum4linux"),
        "smbmap" => Some("smbmap"),
        "impacket-smbclient" | "smbclient.py" => Some("impacket"),
        "evil-winrm" => Some("evil-winrm"),
        "responder" => Some("responder"),
        "chisel" => Some("chisel"),
        "proxychains" | "proxychains4" => Some("proxychains-ng"),
        "tor" => Some("tor"),
        "openvpn" => Some("openvpn"),
        "ssh" | "scp" | "sftp" => Some("openssh"),
        "ftp" => Some("inetutils"),
        "mysql" => Some("mariadb-clients"),
        "psql" => Some("postgresql-libs"),
        "redis-cli" => Some("redis"),
        "mongo" | "mongosh" => Some("mongosh"),
        "sqlite3" => Some("sqlite"),
        "exiftool" => Some("perl-image-exiftool"),
        "strings" => Some("binutils"),
        "objdump" | "readelf" => Some("binutils"),
        "gdb" => Some("gdb"),
        "ltrace" | "strace" => Some("strace"),
        "file" => Some("file"),
        "xxd" => Some("xxd"),
        "7z" => Some("p7zip"),
        "unzip" => Some("unzip"),
        "zip" => Some("zip"),
        "tar" => Some("tar"),
        "make" => Some("make"),
        "gcc" => Some("gcc"),
        "perl" => Some("perl"),
        "php" => Some("php"),
        "node" | "nodejs" => Some("nodejs"),
        "npm" => Some("npm"),
        "yara" => Some("yara"),
        "clamav" | "clamscan" => Some("clamav"),
        "foremost" => Some("foremost"),
        "steghide" => Some("steghide"),
        "amass" => Some("amass"),
        "masscan" => Some("masscan"),
        "zmap" => Some("zmap"),
        "nikto" => Some("nikto"),
        "sqlmap" => Some("sqlmap"),
        "hydra" => Some("hydra"),
        "john" => Some("john"),
        "hashcat" => Some("hashcat"),
        "ffuf" => Some("ffuf"),
        "gobuster" => Some("gobuster"),
        "tcpdump" => Some("tcpdump"),
        "nasm" => Some("nasm"),
        "radare2" | "r2" => Some("radare2"),
        "binwalk" => Some("binwalk"),
        "smbclient" => Some("smbclient"),
        "ldapsearch" => Some("openldap"),
        "snmpwalk" => Some("net-snmp"),
        "rpcclient" => Some("smbclient"),
        "enum4linux-ng" => Some("enum4linux-ng"),
        "xfreerdp" => Some("freerdp"),
        "rdesktop" => Some("rdesktop"),
        "nbtscan" => Some("nbtscan"),
        "onesixtyone" => Some("onesixtyone"),
        "ike-scan" => Some("ike-scan"),
        "smtp-user-enum" => Some("smtp-user-enum"),
        "dnsenum" => Some("dnsenum"),
        "dnsrecon" => Some("dnsrecon"),
        "fierce" => Some("fierce"),
        "theharvester" => Some("theharvester"),
        "wafw00f" => Some("wafw00f"),
        "whatweb" => Some("whatweb"),
        "dirsearch" => Some("dirsearch"),
        "wpscan" => Some("wpscan"),
        "commix" => Some("commix"),
        "xsser" => Some("xsser"),
        "jwt_tool" => Some("jwt-tool"),
        "sublist3r" => Some("sublist3r"),
        "arjun" => Some("arjun"),
        "paramspider" => Some("paramspider"),
        "dalfox" => Some("dalfox"),
        "waybackurls" => Some("waybackurls"),
        "gau" => Some("gau"),
        "httprobe" => Some("httprobe"),
        "assetfinder" => Some("assetfinder"),
        "hakrawler" => Some("hakrawler"),
        "getallurls" => Some("gau"),
        "cewl" => Some("cewl"),
        "crunch" => Some("crunch"),
        "medusa" => Some("medusa"),
        "patator" => Some("patator"),
        "crowbar" => Some("crowbar"),
        "impacket-secretsdump" | "secretsdump.py" => Some("impacket"),
        "impacket-psexec" | "psexec.py" => Some("impacket"),
        "impacket-wmiexec" | "wmiexec.py" => Some("impacket"),
        "impacket-GetNPUsers" | "GetNPUsers.py" => Some("impacket"),
        "impacket-GetUserSPNs" | "GetUserSPNs.py" => Some("impacket"),
        "bloodhound-python" => Some("bloodhound-python"),
        "certipy" => Some("certipy"),
        "netexec" | "nxc" => Some("netexec"),
        "crackmapexec" | "cme" => Some("crackmapexec"),
        "mitm6" => Some("mitm6"),
        "responder" => Some("responder"),
        "bettercap" => Some("bettercap"),
        "hashid" => Some("hashid"),
        "name-that-hash" => Some("name-that-hash"),
        "searchsploit" => Some("exploitdb"),
        "msfconsole" | "msfvenom" => Some("metasploit"),
        _ => None,
    }
}

fn pd_release(name: &str) -> Option<(&'static str, &'static str)> {
    // (repo, version) - known release binaries
    match name {
        "subfinder" => Some(("projectdiscovery/subfinder", "2.6.6")),
        "httpx" => Some(("projectdiscovery/httpx", "1.6.9")),
        "nuclei" => Some(("projectdiscovery/nuclei", "3.3.2")),
        "dnsx" => Some(("projectdiscovery/dnsx", "1.2.1")),
        "naabu" => Some(("projectdiscovery/naabu", "2.3.3")),
        "katana" => Some(("projectdiscovery/katana", "1.1.0")),
        "tlsx" => Some(("projectdiscovery/tlsx", "1.1.6")),
        "uncover" => Some(("projectdiscovery/uncover", "1.0.8")),
        "mapcidr" => Some(("projectdiscovery/mapcidr", "1.1.34")),
        "asnmap" => Some(("projectdiscovery/asnmap", "1.1.0")),
        "cvemap" => Some(("projectdiscovery/cvemap", "0.0.7")),
        "alterx" => Some(("projectdiscovery/alterx", "0.0.4")),
        "shuffledns" => Some(("projectdiscovery/shuffledns", "1.1.0")),
        "puredns" => Some(("d3mondev/puredns", "2.1.1")),
        "ffuf" => Some(("ffuf/ffuf", "2.1.0")),
        "gobuster" => Some(("OJ/gobuster", "3.6.0")),
        "feroxbuster" => Some(("epi052/feroxbuster", "2.10.4")),
        "trufflehog" => Some(("trufflesecurity/trufflehog", "3.82.6")),
        "gitleaks" => Some(("gitleaks/gitleaks", "8.19.2")),
        "grype" => Some(("anchore/grype", "0.80.1")),
        "syft" => Some(("anchore/syft", "1.11.1")),
        "trivy" => Some(("aquasecurity/trivy", "0.55.2")),
        "amass" => Some(("owasp-amass/amass", "4.2.0")),
        _ => None,
    }
}

async fn run_cmd(cmd: &str, sudo_password: Option<&str>) -> (bool, String) {
    let mut command = Command::new("sh");
    command.arg("-lc").arg(cmd).stdout(Stdio::piped()).stderr(Stdio::piped());
    if sudo_password.is_some() {
        command.stdin(std::process::Stdio::piped());
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => return (false, format!("spawn error: {e}")),
    };
    if let Some(pw) = sudo_password {
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(format!("{}\n", pw).as_bytes()).await;
        }
    }
    let out = match child.wait_with_output().await {
        Ok(o) => o,
        Err(e) => return (false, format!("wait error: {e}")),
    };
    let mut log = String::from_utf8_lossy(&out.stdout).to_string();
    log.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), truncate(&log, 6000))
}

fn truncate(s: &str, max: usize) -> String { if s.len() > max { s[..max].to_string() } else { s.to_string() } }

fn map_apt(name: &str) -> Option<&'static str> {
    match name {
        "dig" | "nslookup" | "host" => Some("dnsutils"),
        "whois" => Some("whois"),
        "nmap" => Some("nmap"),
        "curl" => Some("curl"),
        "wget" => Some("wget"),
        "git" => Some("git"),
        "jq" => Some("jq"),
        "tcpdump" => Some("tcpdump"),
        "sqlmap" => Some("sqlmap"),
        "nikto" => Some("nikto"),
        "ffuf" => Some("ffuf"),
        "gobuster" => Some("gobuster"),
        "hydra" => Some("hydra"),
        "john" => Some("john"),
        "hashcat" => Some("hashcat"),
        "masscan" => Some("masscan"),
        "radare2" | "r2" => Some("radare2"),
        "binwalk" => Some("binwalk"),
        "smbclient" => Some("smbclient"),
        "openssl" => Some("openssl"),
        "python3" | "python" => Some("python3"),
        "go" => Some("golang"),
        "ruby" => Some("ruby"),
        "netcat" | "nc" => Some("netcat-openbsd"),
        "traceroute" => Some("traceroute"),
        "tshark" | "wireshark" => Some("tshark"),
        "aircrack-ng" | "airmon-ng" | "airodump-ng" | "aireplay-ng" => Some("aircrack-ng"),
        "ldapsearch" => Some("ldap-utils"),
        "snmpwalk" => Some("snmp"),
        "rpcclient" => Some("smbclient"),
        "xfreerdp" => Some("freerdp2-x11"),
        "rdesktop" => Some("rdesktop"),
        "nbtscan" => Some("nbtscan"),
        "onesixtyone" => Some("onesixtyone"),
        "ike-scan" => Some("ike-scan"),
        "smtp-user-enum" => Some("smtp-user-enum"),
        "dnsenum" => Some("dnsenum"),
        "dnsrecon" => Some("dnsrecon"),
        "fierce" => Some("fierce"),
        "theharvester" => Some("theharvester"),
        "wafw00f" => Some("wafw00f"),
        "whatweb" => Some("whatweb"),
        "dirsearch" => Some("dirsearch"),
        "wpscan" => Some("wpscan"),
        "commix" => Some("commix"),
        "amass" => Some("amass"),
        "zmap" => Some("zmap"),
        "nasm" => Some("nasm"),
        "gdb" => Some("gdb"),
        "strace" => Some("strace"),
        "ltrace" => Some("ltrace"),
        "exiftool" => Some("libimage-exiftool-perl"),
        "steghide" => Some("steghide"),
        "secretsdump.py" | "impacket-secretsdump" => Some("impacket-scripts"),
        "psexec.py" | "impacket-psexec" => Some("impacket-scripts"),
        "wmiexec.py" | "impacket-wmiexec" => Some("impacket-scripts"),
        "GetNPUsers.py" | "impacket-GetNPUsers" => Some("impacket-scripts"),
        "GetUserSPNs.py" | "impacket-GetUserSPNs" => Some("impacket-scripts"),
        "crackmapexec" | "cme" => Some("crackmapexec"),
        "bloodhound-python" => Some("bloodhound.py"),
        _ => None,
    }
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status").ok().and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).map(|l| l.split_whitespace().nth(1).unwrap_or("1").to_string())).map(|u| u == "0").unwrap_or(false)
}

fn build_install_command(pkg_manager: &str, pkg: &str, use_sudo: bool, has_password: bool) -> (String, Option<String>) {
    let base = match pkg_manager {
        "pacman" => format!("pacman -S --noconfirm --needed {}", pkg),
        "apt" => format!("apt-get update && apt-get install -y {}", pkg),
        _ => return (String::new(), Some(format!("Unsupported package manager: {}", pkg_manager))),
    };
    if is_root() {
        return (base, None);
    }
    if !use_sudo {
        return (String::new(), Some("Sudo is disabled. Enable sudo in settings or run 84N as root.".to_string()));
    }
    if has_password {
        return (format!("sudo -S -p '' {}", base), None);
    }
    (format!("sudo {}", base), None)
}

pub async fn install_provider(name: &str, sudo_enabled: bool, sudo_password: Option<String>, host_os_override: Option<&str>) -> InstallResult {
    let name = name.trim().to_string();
    if name.is_empty() {
        return InstallResult { name, status: "failed".into(), method: "none".into(), log: "empty name".into(), path: None };
    }
    let resolved = resolve_binary(&name);

    if let Ok(p) = which::which(&resolved).or_else(|_| which::which(&name)) {
        let path = p.to_string_lossy().to_string();
        let final_path = which::which(&name).ok().map(|p| p.to_string_lossy().to_string()).or(Some(path));
        return InstallResult { name, status: "already_installed".into(), method: "existing".into(), log: "already present".into(), path: final_path };
    }

    let host = host_info_with_override(host_os_override);
    let pkg_manager = host.get("pkg_manager").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
    let pkg = match pkg_manager.as_str() {
        "pacman" => map_pacman(&name).map(|s| s.to_string()),
        "apt" => map_apt(&resolved).map(|s| s.to_string()).or_else(|| map_apt(&name).map(|s| s.to_string())),
        _ => None,
    };

    let Some(pkg) = pkg else {
        let hint = match pkg_manager.as_str() {
            "pacman" => format!("No package mapping for '{}'. Try: sudo pacman -S --needed {}", name, name),
            "apt" => format!("No package mapping for '{}'. Try: sudo apt-get install -y {}", name, name),
            _ => format!("No package mapping for '{}'. Install manually on host and rescan.", name),
        };
        return InstallResult { name, status: "failed".into(), method: "unresolved".into(), log: hint, path: None };
    };

    let (cmd, err) = build_install_command(&pkg_manager, &pkg, sudo_enabled, sudo_password.as_ref().map(|s| !s.is_empty()).unwrap_or(false));
    if let Some(e) = err {
        return InstallResult { name, status: "failed".into(), method: format!("{}:{}", pkg_manager, pkg), log: e, path: None };
    }

    let (ok, log) = run_cmd(&cmd, sudo_password.as_deref()).await;
    if ok {
        let path = which::which(&name).ok().or_else(|| which::which(&resolved).ok()).map(|p| p.to_string_lossy().to_string());
        return InstallResult { name, status: "installed".into(), method: format!("{}:{}", pkg_manager, pkg), log, path };
    }
    InstallResult { name, status: "failed".into(), method: format!("{}:{}", pkg_manager, pkg), log, path: None }
}

pub fn host_info_with_override(override_os: Option<&str>) -> serde_json::Value {
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let detected = os.lines().find(|l| l.starts_with("ID=")).map(|l| l.trim_start_matches("ID=").trim_matches('"').to_string()).unwrap_or_else(|| "unknown".into());
    let like = os.lines().find(|l| l.starts_with("ID_LIKE=")).map(|l| l.trim_start_matches("ID_LIKE=").trim_matches('"').to_string()).unwrap_or_default();
    let id = match override_os.unwrap_or("auto") {
        "arch" => "arch".to_string(),
        "debian" | "ubuntu" => "debian".to_string(),
        _ => detected.clone(),
    };
    let pkg_manager = if id == "arch" || like.contains("arch") && override_os.unwrap_or("auto") == "auto" { "pacman" }
        else if id == "debian" || id == "ubuntu" { "apt" }
        else if detected == "arch" || like.contains("arch") { "pacman" }
        else if detected == "debian" || detected == "ubuntu" || like.contains("debian") || like.contains("ubuntu") { "apt" }
        else { "unknown" };
    json!({"os_id": id, "detected_os": detected, "os_like": like, "pkg_manager": pkg_manager, "mode": "host", "os_override": override_os.unwrap_or("auto")})
}

pub fn host_info() -> serde_json::Value {
    host_info_with_override(None)
}

pub fn provider_status(name: &str) -> serde_json::Value {
    let resolved = resolve_binary(name);
    let path = which::which(name).ok().or_else(|| which::which(&resolved).ok()).map(|p| p.to_string_lossy().to_string());
    let host = host_info();
    json!({
        "name": name,
        "binary": name,
        "resolved_binary": resolved,
        "status": if path.is_some() { "available" } else { "missing" },
        "path": path,
        "pkg_manager": host.get("pkg_manager").cloned().unwrap_or(json!("unknown")),
        "os_id": host.get("os_id").cloned().unwrap_or(json!("unknown")),
    })
}
