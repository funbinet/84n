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
        "tcpdump" => Some("tcpdump"),
        "tshark" | "wireshark" => Some("wireshark-cli"),
        "aircrack-ng" | "airmon-ng" | "airodump-ng" | "aireplay-ng" => Some("aircrack-ng"),
        "hashcat" => Some("hashcat"),
        "john" => Some("john"),
        "hydra" => Some("hydra"),
        "sqlmap" => Some("sqlmap"),
        "nikto" => Some("nikto"),
        "gobuster" => Some("gobuster"),
        "ffuf" => Some("ffuf"),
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
        _ => None,
    }
}

fn pd_release(name: &str) -> Option<(&'static str, &'static str)> {
    // (repo, version) - known ProjectDiscovery tools
    match name {
        "subfinder" => Some(("projectdiscovery/subfinder", "2.6.6")),
        "httpx" => Some(("projectdiscovery/httpx", "1.6.9")),
        "nuclei" => Some(("projectdiscovery/nuclei", "3.3.2")),
        "dnsx" => Some(("projectdiscovery/dnsx", "1.2.1")),
        "naabu" => Some(("projectdiscovery/naabu", "2.3.3")),
        "katana" => Some(("projectdiscovery/katana", "1.1.0")),
        _ => None,
    }
}

async fn run_cmd(cmd: &str) -> (bool, String) {
    let out = Command::new("sh").arg("-lc").arg(cmd).stdout(Stdio::piped()).stderr(Stdio::piped()).output().await;
    match out {
        Ok(o) => {
            let mut log = String::from_utf8_lossy(&o.stdout).to_string();
            log.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.success(), truncate(&log, 6000))
        }
        Err(e) => (false, format!("spawn error: {e}")),
    }
}

fn truncate(s: &str, max: usize) -> String { if s.len() > max { s[..max].to_string() } else { s.to_string() } }

pub async fn install_provider(name: &str) -> InstallResult {
    let name = name.trim().to_string();
    if name.is_empty() {
        return InstallResult { name, status: "failed".into(), method: "none".into(), log: "empty name".into(), path: None };
    }
    let resolved = resolve_binary(&name);

    if let Ok(p) = which::which(&resolved).or_else(|_| which::which(&name)) {
        let path = p.to_string_lossy().to_string();
        // ensure alias symlink if needed
        if resolved != name && which::which(&name).is_err() {
            let _ = run_cmd(&format!("ln -sf {} /usr/local/bin/{}", path, name)).await;
        }
        let final_path = which::which(&name).ok().map(|p| p.to_string_lossy().to_string()).or(Some(path));
        return InstallResult { name, status: "already_installed".into(), method: "existing".into(), log: "already present".into(), path: final_path };
    }

    // 1) pacman mapping
    if let Some(pkg) = map_pacman(&name) {
        let (ok, log) = run_cmd(&format!("pacman -S --noconfirm --needed {}", pkg)).await;
        if ok {
            if resolved != name {
                if let Ok(p) = which::which(&resolved) {
                    let _ = run_cmd(&format!("ln -sf {} /usr/local/bin/{}", p.to_string_lossy(), name)).await;
                }
            }
            let path = which::which(&name).ok().or_else(|| which::which(&resolved).ok()).map(|p| p.to_string_lossy().to_string());
            return InstallResult { name, status: "installed".into(), method: format!("pacman:{pkg}"), log, path };
        }
    }

    // 2) direct pacman by name (try resolved)
    let (ok, log1) = run_cmd(&format!("pacman -S --noconfirm --needed {} 2>&1", resolved)).await;
    if ok {
        if resolved != name {
            if let Ok(p) = which::which(&resolved) {
                let _ = run_cmd(&format!("ln -sf {} /usr/local/bin/{}", p.to_string_lossy(), name)).await;
            }
        }
        let path = which::which(&name).ok().or_else(|| which::which(&resolved).ok()).map(|p| p.to_string_lossy().to_string());
        return InstallResult { name, status: "installed".into(), method: "pacman".into(), log: log1, path };
    }

    // 3) known release binary (ProjectDiscovery) - use resolved name
    if let Some((repo, ver)) = pd_release(&resolved) {
        let n = &resolved;
        let cmd = format!(
            "tmp=/tmp/{n}.zip && curl -fsSL https://github.com/{repo}/releases/download/v{ver}/{n}_{ver}_linux_amd64.zip -o $tmp && mkdir -p /tmp/{n} && unzip -o $tmp -d /tmp/{n} >/dev/null && bin=$(find /tmp/{n} -type f -name {n} | head -n1) && install -m 0755 \"$bin\" /usr/local/bin/{n} && rm -rf $tmp /tmp/{n}",
            n=n, repo=repo, ver=ver
        );
        let (ok, log2) = run_cmd(&cmd).await;
        if ok {
            if resolved != name {
                let _ = run_cmd(&format!("ln -sf /usr/local/bin/{} /usr/local/bin/{}", resolved, name)).await;
            }
            let path = which::which(&name).ok().or_else(|| which::which(&resolved).ok()).map(|p| p.to_string_lossy().to_string());
            return InstallResult { name, status: "installed".into(), method: format!("release:{repo}@{ver}"), log: format!("{log1}\n{log2}"), path };
        }
        return InstallResult { name, status: "failed".into(), method: format!("release:{repo}@{ver}"), log: format!("{log1}\n{log2}"), path: None };
    }

    // 4) pipx fallback
    let (ok, log3) = run_cmd(&format!("command -v pipx >/dev/null && pipx install {} 2>&1", resolved)).await;
    if ok {
        let path = which::which(&name).ok().or_else(|| which::which(&resolved).ok()).map(|p| p.to_string_lossy().to_string());
        return InstallResult { name, status: "installed".into(), method: "pipx".into(), log: format!("{log1}\n{log3}"), path };
    }

    InstallResult { name, status: "failed".into(), method: "unresolved".into(), log: format!("{log1}\n{log3}"), path: None }
}

pub fn provider_status(name: &str) -> serde_json::Value {
    let resolved = resolve_binary(name);
    let path = which::which(name).ok().or_else(|| which::which(&resolved).ok()).map(|p| p.to_string_lossy().to_string());
    json!({
        "name": name,
        "binary": name,
        "resolved_binary": resolved,
        "status": if path.is_some() { "available" } else { "missing" },
        "path": path,
    })
}
