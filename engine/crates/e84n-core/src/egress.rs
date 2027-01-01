use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    Direct,
    Tor,
    HttpProxy,
    Socks5Rotating,
    VpnHop,
}

impl EgressMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            EgressMode::Direct => "direct",
            EgressMode::Tor => "tor",
            EgressMode::HttpProxy => "http_proxy",
            EgressMode::Socks5Rotating => "socks5_rotating",
            EgressMode::VpnHop => "vpn_hop",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_lowercase().as_str() {
            "direct" => Ok(EgressMode::Direct),
            "tor" => Ok(EgressMode::Tor),
            "http_proxy" | "http-proxy" | "proxy" => Ok(EgressMode::HttpProxy),
            "socks5_rotating" | "socks5" | "socks5-rotating" => Ok(EgressMode::Socks5Rotating),
            "vpn_hop" | "vpn" | "wireguard" => Ok(EgressMode::VpnHop),
            other => Err(format!("unknown egress mode: {}", other)),
        }
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, EgressMode::Direct)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressProfile {
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    pub name: String,
    pub mode: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub config_ciphertext: String,
    #[serde(default = "default_health")]
    pub health: String,
}

fn default_health() -> String {
    "unknown".to_string()
}

impl EgressProfile {
    pub fn mode_enum(&self) -> Result<EgressMode, String> {
        EgressMode::parse(&self.mode)
    }

    pub fn is_healthy(&self) -> bool {
        !matches!(
            self.health.to_lowercase().as_str(),
            "down" | "unhealthy" | "failed"
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhasePolicy {
    pub phase: String,
    pub preferred: Vec<EgressMode>,
    pub allow_direct: bool,
}

pub fn policy_for_phase(phase: &str, allow_direct_global: bool) -> PhasePolicy {
    let key = phase.trim().to_lowercase();
    let (preferred, allow_direct) = match key.as_str() {
        "init" | "report" | "recon_passive" | "recon_passive_scan" | "osint" => (
            vec![EgressMode::Tor, EgressMode::HttpProxy],
            allow_direct_global,
        ),
        "recon" | "recon_active" | "enum_ports" | "enum_web" | "surface" => (
            vec![
                EgressMode::Socks5Rotating,
                EgressMode::HttpProxy,
                EgressMode::Tor,
            ],
            allow_direct_global,
        ),
        "vuln_scan" | "vulnerability" | "ctf" => (
            vec![EgressMode::Socks5Rotating, EgressMode::HttpProxy],
            allow_direct_global,
        ),
        "exploit" | "exploitation" | "payload" | "escalation" | "wireless" => (
            vec![EgressMode::VpnHop, EgressMode::Socks5Rotating],
            allow_direct_global,
        ),
        "decision_gate" | "verify" => (
            vec![EgressMode::Socks5Rotating, EgressMode::HttpProxy],
            allow_direct_global,
        ),
        "post" | "c2" | "credentials" | "lateral" | "persistence" => {
            (vec![EgressMode::VpnHop], allow_direct_global)
        }
        _ => (vec![EgressMode::Direct], true),
    };
    PhasePolicy {
        phase: key,
        preferred,
        allow_direct,
    }
}

pub fn select_profile(
    profiles: &[EgressProfile],
    phase: &str,
    allow_direct_global: bool,
) -> Result<EgressProfile, String> {
    let policy = policy_for_phase(phase, allow_direct_global);
    for mode in &policy.preferred {
        if let Some(p) = profiles
            .iter()
            .find(|p| p.is_healthy() && p.mode_enum().ok() == Some(*mode))
        {
            return Ok(p.clone());
        }
    }
    if policy.allow_direct {
        if let Some(p) = profiles
            .iter()
            .find(|p| p.is_healthy() && p.mode_enum().ok() == Some(EgressMode::Direct))
        {
            return Ok(p.clone());
        }
        return Ok(EgressProfile {
            id: "synthetic-direct".to_string(),
            tenant_id: String::new(),
            name: "direct".to_string(),
            mode: "direct".to_string(),
            provider: "direct".to_string(),
            config_ciphertext: String::new(),
            health: "up".to_string(),
        });
    }
    Err(format!(
        "no healthy egress profile for phase {} (direct fallback disallowed)",
        phase
    ))
}

pub fn proxy_env_for_profile(profile: &EgressProfile) -> Vec<(String, String)> {
    let mut out = vec![
        ("E84N_EGRESS_PROFILE".to_string(), profile.name.clone()),
        ("E84N_EGRESS_MODE".to_string(), profile.mode.clone()),
    ];
    let mode = profile.mode_enum().ok();
    match mode {
        Some(EgressMode::Tor) => {
            out.push(("ALL_PROXY".into(), "socks5h://127.0.0.1:9050".into()));
            out.push(("HTTP_PROXY".into(), "socks5h://127.0.0.1:9050".into()));
            out.push(("HTTPS_PROXY".into(), "socks5h://127.0.0.1:9050".into()));
        }
        Some(EgressMode::HttpProxy) => {
            let addr = profile.config_ciphertext.trim();
            if !addr.is_empty() && !addr.starts_with("enc:") {
                out.push(("HTTP_PROXY".into(), addr.to_string()));
                out.push(("HTTPS_PROXY".into(), addr.to_string()));
            }
        }
        Some(EgressMode::Socks5Rotating) => {
            let addr = profile.config_ciphertext.trim();
            if !addr.is_empty() && !addr.starts_with("enc:") {
                out.push(("ALL_PROXY".into(), addr.to_string()));
                out.push(("HTTP_PROXY".into(), addr.to_string()));
                out.push(("HTTPS_PROXY".into(), addr.to_string()));
            }
        }
        _ => {}
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationState {
    pub index: usize,
    pub every: usize,
    pub counter: u64,
}

impl RotationState {
    pub fn new(every: usize) -> Self {
        Self {
            index: 0,
            every: every.max(1),
            counter: 0,
        }
    }

    pub fn next<'a>(&mut self, profiles: &'a [EgressProfile]) -> Option<&'a EgressProfile> {
        if profiles.is_empty() {
            return None;
        }
        if self.counter > 0 && (self.counter as usize).is_multiple_of(self.every) {
            self.index = (self.index + 1) % profiles.len();
        }
        self.counter += 1;
        Some(&profiles[self.index])
    }
}

pub fn mock_profiles(tenant_id: &str) -> Vec<EgressProfile> {
    ["direct", "tor", "http_proxy", "socks5_rotating", "vpn_hop"]
        .iter()
        .map(|m| EgressProfile {
            id: format!("egr_mock_{}", m),
            tenant_id: tenant_id.to_string(),
            name: format!("mock-{}", m),
            mode: m.to_string(),
            provider: "mock".to_string(),
            config_ciphertext: String::new(),
            health: "up".to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_policy_selects_expected_modes() {
        let profiles = mock_profiles("t1");
        assert_eq!(
            select_profile(&profiles, "recon_passive", false)
                .unwrap()
                .mode,
            "tor"
        );
        assert_eq!(
            select_profile(&profiles, "recon_active", false)
                .unwrap()
                .mode,
            "socks5_rotating"
        );
        assert_eq!(
            select_profile(&profiles, "exploit", false).unwrap().mode,
            "vpn_hop"
        );
        assert_eq!(
            select_profile(&profiles, "post", false).unwrap().mode,
            "vpn_hop"
        );
    }

    #[test]
    fn direct_fallback_respects_policy() {
        let only_direct = vec![mock_profiles("t1")
            .into_iter()
            .find(|p| p.mode == "direct")
            .unwrap()];
        assert!(select_profile(&only_direct, "recon_passive", false).is_err());
        assert_eq!(
            select_profile(&only_direct, "recon_passive", true)
                .unwrap()
                .mode,
            "direct"
        );
    }

    #[test]
    fn rotation_is_deterministic() {
        let profiles = vec![
            EgressProfile {
                id: "a".into(),
                tenant_id: "t1".into(),
                name: "a".into(),
                mode: "http_proxy".into(),
                provider: "mock".into(),
                config_ciphertext: String::new(),
                health: "up".into(),
            },
            EgressProfile {
                id: "b".into(),
                tenant_id: "t1".into(),
                name: "b".into(),
                mode: "http_proxy".into(),
                provider: "mock".into(),
                config_ciphertext: String::new(),
                health: "up".into(),
            },
        ];
        let mut rot = RotationState::new(2);
        assert_eq!(rot.next(&profiles).unwrap().id, "a");
        assert_eq!(rot.next(&profiles).unwrap().id, "a");
        assert_eq!(rot.next(&profiles).unwrap().id, "b");
        assert_eq!(rot.next(&profiles).unwrap().id, "b");
    }

    #[test]
    fn unhealthy_profile_is_skipped_or_fails() {
        let mut profiles = mock_profiles("t1");
        for p in &mut profiles {
            if p.mode == "tor" {
                p.health = "down".into();
            }
        }
        assert_eq!(
            select_profile(&profiles, "recon_passive", false)
                .unwrap()
                .mode,
            "http_proxy"
        );
    }
}
