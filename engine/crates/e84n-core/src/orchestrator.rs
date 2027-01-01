use serde::{Deserialize, Serialize};

pub const BACKOFF_SECONDS: [u64; 5] = [5, 10, 20, 40, 64];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Phase {
    Init,
    ReconPassive,
    ReconActive,
    EnumPorts,
    EnumWeb,
    VulnScan,
    DecisionGate,
    Exploit,
    Verify,
    Report,
    Parked,
    Failed,
    Cancelled,
}

impl Phase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Phase::Init => "INIT",
            Phase::ReconPassive => "RECON_PASSIVE",
            Phase::ReconActive => "RECON_ACTIVE",
            Phase::EnumPorts => "ENUM_PORTS",
            Phase::EnumWeb => "ENUM_WEB",
            Phase::VulnScan => "VULN_SCAN",
            Phase::DecisionGate => "DECISION_GATE",
            Phase::Exploit => "EXPLOIT",
            Phase::Verify => "VERIFY",
            Phase::Report => "REPORT",
            Phase::Parked => "PARKED",
            Phase::Failed => "FAILED",
            Phase::Cancelled => "CANCELLED",
        }
    }

    pub fn parse(value: &str) -> Result<Phase, String> {
        match value.trim().to_uppercase().as_str() {
            "INIT" => Ok(Phase::Init),
            "RECON_PASSIVE" => Ok(Phase::ReconPassive),
            "RECON_ACTIVE" => Ok(Phase::ReconActive),
            "ENUM_PORTS" => Ok(Phase::EnumPorts),
            "ENUM_WEB" => Ok(Phase::EnumWeb),
            "VULN_SCAN" => Ok(Phase::VulnScan),
            "DECISION_GATE" => Ok(Phase::DecisionGate),
            "EXPLOIT" => Ok(Phase::Exploit),
            "VERIFY" => Ok(Phase::Verify),
            "REPORT" => Ok(Phase::Report),
            "PARKED" => Ok(Phase::Parked),
            "FAILED" => Ok(Phase::Failed),
            "CANCELLED" => Ok(Phase::Cancelled),
            other => Err(format!("unknown phase: {}", other)),
        }
    }

    pub fn next_allowed(&self) -> Vec<Phase> {
        match self {
            Phase::Init => vec![Phase::ReconPassive],
            Phase::ReconPassive => vec![Phase::ReconActive, Phase::Parked, Phase::Failed],
            Phase::ReconActive => vec![Phase::EnumPorts, Phase::Parked, Phase::Failed],
            Phase::EnumPorts => vec![Phase::EnumWeb, Phase::Parked, Phase::Failed],
            Phase::EnumWeb => vec![Phase::VulnScan, Phase::Parked, Phase::Failed],
            Phase::VulnScan => vec![Phase::DecisionGate, Phase::Parked, Phase::Failed],
            Phase::DecisionGate => {
                vec![Phase::Exploit, Phase::Report, Phase::Parked, Phase::Failed]
            }
            Phase::Exploit => vec![Phase::Verify, Phase::Parked, Phase::Failed],
            Phase::Verify => vec![Phase::Report, Phase::Parked, Phase::Failed],
            Phase::Report => vec![Phase::Init, Phase::Cancelled, Phase::Parked],
            Phase::Parked => vec![
                Phase::Init,
                Phase::ReconPassive,
                Phase::Parked,
                Phase::Cancelled,
            ],
            Phase::Failed => vec![Phase::Init, Phase::ReconPassive, Phase::Cancelled],
            Phase::Cancelled => vec![Phase::Init],
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Phase::Report | Phase::Cancelled | Phase::Failed)
    }
}

pub fn canonical_path() -> Vec<Phase> {
    vec![
        Phase::ReconPassive,
        Phase::ReconActive,
        Phase::EnumPorts,
        Phase::EnumWeb,
        Phase::VulnScan,
        Phase::DecisionGate,
        Phase::Exploit,
        Phase::Verify,
        Phase::Report,
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PhaseState {
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub target_id: String,
    pub phase: String,
    pub status: String,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default)]
    pub next_eligible_at: Option<String>,
    #[serde(default)]
    pub last_run_id: Option<String>,
    #[serde(default)]
    pub blocked_reason: Option<String>,
    #[serde(default)]
    pub resume_cursor: Option<String>,
}

impl PhaseState {
    pub fn initial(tenant_id: &str, target_id: &str) -> Self {
        Self {
            tenant_id: tenant_id.to_string(),
            target_id: target_id.to_string(),
            phase: Phase::Init.as_str().to_string(),
            status: "ready".to_string(),
            attempt: 0,
            next_eligible_at: None,
            last_run_id: None,
            blocked_reason: None,
            resume_cursor: None,
        }
    }

    pub fn current_phase(&self) -> Result<Phase, String> {
        Phase::parse(&self.phase)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailureOutcome {
    pub state: PhaseState,
    pub delay_seconds: Option<u64>,
    pub parked: bool,
}

pub fn transition(state: &mut PhaseState, next: Phase) -> Result<(), String> {
    let current = state.current_phase()?;
    if current == next {
        return Ok(());
    }
    if !current.next_allowed().contains(&next) {
        return Err(format!(
            "illegal transition: {} -> {}",
            current.as_str(),
            next.as_str()
        ));
    }
    state.phase = next.as_str().to_string();
    state.status = match next {
        Phase::Parked => "parked".to_string(),
        Phase::Failed => "failed".to_string(),
        Phase::Cancelled => "cancelled".to_string(),
        Phase::Report => "complete".to_string(),
        _ => "ready".to_string(),
    };
    if next != Phase::Parked {
        state.blocked_reason = None;
    }
    if next == Phase::Init {
        state.attempt = 0;
        state.resume_cursor = None;
        state.next_eligible_at = None;
    }
    Ok(())
}

pub fn fail(state: &mut PhaseState, reason: &str) -> FailureOutcome {
    state.attempt = state.attempt.saturating_add(1);
    state.blocked_reason = Some(reason.to_string());
    if state.attempt as usize > BACKOFF_SECONDS.len() {
        state.phase = Phase::Parked.as_str().to_string();
        state.status = "parked".to_string();
        state.next_eligible_at = None;
        return FailureOutcome {
            state: state.clone(),
            delay_seconds: None,
            parked: true,
        };
    }
    let delay = BACKOFF_SECONDS[(state.attempt - 1) as usize];
    let next = chrono::Utc::now() + chrono::Duration::seconds(delay as i64);
    state.next_eligible_at = Some(next.to_rfc3339());
    state.status = "backoff".to_string();
    FailureOutcome {
        state: state.clone(),
        delay_seconds: Some(delay),
        parked: false,
    }
}

pub fn pause(state: &mut PhaseState, reason: &str) {
    if state.resume_cursor.is_none() {
        state.resume_cursor = Some(state.phase.clone());
    }
    state.phase = Phase::Parked.as_str().to_string();
    state.status = "parked".to_string();
    state.blocked_reason = Some(reason.to_string());
    state.next_eligible_at = None;
}

pub fn resume(state: &mut PhaseState, rotate_egress_counter: &mut u64) -> Result<(), String> {
    let cursor = state
        .resume_cursor
        .clone()
        .unwrap_or_else(|| Phase::ReconPassive.as_str().to_string());
    let cursor_phase = Phase::parse(&cursor)?;
    state.phase = cursor_phase.as_str().to_string();
    state.status = "ready".to_string();
    state.blocked_reason = None;
    state.resume_cursor = None;
    state.attempt = 0;
    state.next_eligible_at = None;
    *rotate_egress_counter = rotate_egress_counter.saturating_add(1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legal_and_illegal_transitions() {
        let mut s = PhaseState::initial("t1", "tgt1");
        assert!(transition(&mut s, Phase::ReconPassive).is_ok());
        assert!(!transition(&mut s, Phase::Exploit).is_ok());
        assert!(transition(&mut s, Phase::ReconActive).is_ok());
        assert_eq!(s.phase, "RECON_ACTIVE");
    }

    #[test]
    fn backoff_schedule_and_park() {
        let mut s = PhaseState::initial("t1", "tgt1");
        transition(&mut s, Phase::ReconPassive).unwrap();
        let expected = [5u64, 10, 20, 40, 64];
        for exp in expected {
            let out = fail(&mut s, "transient");
            assert_eq!(out.delay_seconds, Some(exp));
            assert!(!out.parked);
        }
        let out = fail(&mut s, "still failing");
        assert!(out.parked);
        assert_eq!(s.phase, "PARKED");
    }

    #[test]
    fn pause_resume_and_killswitch_counter() {
        let mut s = PhaseState::initial("t1", "tgt1");
        transition(&mut s, Phase::ReconPassive).unwrap();
        transition(&mut s, Phase::ReconActive).unwrap();
        pause(&mut s, "killswitch");
        assert_eq!(s.phase, "PARKED");
        assert_eq!(s.resume_cursor.as_deref(), Some("RECON_ACTIVE"));
        let mut rotations = 0u64;
        resume(&mut s, &mut rotations).unwrap();
        assert_eq!(s.phase, "RECON_ACTIVE");
        assert_eq!(s.status, "ready");
        assert_eq!(rotations, 1);
    }
}
