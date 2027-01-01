use crate::model::ParseOutcome;
use std::collections::BTreeSet;

pub fn normalize(mut outcome: ParseOutcome) -> ParseOutcome {
    let mut seen_assets = BTreeSet::new();
    outcome.assets.retain(|a| {
        let key = a.key.trim().to_lowercase();
        let kind = a.kind.trim().to_lowercase();
        seen_assets.insert(format!("{}::{}", kind, key))
    });

    let mut seen_findings = BTreeSet::new();
    outcome.findings.retain(|f| {
        let title = f.title.trim().to_lowercase();
        let detail = f.detail.trim().to_lowercase();
        let severity = f.severity.trim().to_lowercase();
        seen_findings.insert(format!("{}::{}::{}", title, severity, detail))
    });

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ParsedAsset, ParsedFinding};

    #[test]
    fn dedupes_assets() {
        let out = ParseOutcome {
            assets: vec![
                ParsedAsset {
                    kind: "url".into(),
                    key: "https://a".into(),
                    attrs: Default::default(),
                },
                ParsedAsset {
                    kind: "url".into(),
                    key: "https://a".into(),
                    attrs: Default::default(),
                },
            ],
            findings: vec![],
            unparsed_count: 0,
        };
        let n = normalize(out);
        assert_eq!(n.assets.len(), 1);
    }

    #[test]
    fn dedupes_findings() {
        let out = ParseOutcome {
            assets: vec![],
            findings: vec![
                ParsedFinding {
                    title: "x".into(),
                    detail: "d".into(),
                    severity: "info".into(),
                    confidence: 0.5,
                    mitre: vec![],
                    category: "vuln".into(),
                    references: vec![],
                    evidence: "d".into(),
                    asset_ref: "x".into(),
                    attrs: Default::default(),
                },
                ParsedFinding {
                    title: "x".into(),
                    detail: "d".into(),
                    severity: "info".into(),
                    confidence: 0.5,
                    mitre: vec![],
                    category: "vuln".into(),
                    references: vec![],
                    evidence: "d".into(),
                    asset_ref: "x".into(),
                    attrs: Default::default(),
                },
            ],
            unparsed_count: 0,
        };
        let n = normalize(out);
        assert_eq!(n.findings.len(), 1);
    }
}
