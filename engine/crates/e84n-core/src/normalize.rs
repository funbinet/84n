use std::collections::BTreeSet;
use crate::model::ParseOutcome;

pub fn normalize(mut outcome: ParseOutcome) -> ParseOutcome {
    let mut seen_assets = BTreeSet::new();
    outcome.assets.retain(|a| seen_assets.insert(format!("{}::{}", a.kind, a.key)));

    let mut seen_findings = BTreeSet::new();
    outcome.findings.retain(|f| seen_findings.insert(format!("{}::{}", f.title, f.severity)));

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParsedAsset;

    #[test]
    fn dedupes_assets() {
        let out = ParseOutcome {
            assets: vec![
                ParsedAsset { kind: "url".into(), key: "https://a".into(), attrs: Default::default() },
                ParsedAsset { kind: "url".into(), key: "https://a".into(), attrs: Default::default() },
            ],
            findings: vec![],
            unparsed_count: 0,
        };
        let n = normalize(out);
        assert_eq!(n.assets.len(), 1);
    }
}
