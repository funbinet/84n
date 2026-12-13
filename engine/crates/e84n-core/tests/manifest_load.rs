use e84n_core::catalog::Catalog;

#[test]
fn merged_catalog_loads_from_phase_scripts() {
    let cat = Catalog::load_merged(
        "/home/iturn/84n/scripts/phases",
        "/home/iturn/84n/engine/catalog/capabilities.toml",
    )
    .expect("merged catalog should load");
    let caps = cat.capabilities();
    assert!(!caps.is_empty(), "expected capabilities to load");
    let phases = cat.phases();
    for p in &["recon", "surface", "vulnerability", "payload", "exploitation", "escalation", "credentials"] {
        assert!(
            phases.iter().any(|x| x.id == *p),
            "phase {} missing from merged catalog",
            p
        );
    }
}
