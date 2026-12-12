use nucleus_cred_protocol::egress::{
    EffectTable, EgressMethod, Unclassified, UpstreamKind, operation_for,
};

#[test]
fn forge_write_matches_extracted_lean() {
    let mut results = String::new();
    for (label, kind) in [("forge", UpstreamKind::Forge), ("api", UpstreamKind::Api)] {
        let table = EffectTable::from_parts(Some(kind), vec![]).unwrap();
        let verdict = match operation_for(&table, EgressMethod::Post, "/", None) {
            Ok(operation) => operation.label(),
            Err(Unclassified) => "refused",
        };
        results.push_str(&format!("{label} {verdict}\n"));
    }
    assert_eq!(results, include_str!("../lean/forge-write-post-root.txt"));
}
