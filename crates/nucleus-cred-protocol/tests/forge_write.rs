use nucleus_cred_protocol::egress::{
    DeclaredEffect, EffectTable, EgressMethod, EgressOperation, Unclassified, UpstreamKind,
    operation_for,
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

#[test]
fn operation_precedence_matches_extracted_lean() {
    use EgressMethod::{Get, Post};
    let mut results = String::new();
    for (label, kind) in [("forge", UpstreamKind::Forge), ("api", UpstreamKind::Api)] {
        let table = EffectTable::from_parts(
            Some(kind),
            vec![DeclaredEffect {
                method: Post,
                path: "*".into(),
                operation: EgressOperation::CreatePr,
            }],
        )
        .expect("one valid wildcard effect");
        results.push_str(label);
        for (method, path, query) in [
            (Post, "x", None),
            (Post, "receive-pack", None),
            (Post, "x", Some("receive-pack")),
            (Get, "x", Some("receive-pack")),
            (Get, "receive-pack", None),
        ] {
            let operation = operation_for(&table, method, path, query).expect("classified request");
            results.push(' ');
            results.push_str(operation.label());
        }
        results.push('\n');
    }
    assert_eq!(results, include_str!("../lean/operation-precedence.txt"));
}
