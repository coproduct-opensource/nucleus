//! Static evidence only. A declaration does not prove the test runs on every
//! platform, exercises the component, or that the manifest is exhaustive.
use anyhow::{Context, Result, ensure};
use proc_macro2::{Delimiter, TokenTree};
use std::{collections::BTreeSet, fs, process::Command};
use syn::visit::Visit;

#[derive(Default)]
struct Tests(BTreeSet<String>);

impl<'ast> Visit<'ast> for Tests {
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if f.attrs.iter().any(|a| {
            a.path().is_ident("test")
                || a.path()
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .eq(["tokio", "test"])
        }) {
            self.0.insert(f.sig.ident.to_string());
        }
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item
            .mac
            .path
            .segments
            .last()
            .is_none_or(|s| s.ident != "proptest")
        {
            return;
        }
        // Strategy bindings in proptest! aren't Rust function parameters.
        // Match only declarations at the macro's top level, never its strings or bodies.
        use TokenTree::{Group, Ident, Punct};
        let tokens: Vec<_> = item.mac.tokens.clone().into_iter().collect();
        for window in tokens.windows(6) {
            if let [
                Punct(hash),
                Group(attr),
                Ident(keyword),
                Ident(name),
                Group(args),
                Group(body),
            ] = window
                && hash.as_char() == '#'
                && attr.delimiter() == Delimiter::Bracket
                && attr.stream().to_string() == "test"
                && keyword == "fn"
                && args.delimiter() == Delimiter::Parenthesis
                && body.delimiter() == Delimiter::Brace
            {
                self.0.insert(name.to_string());
            }
        }
    }
}

pub(crate) fn manifest(text: &str, ceiling: usize) -> Result<BTreeSet<&str>> {
    let mut pins = BTreeSet::new();
    let mut unpinned = 0;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (component, claim) = line
            .split_once('|')
            .context("missing component separator")?;
        ensure!(!component.trim().is_empty(), "empty component");
        let (kind, value) = claim
            .trim()
            .split_once(':')
            .context("missing claim separator")?;
        let value = value.trim();
        match kind {
            "pinned_by" => {
                ensure!(
                    syn::parse_str::<syn::Ident>(value).is_ok(),
                    "{component}: invalid test name"
                );
                pins.insert(value);
            }
            "EXTERNAL" | "UNPINNED" => {
                ensure!(
                    value.chars().count() >= 20,
                    "{component}: {kind} requires justification"
                );
                unpinned += usize::from(kind == "UNPINNED");
            }
            _ => anyhow::bail!("{component}: unknown claim {kind}"),
        }
    }
    ensure!(!pins.is_empty(), "manifest has no test pins");
    ensure!(
        unpinned == ceiling,
        "{unpinned} UNPINNED, ceiling {ceiling} (must match in both directions)"
    );
    Ok(pins)
}

pub fn run() -> Result<()> {
    let text = fs::read_to_string("sandbox-trusted-base.txt")?;
    let ceiling = fs::read_to_string(".sandbox-unpinned-ceiling")?
        .trim()
        .parse()?;
    let pins = manifest(&text, ceiling)?;
    let candidates = regex::Regex::new(
        &pins
            .iter()
            .map(|p| regex::escape(p))
            .collect::<Vec<_>>()
            .join("|"),
    )?;
    let files = Command::new("git")
        .args(["ls-files", "-z", "--", "crates/*.rs"])
        .output()?;
    ensure!(files.status.success(), "cannot list tracked Rust sources");
    let mut tests = Tests::default();
    for path in std::str::from_utf8(&files.stdout)?.split_terminator('\0') {
        ensure!(
            fs::symlink_metadata(path)?.is_file(),
            "expected regular file {path}"
        );
        let source = fs::read_to_string(path).with_context(|| path.to_string())?;
        if candidates.is_match(&source) {
            tests.visit_file(&syn::parse_file(&source).with_context(|| path.to_string())?);
        }
    }
    let missing: Vec<_> = pins
        .iter()
        .copied()
        .filter(|name| !tests.0.contains(*name))
        .collect();
    ensure!(
        missing.is_empty(),
        "no test declaration for {}",
        missing.join(", ")
    );
    println!(
        "sandbox trusted base: {} distinct test pins, {ceiling} UNPINNED",
        pins.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations_only() -> Result<()> {
        let mut found = Tests::default();
        found.visit_file(&syn::parse_file(
            r##"
            // #[test] fn comment() {}
            const S: &str = "#[test] fn string() {}";
            fn helper() {}
            #[test] fn ordinary() {}
            mod nested { #[tokio::test] async fn live() {} }
            proptest! { #[test] fn law(x in any::<u8>()) { fn nested_helper() {} } }
            other! { #[test] fn unrelated() {} }
        "##,
        )?);
        assert_eq!(
            found.0.into_iter().collect::<Vec<_>>(),
            ["law", "live", "ordinary"]
        );
        Ok(())
    }

    #[test]
    fn ratchet_and_claims() {
        let pin = "device | pinned_by:device_test";
        let text = format!("{pin}\nother | UNPINNED:awaiting a platform-specific fixture");
        assert!(manifest(&text, 1).is_ok());
        assert!(manifest(&text, 0).is_err());
        assert!(manifest(&text, 2).is_err());
        for bad in [
            "missing",
            " | pinned_by:f",
            "x | other:abc",
            "x | EXTERNAL:short",
            "x | pinned_by:.*",
        ] {
            assert!(manifest(&format!("{pin}\n{bad}"), 0).is_err());
        }
        assert!(manifest("", 0).is_err());
    }
}
