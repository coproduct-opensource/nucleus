//! Native owner receipts. Build from a trusted checkout with rustc --edition 2021.
//! No PR workspace code, configuration or artifacts are executed by this program.
use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
const REPO: &str = "coproduct-opensource/nucleus";
const MARK: &str = "nucleus-owner-v1";
const TTL: u64 = 3600;
const POLICY: &str = "ci/owner-review";
type R<T> = Result<T, String>;

fn output(tool: &str, args: &[&str], input: &[u8]) -> R<Vec<u8>> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input)
        .map_err(|e| e.to_string())?;
    let result = child.wait_with_output().map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!("{tool} failed"));
    }
    Ok(result.stdout)
}
fn text(tool: &str, args: &[&str]) -> R<String> {
    String::from_utf8(output(tool, args, &[])?)
        .map(|s| s.trim_end().to_owned())
        .map_err(|_| "invalid text".into())
}
fn git(args: &[&str]) -> R<String> {
    text("git", &[&["--no-replace-objects"][..], args].concat())
}
fn check(ok: bool, why: &str) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(why.into())
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|n| format!("{n:02x}")).collect()
}
fn sha(data: &[u8]) -> R<String> {
    Ok(hex(&output(
        "openssl",
        &["dgst", "-sha256", "-binary"],
        data,
    )?))
}
fn oid(s: &str) -> R<()> {
    check(
        s.len() == 40
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "expected full lowercase Git ID",
    )
}
fn number(s: &str) -> R<u64> {
    let n = s.parse::<u64>().map_err(|_| "invalid number")?;
    check(n > 0 && n.to_string() == s, "invalid number")?;
    Ok(n)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> R<Self> {
        let p = env::temp_dir().join(format!(
            "owner-{}",
            text("openssl", &["rand", "-hex", "16"])?
        ));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .map_err(|e| e.to_string())?;
        Ok(Self(p))
    }
    fn put(&self, name: &str, data: &[u8]) -> R<String> {
        let p = self.0.join(name);
        fs::write(&p, data).map_err(|e| e.to_string())?;
        p.into_os_string()
            .into_string()
            .map_err(|_| "invalid temporary path".into())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Review<P = String> {
    pr: u64,
    base: String,
    head: String,
    tree: String,
    diff: String,
    policy: P,
    effects: String,
}
impl Review<()> {
    fn trial(pr: u64, base: &str, head: &str) -> R<Self> {
        for id in [base, head] {
            oid(id)?;
            check(git(&["cat-file", "-t", id])? == "commit", "invalid commit")?;
        }
        let fork = git(&["merge-base", "--all", base, head])?;
        oid(&fork)?;
        let tree = git(&["merge-tree", "--write-tree", base, head])?;
        oid(&tree)?;
        let patch = |a: &str, b: &str| {
            output(
                "git",
                &[
                    "--no-replace-objects",
                    "diff",
                    "--binary",
                    "--full-index",
                    "--no-color",
                    "--no-renames",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--ignore-submodules=none",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    a,
                    b,
                    "--",
                ],
                &[],
            )
        };
        let change = patch(&fork, head)?;
        check(
            !change.is_empty() && change == patch(base, &tree)?,
            "empty or changed integration patch",
        )?;
        let paths = output(
            "git",
            &[
                "--no-replace-objects",
                "diff",
                "--no-renames",
                "--ignore-submodules=none",
                "--name-only",
                "-z",
                &fork,
                head,
                "--",
            ],
            &[],
        )?;
        let effects = effects(&paths)?;
        Ok(Self {
            pr,
            base: base.into(),
            head: head.into(),
            tree,
            diff: sha(&change)?,
            policy: (),
            effects,
        })
    }
}
impl<P> Review<P> {
    fn candidate(&self, commit: &str, group: bool) -> R<()> {
        oid(commit)?;
        let mut expected = format!("{} {}", commit, self.base);
        if !group {
            expected.push(' ');
            expected.push_str(&self.head);
        }
        check(
            git(&["rev-list", "--parents", "-1", commit])? == expected,
            "unexpected candidate parents",
        )?;
        check(
            git(&["rev-parse", &format!("{commit}^{{tree}}")])? == self.tree,
            "candidate differs from trial tree",
        )
    }
}
impl Review {
    fn build(pr: u64, base: &str, head: &str) -> R<Self> {
        oid(base)?;
        let policy = git(&["rev-parse", &format!("{base}:{POLICY}")])?;
        oid(&policy)?;
        let Review {
            pr,
            base,
            head,
            tree,
            diff,
            effects,
            ..
        } = Review::trial(pr, base, head)?;
        Ok(Self {
            pr,
            base,
            head,
            tree,
            diff,
            effects,
            policy,
        })
    }
    fn statement(&self, pin: &str, issued: u64) -> R<String> {
        let expires = issued.checked_add(TTL).ok_or("expiry overflow")?;
        Ok(format!("nucleus/github/owner-review/v1\nrepository={REPO}\ntarget=refs/heads/main\npr={}\nbase={}\nhead={}\ntrialTree={}\npatchSha256={}\neffects={}\npolicyTree={}\nsignerSpkiSha256={pin}\nissued={issued}\nexpires={expires}\n",self.pr,self.base,self.head,self.tree,self.diff,self.effects,self.policy))
    }
}
// Conservative owner review only. No path can cause an unsigned admission.
fn effects(paths: &[u8]) -> R<String> {
    let paths = std::str::from_utf8(paths).map_err(|_| "invalid path encoding")?;
    let mut tags = std::collections::BTreeSet::new();
    for path in paths
        .strip_suffix('\0')
        .ok_or("incomplete paths")?
        .split('\0')
    {
        check(!path.is_empty(), "missing path")?;
        let p = path.to_ascii_lowercase();
        let mut known = false;
        for (tag, terms) in [
            (
                "assurance",
                &[
                    ".github/",
                    "ci/",
                    ".gatehouse/",
                    "xtask/",
                    "scripts/",
                    "tools/",
                    "ratchet",
                    "proof",
                ][..],
            ),
            (
                "cryptography",
                &[
                    "identity", "crypto", "cert", "spiffe", "tls", "sign", "trust",
                ][..],
            ),
            (
                "authority",
                &[
                    "capability",
                    "policy",
                    "sandbox",
                    "proxy",
                    "authority",
                    "portcullis",
                    "ifc",
                ][..],
            ),
            (
                "build",
                &[
                    "cargo.",
                    "build.rs",
                    "toolchain",
                    "lakefile",
                    "dockerfile",
                    "lock",
                ][..],
            ),
            (
                "review-policy",
                &["ci/owner-review/", ".github/workflows/owner-review.yml"][..],
            ),
        ] {
            if terms.iter().any(|t| p.contains(t)) {
                tags.insert(tag);
                known = true;
            }
        }
        if !known {
            tags.insert("unclassified");
        }
    }
    Ok(tags.into_iter().collect::<Vec<_>>().join(","))
}

fn pinned_key(tmp: &Scratch, base: &str) -> R<(String, String)> {
    let pem = output(
        "git",
        &[
            "--no-replace-objects",
            "show",
            &format!("{base}:{POLICY}/p256.pem"),
        ],
        &[],
    )?;
    parse_key(tmp, &pem)
}
fn parse_key(tmp: &Scratch, pem: &[u8]) -> R<(String, String)> {
    output("openssl", &["pkey", "-pubin", "-pubcheck", "-noout"], pem)?;
    let der = output("openssl", &["pkey", "-pubin", "-outform", "DER"], pem)?;
    check(
        der.len() == 91
            && hex(&der[..27]) == "3059301306072a8648ce3d020106082a8648ce3d03010703420004",
        "expected P-256 SPKI",
    )?;
    Ok((tmp.put("owner.der", &der)?, sha(&der)?))
}
fn verify(r: &Review, key: &str, pin: &str, receipt: &str, clock: u64, tmp: &Scratch) -> R<()> {
    let fields = receipt.split(' ').collect::<Vec<_>>();
    let [mark, t, sig] = fields.as_slice() else {
        return Err("malformed receipt".into());
    };
    check(*mark == MARK, "wrong receipt domain")?;
    let issued = number(t)?;
    check(
        issued <= clock && clock - issued < TTL,
        "stale or future approval",
    )?;
    check(
        (12..=96).contains(&sig.len())
            && sig
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)),
        "malformed signature",
    )?;
    let bytes = output("openssl", &["base64", "-d", "-A"], sig.as_bytes())?;
    check(
        output("openssl", &["base64", "-A"], &bytes)? == sig.as_bytes(),
        "noncanonical encoding",
    )?;
    let file = tmp.put("signature", &bytes)?;
    let out = output(
        "openssl",
        &[
            "dgst",
            "-sha256",
            "-keyform",
            "DER",
            "-verify",
            key,
            "-signature",
            &file,
        ],
        r.statement(pin, issued)?.as_bytes(),
    )?;
    check(out == b"Verified OK\n", "invalid signature")
}

fn api(endpoint: &str, filter: &str) -> R<String> {
    text(
        "gh",
        &["api", &format!("repos/{REPO}/{endpoint}"), "--jq", filter],
    )
}
fn live(pr: u64) -> R<(String, String)> {
    let head = api(
        &format!("pulls/{pr}"),
        r#"select(.state=="open" and .base.ref=="main" and .draft==false and .head.repo.full_name=="coproduct-opensource/nucleus")|.head.sha"#,
    )?;
    let base = api("git/ref/heads/main", ".object.sha")?;
    oid(&head)?;
    oid(&base)?;
    Ok((base, head))
}
fn current(r: &Review) -> R<()> {
    let (b, h) = live(r.pr)?;
    check(b == r.base && h == r.head, "PR or main changed")
}

// Pre-existing PRs may have no observer run, or one tied to a stale base.
// Dispatch the main workflow, never a revision selected by a PR.
fn refresh(r: &Review) -> R<()> {
    current(r)?;
    text(
        "gh",
        &[
            "workflow",
            "run",
            "owner-review.yml",
            "--repo",
            REPO,
            "--ref",
            "main",
            "-f",
            &format!("pr={}", r.pr),
            "-f",
            &format!("base={}", r.base),
            "-f",
            &format!("head={}", r.head),
        ],
    )?;
    println!(
        "Requested observation on main for PR {} at {}. This does not set a PR check.",
        r.pr, r.head
    );
    Ok(())
}

// Keep only the public receipt. Serialize local publication attempts for this PR.
struct Pending {
    path: PathBuf,
    _lock: fs::File,
}
impl Pending {
    fn open(home: &std::path::Path, pr: u64) -> R<Self> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let dir = home.join(".nucleus-owner-receipts");
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.to_string()),
        }
        let meta = dir.symlink_metadata().map_err(|e| e.to_string())?;
        check(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "need a private receipt directory",
        )?;
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("{pr}.lock")))
            .map_err(|e| e.to_string())?;
        lock.try_lock()
            .map_err(|_| "owner review already in progress or lock unavailable")?;
        Ok(Self {
            path: dir.join(pr.to_string()),
            _lock: lock,
        })
    }
    fn read(&self) -> R<Option<String>> {
        match fs::read_to_string(&self.path) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    fn save(&self, receipt: &str) -> R<()> {
        let next = self.path.with_extension("new");
        let mut f = fs::File::create(&next).map_err(|e| e.to_string())?;
        f.write_all(receipt.as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::rename(next, &self.path))
            .map_err(|e| e.to_string())
    }
    fn clear(&self) {
        if let Err(e) = fs::remove_file(&self.path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("Could not clear local receipt ({e})");
            }
        }
    }
}
fn sign(pr: u64, base: &str, head: &str, digest: &str, wrapped: Option<&str>) -> R<()> {
    oid(base)?;
    let source = output(
        "git",
        &[
            "--no-replace-objects",
            "show",
            &format!("{base}:{POLICY}/main.rs"),
        ],
        &[],
    )?;
    check(
        source == include_bytes!("main.rs"),
        "compile the reviewer from the exact trusted base",
    )?;
    let review = Review::build(pr, base, head)?;
    check(review.diff == digest, "review the exact patch digest first")?;
    current(&review)?;
    let tmp = Scratch::new()?;
    let (key, pin) = pinned_key(&tmp, base)?;
    let home = PathBuf::from(env::var_os("HOME").ok_or("HOME missing")?);
    check(home.is_absolute(), "need absolute home directory")?;
    let pending = Pending::open(&home, pr)?;
    if has_receipt(&review, &key, &pin, &tmp)? {
        pending.clear();
        return refresh(&review);
    }
    current(&review)?;
    let saved = pending.read()?;
    let receipt = if let Some(wrapped) = wrapped {
        if let Some(s) = saved.as_deref() {
            if verify(&review, &key, &pin, s, now(), &tmp).is_ok() {
                return Err("valid unpublished receipt exists, use resume".into());
            }
        }
        let issued = now();
        let msg = review.statement(&pin, issued)?;
        eprintln!("Signing this exact owner review for publication on GitHub\n{msg}");
        let file = tmp.put("request", msg.as_bytes())?;
        let helper = format!(
            "{}/bin/gate-approve-se",
            env::var("HOME").map_err(|_| "HOME missing")?
        );
        let sig = text(&helper, &["sign", wrapped, &file])?;
        let receipt = format!("{MARK} {issued} {sig}");
        verify(&review, &key, &pin, &receipt, now(), &tmp)?;
        pending.save(&receipt)?;
        receipt
    } else {
        saved.ok_or("no pending receipt for this PR")?
    };
    eprintln!("If publication is interrupted, use resume with the same PR, base, head and digest.");
    current(&review)?;
    verify(&review, &key, &pin, &receipt, now(), &tmp)?;
    let url = text(
        "gh",
        &[
            "api",
            "--method",
            "POST",
            &format!("repos/{REPO}/issues/{pr}/comments"),
            "-f",
            &format!("body={receipt}"),
            "--jq",
            ".html_url",
        ],
    )?;
    pending.clear();
    println!("Published owner evidence {url}. CI and independent reviews still apply.");
    if let Err(err) = refresh(&review) {
        eprintln!("Receipt already published. Refresh separately without signing again ({err}).");
    }
    Ok(())
}

fn inspect(pr: u64, base: &str, head: &str, candidate: &str, group: bool) -> R<()> {
    let review = Review::build(pr, base, head)?;
    review.candidate(candidate, group)?;
    check_receipts(&review)
}
fn check_receipts(review: &Review) -> R<()> {
    current(review)?;
    let tmp = Scratch::new()?;
    let (key, pin) = pinned_key(&tmp, &review.base)?;
    check(
        has_receipt(review, &key, &pin, &tmp)?,
        "no current matching owner receipt",
    )
}
fn has_receipt(review: &Review, key: &str, pin: &str, tmp: &Scratch) -> R<bool> {
    let pr = review.pr;
    let head = &review.head;
    // Match entire comment bodies. A comment is a transport, never a source of authority.
    let receipts = text(
        "gh",
        &[
            "api",
            "--paginate",
            &format!("repos/{REPO}/issues/{pr}/comments?per_page=100"),
            "--jq",
            r#".[]|.body|select(startswith("nucleus-owner-v1 ") and length<150 and (contains("\n")|not) and (contains("\r")|not))"#,
        ],
    )?;
    for receipt in receipts.lines().rev() {
        if verify(review, key, pin, receipt, now(), tmp).is_ok() {
            current(review)?;
            verify(review, key, pin, receipt, now(), tmp)?;
            println!(
                "Signature verified for PR {pr} at {head}, tree {}, effects {}. Evidence only.",
                review.tree, review.effects
            );
            return Ok(true);
        }
    }
    Ok(false)
}
fn run(args: &[String]) -> R<()> {
    let a = args.iter().map(String::as_str).collect::<Vec<_>>();
    match a.as_slice(){
 ["hosted"]=>hosted(),
 ["replay-event"]=>replay_event(),
 ["refresh",pr,base,head]=>{let r=Review::build(number(pr)?,base,head)?;check_receipts(&r)?; refresh(&r)}
 ["prepare",pr,base,head]=>{
 let r=Review::build(number(pr)?,base,head)?;
 println!("PR {pr} base {base} head {head}\ntree {}\neffects {}\npatch SHA-256 {}",r.tree,r.effects,r.diff);
 Ok(())
 }
 ["sign",pr,base,head,digest,wrapped]=>sign(number(pr)?,base,head,digest,Some(wrapped)),
 ["resume",pr,base,head,digest]=>sign(number(pr)?,base,head,digest,None),
 ["verify",kind,pr,base,head,candidate] if ["pr","group"].contains(kind)=>inspect(number(pr)?,base,head,candidate,*kind=="group"),
 _=>Err("expected prepare PR BASE HEAD | refresh PR BASE HEAD | sign PR BASE HEAD PATCH_SHA256 WRAPPED_KEY | resume PR BASE HEAD PATCH_SHA256 | verify pr|group PR BASE HEAD CANDIDATE".into())
 }
}
fn main() {
    if let Err(err) = run(&env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("Owner review failed: {err}");
        std::process::exit(1)
    }
}

fn group_number(reference: &str, base: &str) -> R<u64> {
    let s = reference
        .strip_prefix("refs/heads/gh-readonly-queue/main/pr-")
        .and_then(|s| s.strip_suffix(&format!("-{base}")))
        .ok_or("unsupported merge group")?;
    number(s)
}
// This runs on proposed code without credentials. It has no policy or signer.
fn replay_event() -> R<()> {
    let (pr, base, candidate, group) = event()?;
    check(
        git(&["rev-parse", "HEAD"])? == candidate,
        "unexpected checkout",
    )?;
    let head = if group {
        git(&[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "https://github.com/coproduct-opensource/nucleus.git",
            &format!("refs/pull/{pr}/head"),
        ])?;
        git(&["rev-parse", "FETCH_HEAD"])?
    } else {
        env::var("OWNER_HEAD").map_err(|_| "missing PR head")?
    };
    // Only this unsigned fixture may take a base from a candidate.
    let base = if group {
        base
    } else {
        let parent = git(&["rev-parse", &format!("{candidate}^1")])?;
        oid(&parent)?;
        if parent != base {
            println!("PR event base {base} differs from candidate parent {parent}. Replaying historical tree only.");
        }
        parent
    };
    let trial = Review::trial(pr, &base, &head)?;
    trial.candidate(&candidate, group)?;
    println!("Unsigned candidate matches PR {pr}, base {base}, head {head}, tree {}, patch SHA-256 {}. No approval.",trial.tree,trial.diff);
    Ok(())
}
fn event() -> R<(u64, String, String, bool)> {
    let var = |k: &str| env::var(k).map_err(|_| format!("missing {k}"));
    check(var("GITHUB_REPOSITORY")? == REPO, "wrong repository")?;
    let base = var("OWNER_BASE")?;
    let candidate = var("GITHUB_SHA")?;
    oid(&base)?;
    oid(&candidate)?;

    let group = match var("GITHUB_EVENT_NAME")?.as_str() {
        "pull_request" => false,
        "merge_group" => true,
        _ => return Err("unsupported event".into()),
    };
    let pr = if group {
        group_number(&var("GITHUB_REF")?, &base)?
    } else {
        check(var("GITHUB_BASE_REF")? == "main", "unexpected target")?;
        number(&var("OWNER_PR")?)?
    };
    Ok((pr, base, candidate, group))
}
fn dispatch(
    repository: &str,
    reference: &str,
    sha: &str,
    base: &str,
    pr: &str,
    head: &str,
) -> R<u64> {
    check(
        repository == REPO && reference == "refs/heads/main",
        "untrusted dispatch",
    )?;
    oid(base)?;
    oid(head)?;
    check(sha == base, "dispatch base changed")?;
    number(pr)
}

// The PR payload can describe the branch at PR creation. Never trust
// a candidate parent to select policy or sign for a stale checkout.
fn trusted_base<'a>(
    event_base: &str,
    checkout: &'a str,
    live_tip: &str,
    pull_request: bool,
) -> R<&'a str> {
    oid(event_base)?;
    oid(checkout)?;
    check(checkout == live_tip, "main changed during checkout")?;
    if event_base != checkout {
        check(pull_request, "group or dispatch base changed")?;
        println!("PR event base {event_base} differs from live main {checkout}. Requiring the current main parent and matching receipt.");
    }
    Ok(checkout)
}

fn hosted() -> R<()> {
    let dispatched = env::var("GITHUB_EVENT_NAME").as_deref() == Ok("workflow_dispatch");
    let (pr, base, candidate, group) = if dispatched {
        let var = |k| env::var(k).map_err(|_| format!("missing {k}"));
        let base = var("OWNER_BASE")?;
        let pr = dispatch(
            &var("GITHUB_REPOSITORY")?,
            &var("GITHUB_REF")?,
            &var("GITHUB_SHA")?,
            &base,
            &var("OWNER_PR")?,
            &var("OWNER_HEAD")?,
        )?;
        (pr, base, String::new(), false)
    } else {
        event()?
    };
    let checkout = git(&["rev-parse", "HEAD"])?;
    let (tip, head) = live(pr)?;
    let base = trusted_base(&base, &checkout, &tip, !dispatched && !group)?.to_owned();
    if !group {
        check(
            env::var("OWNER_HEAD").map_err(|_| "missing PR head")? == head,
            "head changed",
        )?;
    }
    if git(&["rev-parse", "--is-shallow-repository"])? == "true" {
        git(&[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--unshallow",
            "https://github.com/coproduct-opensource/nucleus.git",
            &base,
        ])?;
    }
    // Use the fixed public remote. Fetch objects only, never check out PR files.
    let head_ref = format!("refs/pull/{pr}/head");
    let mut fetch = vec![
        "fetch",
        "--no-tags",
        "--no-recurse-submodules",
        "https://github.com/coproduct-opensource/nucleus.git",
        &head_ref,
    ];
    if !dispatched {
        fetch.push(&candidate);
    }
    git(&fetch)?;
    check(
        git(&["rev-parse", "FETCH_HEAD"])? == head,
        "fetched head changed",
    )?;
    if dispatched {
        println!(
            "Trial on main only. GitHub's merge candidate still requires independent verification."
        );
        check_receipts(&Review::build(pr, &base, &head)?)
    } else {
        inspect(pr, &base, &head, &candidate, group)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_live_main_can_supply_policy_for_a_pr() {
        let old = "a".repeat(40);
        let tip = "b".repeat(40);
        assert_eq!(trusted_base(&old, &tip, &tip, true).unwrap(), tip);
        assert!(trusted_base(&old, &old, &tip, true).is_err());
        assert!(trusted_base(&old, &tip, &old, true).is_err());
        assert!(trusted_base(&old, &tip, &tip, false).is_err());
        assert_eq!(trusted_base(&tip, &tip, &tip, false).unwrap(), tip);
    }

    #[test]
    fn dispatch_is_pinned_to_trusted_main() {
        let b = "b".repeat(40);
        let h = "a".repeat(40);
        let main = "refs/heads/main";
        assert_eq!(dispatch(REPO, main, &b, &b, "3810", &h).unwrap(), 3810);
        assert!(dispatch("fork/nucleus", main, &b, &b, "3810", &h).is_err());
        assert!(dispatch(REPO, "refs/tags/main", &b, &b, "3810", &h).is_err());
        assert!(dispatch(REPO, main, &h, &b, "3810", &h).is_err());
        assert!(dispatch(REPO, main, &b, &b, "1/merge", &h).is_err());
        assert!(dispatch(REPO, main, &b, &b, "3810", "HEAD").is_err());
    }
    #[test]
    fn mixed_changes_and_malformed_paths() {
        assert_eq!(
            effects(b".github/workflows/owner-review.yml\0src/identity.rs\0notes.md\0").unwrap(),
            "assurance,cryptography,review-policy,unclassified"
        );
        for p in [b"" as &[u8], b"a", b"a\0\0", b"\xff\0"] {
            assert!(effects(p).is_err());
        }
    }
    #[test]
    fn receipt_scopes() {
        let tmp = Scratch::new().unwrap();
        let private = output(
            "openssl",
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ],
            &[],
        )
        .unwrap();
        let private = tmp.put("fixture.key", &private).unwrap();
        let pem = output("openssl", &["pkey", "-in", &private, "-pubout"], &[]).unwrap();
        let (key, pin) = parse_key(&tmp, &pem).unwrap();
        let mut r = Review {
            pr: 3810,
            base: "1".repeat(40),
            head: "2".repeat(40),
            tree: "3".repeat(40),
            diff: "4".repeat(64),
            policy: "5".repeat(40),
            effects: "assurance".into(),
        };
        let issue = |msg: &str| {
            let sig = output(
                "openssl",
                &["dgst", "-sha256", "-sign", &private],
                msg.as_bytes(),
            )
            .unwrap();
            format!(
                "{MARK} 100 {}",
                String::from_utf8(output("openssl", &["base64", "-A"], &sig).unwrap()).unwrap()
            )
        };
        let statement = r.statement(&pin, 100).unwrap();
        let proof = issue(&statement);
        let test = |r: &Review, receipt: &str, clock| verify(r, &key, &pin, receipt, clock, &tmp);
        let pending = Pending::open(&tmp.0, r.pr).unwrap();
        assert!(Pending::open(&tmp.0, r.pr).is_err());
        assert!(pending.read().unwrap().is_none());
        pending.save(&proof).unwrap();
        drop(pending);
        let retry = Pending::open(&tmp.0, r.pr).unwrap();
        let saved = retry.read().unwrap().unwrap();
        assert_eq!(saved, proof);
        test(&r, &saved, 100).unwrap();
        assert!(test(&r, &saved, 100 + TTL).is_err());
        assert!(Pending::open(&tmp.0, r.pr + 1)
            .unwrap()
            .read()
            .unwrap()
            .is_none());
        retry.clear();
        assert!(retry.read().unwrap().is_none());
        test(&r, &proof, 100).unwrap();
        test(&r, &proof, 100 + TTL - 1).unwrap();
        assert!(test(&r, &proof, 99).is_err());
        assert!(test(&r, &proof, 100 + TTL).is_err());
        assert!(test(&r, &proof.replace(" 100 ", " 101 "), 101).is_err());
        assert!(test(&r, &format!("{proof} extra"), 100).is_err());
        for (before, after) in [
            ("owner-review", "observation"),
            ("target=refs/heads/main", "target=refs/heads/test"),
            (REPO, "other/repo"),
            ("pr=3810", "pr=3811"),
            ("base=", "base=a"),
            ("head=", "head=a"),
            ("trialTree=", "trialTree=a"),
            ("patchSha256=", "patchSha256=a"),
            ("effects=", "effects=a"),
            ("policyTree=", "policyTree=a"),
            ("signerSpkiSha256=", "signerSpkiSha256=a"),
            ("expires=", "expires=1"),
        ] {
            assert!(statement.contains(before));
            assert!(
                test(&r, &issue(&statement.replace(before, after)), 100).is_err(),
                "{before}"
            );
        }
        let other = output(
            "openssl",
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ],
            &[],
        )
        .unwrap();
        let other = output("openssl", &["pkey", "-pubout"], &other).unwrap();
        let alternate = Scratch::new().unwrap();
        let (wrong, _) = parse_key(&alternate, &other).unwrap();
        assert!(verify(&r, &wrong, &pin, &proof, 100, &tmp).is_err());
        r.pr += 1;
        assert!(test(&r, &proof, 100).is_err());
    }

    #[test]
    fn queue_ref() {
        let base = "a".repeat(40);
        let name = format!("refs/heads/gh-readonly-queue/main/pr-3824-{base}");
        assert_eq!(group_number(&name, &base).unwrap(), 3824);
        assert!(group_number(&name, "def").is_err());
        assert!(group_number(&name.replace("3824", "3824-3825"), &base).is_err());
    }
    #[test]
    fn candidate_replay() {
        const FLAG: &str = "NUCLEUS_ISOLATED_OWNER_TEST";
        if env::var_os(FLAG).is_none() {
            let tmp = Scratch::new().unwrap();
            let result = Command::new(env::current_exe().unwrap())
                .current_dir(&tmp.0)
                .env(FLAG, "1")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .args(["--exact", "tests::candidate_replay"])
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
            return;
        }
        // Never write into an existing repository, even if the test flag was inherited.
        assert!(fs::read_dir(".").unwrap().next().is_none());
        git(&["init", "-q", "-b", "main"]).unwrap();
        git(&["config", "user.name", "Fixture"]).unwrap();
        git(&["config", "user.email", "fixture@example.invalid"]).unwrap();
        fs::create_dir_all(POLICY).unwrap();
        let private = output(
            "openssl",
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ],
            &[],
        )
        .unwrap();
        let pem = output("openssl", &["pkey", "-pubout"], &private).unwrap();
        fs::write("ci/owner-review/p256.pem", pem).unwrap();
        git(&["add", "ci"]).unwrap();
        git(&["commit", "-qm", "base"]).unwrap();
        let base = git(&["rev-parse", "HEAD"]).unwrap();
        fs::write("policy.rs", "change").unwrap();
        git(&["add", "policy.rs"]).unwrap();
        git(&["commit", "-qm", "head"]).unwrap();
        let head = git(&["rev-parse", "HEAD"]).unwrap();
        let r = Review::build(1, &base, &head).unwrap();
        let tmp = Scratch::new().unwrap();
        let private = tmp.put("fixture.key", &private).unwrap();
        let (key, pin) = pinned_key(&tmp, &base).unwrap();
        let msg = r.statement(&pin, 100).unwrap();
        let sig = output(
            "openssl",
            &["dgst", "-sha256", "-sign", &private],
            msg.as_bytes(),
        )
        .unwrap();
        let receipt = format!(
            "{MARK} 100 {}",
            String::from_utf8(output("openssl", &["base64", "-A"], &sig).unwrap()).unwrap()
        );
        let merge = git(&["commit-tree", &r.tree, "-p", &base, "-p", &head, "-m", "pr"]).unwrap();
        let squash = git(&["commit-tree", &r.tree, "-p", &base, "-m", "group"]).unwrap();
        for (id, group) in [(&merge, false), (&squash, true)] {
            r.candidate(id, group).unwrap();
            verify(&r, &key, &pin, &receipt, 101, &tmp).unwrap();
            assert!(r.candidate(id, !group).is_err());
        }
        let wrong = git(&[
            "commit-tree",
            "HEAD^{tree}",
            "-p",
            &head,
            "-m",
            "wrong parent",
        ])
        .unwrap();
        assert!(r.candidate(&wrong, true).is_err());
        let altered = git(&[
            "commit-tree",
            "HEAD~1^{tree}",
            "-p",
            &base,
            "-m",
            "wrong tree",
        ])
        .unwrap();
        assert!(r.candidate(&altered, true).is_err());
    }
}
