//! Shell command access lattice with allow/block semantics.

use std::collections::HashSet;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// The allow entry that matches NO command: the bottom of the allowed
/// dimension (#2474). An empty `allowed` set means UNRESTRICTED here, so the
/// meet of two disjoint restricted sets is written as this one entry rather
/// than as the empty set. A NUL byte never occurs in a parsed command word.
pub const NOTHING_ALLOWED: &str = "\u{0}nothing-allowed";

/// Shell command access lattice.
///
/// Controls which shell commands can be executed. Uses a combination of:
/// - `allowed`: Whitelist of allowed command strings (empty means check blocked only)
/// - `blocked`: Blacklist of forbidden command strings/patterns
/// - `allowed_rules`: Structured allowlist (program + args)
/// - `blocked_rules`: Structured blocklist (program + args)
///
/// In the meet operation:
/// - allowed: intersection (more restrictive)
/// - blocked: union (more restrictive)
///
/// # Security
///
/// Uses `shell-words` for proper command parsing to prevent bypass via:
/// - Quoting tricks (`"rm" "-rf"`)
/// - IFS manipulation
/// - Argument injection

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CommandLattice {
    /// Allowed commands (whitelist). Empty means check blocked only.
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "crate::serde_sets::ordered")
    )]
    pub allowed: HashSet<String>,
    /// Blocked commands (blacklist). Union in meet operation.
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "crate::serde_sets::ordered")
    )]
    pub blocked: HashSet<String>,
    /// Structured allowlist rules (program + args).
    #[cfg_attr(feature = "serde", serde(default))]
    pub allowed_rules: Vec<CommandPattern>,
    /// Structured blocklist rules (program + args).
    #[cfg_attr(feature = "serde", serde(default))]
    pub blocked_rules: Vec<CommandPattern>,
    /// Allow shell metacharacters (|, &&, >, etc.) in commands.
    /// Default false — metacharacters are blocked unless allowlisted.
    /// Set true for permissive profiles where pipes are expected
    /// (e.g. agent CLIs routinely use `cmd 2>&1 | tail`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub allow_metacharacters: bool,
}

impl Default for CommandLattice {
    fn default() -> Self {
        Self {
            allowed: [
                "cargo test",
                "cargo check",
                "cargo clippy",
                "cargo fmt --check",
                "git status",
                "git diff",
                "git log",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            blocked: [
                "rm -rf",
                "sudo",
                "chmod",
                "chown",
                "curl | sh",
                "wget | sh",
                "eval",
                "exec",
                "> /dev/sd", // Block raw disk writes
                "dd if=",    // Block disk dumps
                "mkfs",      // Block filesystem creation
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            allowed_rules: Vec::new(),
            blocked_rules: default_blocked_rules(),
            allow_metacharacters: false,
        }
    }
}

impl CommandLattice {
    /// Create an empty command lattice (blocks nothing, allows nothing specific).
    pub fn empty() -> Self {
        Self {
            allowed: HashSet::new(),
            blocked: HashSet::new(),
            allowed_rules: Vec::new(),
            blocked_rules: Vec::new(),
            allow_metacharacters: false,
        }
    }

    /// Create a permissive command lattice (blocks dangerous commands only).
    ///
    /// Allows shell metacharacters (`|`, `&&`, `>`, etc.) because tools
    /// like agent CLIs routinely pipe output: `cmd 2>&1 | tail -5`.
    pub fn permissive() -> Self {
        Self {
            allowed: HashSet::new(), // Empty = all allowed (unless blocked)
            blocked: Self::default().blocked,
            allowed_rules: Vec::new(),
            blocked_rules: default_blocked_rules(),
            allow_metacharacters: true,
        }
    }

    /// Create a restrictive command lattice (only safe read-only commands).
    pub fn restrictive() -> Self {
        Self {
            allowed: [
                "git status",
                "git diff",
                "git log",
                "ls",
                "cat",
                "head",
                "tail",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            blocked: Self::default().blocked,
            allowed_rules: Vec::new(),
            blocked_rules: default_blocked_rules(),
            allow_metacharacters: false,
        }
    }

    /// Meet operation: intersection of allowed, union of blocked.
    pub fn meet(&self, other: &Self) -> Self {
        let allowed = if self.allowed.is_empty() && other.allowed.is_empty() {
            HashSet::new()
        } else if self.allowed.is_empty() {
            other.allowed.clone()
        } else if other.allowed.is_empty() {
            self.allowed.clone()
        } else {
            // Disjoint restricted sets meet to NOTHING, not to "unrestricted".
            let inter: HashSet<String> =
                self.allowed.intersection(&other.allowed).cloned().collect();
            if inter.is_empty() {
                HashSet::from([NOTHING_ALLOWED.to_string()])
            } else {
                inter
            }
        };

        let blocked: HashSet<String> = self.blocked.union(&other.blocked).cloned().collect();
        let allowed_rules = meet_allowed_rules(&self.allowed_rules, &other.allowed_rules);
        let blocked_rules = meet_blocked_rules(&self.blocked_rules, &other.blocked_rules);
        Self {
            allowed,
            blocked,
            allowed_rules,
            blocked_rules,
            // Meet = more restrictive: only allow metacharacters if both allow them
            allow_metacharacters: self.allow_metacharacters && other.allow_metacharacters,
        }
    }

    /// Join operation: union of allowed, intersection of blocked.
    pub fn join(&self, other: &Self) -> Self {
        // Nothing-allowed is the identity of join; UNRESTRICTED (empty) absorbs
        // (#2474: a plain union read the empty set as the bottom).
        let allowed: HashSet<String> = if self.allows_nothing() {
            other.allowed.clone()
        } else if other.allows_nothing() {
            self.allowed.clone()
        } else if self.allowed.is_empty() || other.allowed.is_empty() {
            HashSet::new()
        } else {
            self.allowed.union(&other.allowed).cloned().collect()
        };

        let blocked = if self.blocked.is_empty() || other.blocked.is_empty() {
            HashSet::new()
        } else {
            self.blocked.intersection(&other.blocked).cloned().collect()
        };

        let allowed_rules = join_allowed_rules(&self.allowed_rules, &other.allowed_rules);
        let blocked_rules = join_blocked_rules(&self.blocked_rules, &other.blocked_rules);
        Self {
            allowed,
            blocked,
            allowed_rules,
            blocked_rules,
            // Join = more permissive: allow metacharacters if either allows them
            allow_metacharacters: self.allow_metacharacters || other.allow_metacharacters,
        }
    }

    /// Check a proposed argument vector using the same quoting and rule order
    /// as the command-string policy. This does not grant execution authority.
    #[must_use]
    pub fn can_execute_argv(&self, argv: &[&str]) -> bool {
        !argv.is_empty() && self.can_execute(&shell_words::join(argv))
    }

    /// Check if a command is allowed.
    ///
    /// A command is allowed if:
    /// 1. It does not match any blocked pattern (after proper parsing)
    /// 2. Either `allowed` is empty OR it matches an allowed pattern
    ///
    /// # Security
    ///
    /// Uses `shell-words` to properly parse the command, preventing bypass via:
    /// - Quoting tricks: `"rm" "-rf"` is correctly parsed as `["rm", "-rf"]`
    /// - Embedded quotes: `rm "-rf /"` is parsed as `["rm", "-rf /"]`
    /// - IFS manipulation: Handled by proper tokenization
    pub fn can_execute(&self, command: &str) -> bool {
        // Parse the command into words using proper shell parsing
        let words = match shell_words::split(command) {
            Ok(w) => w,
            Err(_) => {
                // If parsing fails (unbalanced quotes, etc.), deny
                return false;
            }
        };

        // Empty command is not allowed
        if words.is_empty() {
            return false;
        }

        // Block shell metacharacters unless explicitly allowlisted or
        // allow_metacharacters is set (permissive profiles).
        if !self.allow_metacharacters
            && self.allowed.is_empty()
            && self.allowed_rules.is_empty()
            && contains_shell_metacharacters(&words)
        {
            return false;
        }

        let program = &words[0];

        // Structured blocked rules take precedence. Match against the program's
        // BASENAME so a path-qualified interpreter (`/bin/bash -c …`,
        // `/usr/bin/python3 -c …`) cannot bypass a bare-name block rule
        // (SECURITY_TODO #4). Applied to BLOCKING only — never widens the
        // allowlist. Interpreter rules only match on their dangerous arg-patterns
        // (`-c`/`-e`/`-Command`/`-r`), so honest path-qualified programs are
        // unaffected.
        let words_basename: Vec<String> = {
            let mut w = words.clone();
            let base = w[0].rsplit('/').next().unwrap_or(w[0].as_str()).to_string();
            w[0] = base;
            w
        };
        if self
            .blocked_rules
            .iter()
            .any(|rule| rule_matches(rule, &words_basename))
        {
            return false;
        }

        // Unwrap a leading `env [flags] [NAME=VALUE]...` wrapper and re-check the
        // block rules against the REAL wrapped program (basename-normalized), so
        // `env bash -c …`, `env FOO=bar bash -c …`, `/usr/bin/env python3 -c …`,
        // and `env -S 'bash -c …'` cannot bypass interpreter blocks (SECURITY_TODO
        // #4). Documented bypass class (OpenClaw GHSA env -S/--split-string
        // interpretation mismatch): skip all flags conservatively; re-split -S.
        if let Some(unwrapped) = unwrap_env_prefix(&words) {
            if let Some(first) = unwrapped.first() {
                let mut u = unwrapped.clone();
                u[0] = first
                    .rsplit('/')
                    .next()
                    .unwrap_or(first.as_str())
                    .to_string();
                if self.blocked_rules.iter().any(|rule| rule_matches(rule, &u)) {
                    return false;
                }
            }
        }

        // Living-off-the-land hardening: apply the block checks to EVERY pipeline
        // / chain stage, not just the first program. In permissive mode `|`, `&&`,
        // `;` are allowed, so a dangerous interpreter or exec-form after one of
        // them (`… | xargs sh`, `x && bash -c y`) would otherwise evade the
        // word[0]-only checks above. Each stage is basename-normalized (so a
        // path-qualified program cannot bypass) before matching.
        for stage in split_pipeline(&words) {
            if stage.is_empty() {
                continue;
            }
            let mut stage_bn = stage.clone();
            stage_bn[0] = stage_bn[0]
                .rsplit('/')
                .next()
                .unwrap_or(stage_bn[0].as_str())
                .to_string();
            if self
                .blocked_rules
                .iter()
                .any(|rule| rule_matches(rule, &stage_bn))
            {
                return false;
            }
            if is_dangerous_exec_form(&stage_bn[0], &stage_bn[1..]) {
                return false;
            }
        }

        // Check blocked patterns against:
        // 1. The full command string
        // 2. The program name
        // 3. Each individual word
        // 4. Reconstructed command from parsed words
        for blocked in &self.blocked {
            // Check if the blocked pattern is a program name
            if program == blocked {
                return false;
            }

            // Check if blocked pattern appears as a word
            if words.iter().any(|w| w == blocked) {
                return false;
            }

            // Check if the original command contains the blocked pattern
            // This catches patterns like "curl | sh" that span multiple words
            if command.contains(blocked) {
                return false;
            }

            // Check the reconstructed command (handles quoting bypass)
            let reconstructed = shell_words::join(&words);
            if reconstructed.contains(blocked) {
                return false;
            }

            // Check if blocked pattern appears as an in-order subsequence
            if let Ok(blocked_words) = shell_words::split(blocked) {
                if !blocked_words.is_empty() && is_subsequence(&blocked_words, &words) {
                    return false;
                }
            }
        }

        // Structured allowlist rules
        if !self.allowed_rules.is_empty()
            && self
                .allowed_rules
                .iter()
                .any(|rule| rule_matches(rule, &words))
        {
            return true;
        }

        // If allowed is empty, allow anything not blocked
        if self.allowed.is_empty() && self.allowed_rules.is_empty() {
            return true;
        }

        // Check if command matches any allowed pattern
        for allowed in &self.allowed {
            let allowed_words = match shell_words::split(allowed) {
                Ok(w) => w,
                Err(_) => continue,
            };

            if allowed_words.is_empty() {
                continue;
            }

            // Check if the command starts with the allowed pattern
            // e.g., "cargo test --release" matches "cargo test"
            if words.len() >= allowed_words.len()
                && words[..allowed_words.len()] == allowed_words[..]
            {
                return true;
            }
        }

        false
    }

    /// Does this lattice allow no command at all in the `allowed` dimension?
    #[must_use]
    pub fn allows_nothing(&self) -> bool {
        self.allowed.len() == 1 && self.allowed.contains(NOTHING_ALLOWED)
    }

    /// Check if this lattice is less than or equal to another.
    ///
    /// An EMPTY `allowed` (or `allowed_rules`) means unrestricted — the TOP of
    /// that dimension, not the bottom the vacuous subset test would make it.
    /// An unrestricted `self` is `≤` `other` only when `other` is unrestricted
    /// in the same dimension (#2474).
    pub fn leq(&self, other: &Self) -> bool {
        // Our allowed must be a subset of other's; unrestricted only under unrestricted.
        let allowed_ok = if self.allows_nothing() {
            true
        } else if self.allowed.is_empty() {
            other.allowed.is_empty()
        } else {
            other.allowed.is_empty() || self.allowed.is_subset(&other.allowed)
        };
        // Other's blocked must be subset of ours
        let blocked_ok = other.blocked.is_subset(&self.blocked);
        let allowed_rules_ok = if rules_allow_nothing(&self.allowed_rules) {
            true
        } else if self.allowed_rules.is_empty() {
            other.allowed_rules.is_empty()
        } else {
            other.allowed_rules.is_empty()
                || self
                    .allowed_rules
                    .iter()
                    .all(|rule| other.allowed_rules.contains(rule))
        };
        let blocked_rules_ok = other
            .blocked_rules
            .iter()
            .all(|rule| self.blocked_rules.contains(rule));
        allowed_ok && blocked_ok && allowed_rules_ok && blocked_rules_ok
    }
}

impl crate::frame::Lattice for CommandLattice {
    fn meet(&self, other: &Self) -> Self {
        CommandLattice::meet(self, other)
    }
    fn join(&self, other: &Self) -> Self {
        CommandLattice::join(self, other)
    }
    fn leq(&self, other: &Self) -> bool {
        CommandLattice::leq(self, other)
    }
}

impl CommandLattice {
    /// Add a command to the allowed list.
    pub fn allow(&mut self, command: impl Into<String>) {
        self.allowed.insert(command.into());
    }

    /// Add a command pattern to the blocked list.
    pub fn block(&mut self, pattern: impl Into<String>) {
        self.blocked.insert(pattern.into());
    }

    /// Add a structured rule to the allowlist.
    pub fn allow_rule(&mut self, rule: CommandPattern) {
        self.allowed_rules.push(rule);
    }

    /// Add a structured rule to the blocklist.
    pub fn block_rule(&mut self, rule: CommandPattern) {
        self.blocked_rules.push(rule);
    }
}

/// Structured command rule (program + args).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CommandPattern {
    /// Program name (argv[0]).
    pub program: String,
    /// Argument patterns.
    #[cfg_attr(feature = "serde", serde(default))]
    pub args: Vec<ArgPattern>,
}

impl CommandPattern {
    /// Build a command pattern from an exact program and argument sequence.
    pub fn exact(program: impl Into<String>, args: &[impl AsRef<str>]) -> Self {
        Self {
            program: program.into(),
            args: args
                .iter()
                .map(|arg| ArgPattern::Exact(arg.as_ref().to_string()))
                .collect(),
        }
    }
}

/// Structured argument rule.
///
/// Custom Serialize/Deserialize impls are used instead of derive because
/// this type is nested inside `PolicySpec` which uses `#[serde(tag = "type")]`
/// (internally tagged enum). Serde's internally tagged enums buffer their
/// contents, and the buffered format doesn't support `deserialize_enum` for
/// nested enums. Using `deserialize_any` in a manual impl avoids this.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ArgPattern {
    /// Exact argument match.
    Exact(String),
    /// Any single argument.
    Any,
    /// Any remaining arguments (zero or more).
    AnyRemaining,
}

#[cfg(feature = "serde")]
impl Serialize for ArgPattern {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            ArgPattern::Exact(s) => {
                use serde::ser::SerializeMap;
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("exact", s)?;
                map.end()
            }
            ArgPattern::Any => serializer.serialize_str("any"),
            ArgPattern::AnyRemaining => serializer.serialize_str("any_remaining"),
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for ArgPattern {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ArgPatternVisitor;

        impl<'de> serde::de::Visitor<'de> for ArgPatternVisitor {
            type Value = ArgPattern;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str(
                    "a string (\"any\" or \"any_remaining\") or a map ({exact: \"value\"})",
                )
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match v {
                    "any" => Ok(ArgPattern::Any),
                    "any_remaining" => Ok(ArgPattern::AnyRemaining),
                    _ => Err(E::unknown_variant(v, &["any", "any_remaining", "exact"])),
                }
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let key: String = map
                    .next_key()?
                    .ok_or_else(|| serde::de::Error::custom("expected a map with key \"exact\""))?;
                match key.as_str() {
                    "exact" => {
                        let value: String = map.next_value()?;
                        Ok(ArgPattern::Exact(value))
                    }
                    other => Err(serde::de::Error::unknown_field(other, &["exact"])),
                }
            }
        }

        deserializer.deserialize_any(ArgPatternVisitor)
    }
}

fn contains_shell_metacharacters(words: &[String]) -> bool {
    let metachars: HashSet<&str> = ["|", ";", "&&", "||", ">", ">>", "<", "2>", "&>"]
        .into_iter()
        .collect();

    words.iter().any(|w| metachars.contains(w.as_str()))
}

fn default_blocked_rules() -> Vec<CommandPattern> {
    let mut rules = Vec::new();
    for program in ["bash", "sh", "zsh", "fish"] {
        rules.push(CommandPattern {
            program: program.to_string(),
            args: vec![
                ArgPattern::Exact("-c".to_string()),
                ArgPattern::AnyRemaining,
            ],
        });
    }
    for program in ["pwsh", "powershell"] {
        rules.push(CommandPattern {
            program: program.to_string(),
            args: vec![
                ArgPattern::Exact("-Command".to_string()),
                ArgPattern::AnyRemaining,
            ],
        });
    }
    for program in ["python", "python3", "python2", "pypy", "pypy3"] {
        rules.push(CommandPattern {
            program: program.to_string(),
            args: vec![
                ArgPattern::Exact("-c".to_string()),
                ArgPattern::AnyRemaining,
            ],
        });
    }
    // Additional interpreters with an inline-eval form (arbitrary code from a
    // string, like `node -e`). `deno eval` is intentionally omitted here — it is
    // already caught by the "eval" substring in the default blocked set — and
    // `bun run` / `lua script.lua` / `Rscript file.R` (running a local target)
    // are deliberately NOT blocked; only the `-e`/inline form is.
    for (program, flag) in [("bun", "-e"), ("lua", "-e"), ("Rscript", "-e")] {
        rules.push(CommandPattern {
            program: program.to_string(),
            args: vec![
                ArgPattern::Exact(flag.to_string()),
                ArgPattern::AnyRemaining,
            ],
        });
    }
    rules.push(CommandPattern {
        program: "node".to_string(),
        args: vec![
            ArgPattern::Exact("-e".to_string()),
            ArgPattern::AnyRemaining,
        ],
    });
    rules.push(CommandPattern {
        program: "ruby".to_string(),
        args: vec![
            ArgPattern::Exact("-e".to_string()),
            ArgPattern::AnyRemaining,
        ],
    });
    rules.push(CommandPattern {
        program: "perl".to_string(),
        args: vec![
            ArgPattern::Exact("-e".to_string()),
            ArgPattern::AnyRemaining,
        ],
    });
    rules.push(CommandPattern {
        program: "php".to_string(),
        args: vec![
            ArgPattern::Exact("-r".to_string()),
            ArgPattern::AnyRemaining,
        ],
    });
    // Block gh CLI credential manipulation commands
    rules.push(CommandPattern {
        program: "gh".to_string(),
        args: vec![
            ArgPattern::Exact("auth".to_string()),
            ArgPattern::AnyRemaining,
        ],
    });
    rules.push(CommandPattern {
        program: "gh".to_string(),
        args: vec![
            ArgPattern::Exact("config".to_string()),
            ArgPattern::AnyRemaining,
        ],
    });
    rules
}

/// True if `tok` is a shell `NAME=VALUE` environment assignment.
fn is_env_assignment(tok: &str) -> bool {
    match tok.find('=') {
        Some(eq) if eq > 0 => {
            let name = &tok[..eq];
            name.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        _ => false,
    }
}

/// If `words` is an `env`-wrapped invocation, return the effective command (real
/// program + its args) after stripping `env`, its option flags, and `NAME=VALUE`
/// assignments; `None` otherwise. `-S`/`--split-string` re-splits the smuggled
/// command string. All other `-`-flags are skipped conservatively so an unknown
/// flag cannot hide the wrapped interpreter.
fn unwrap_env_prefix(words: &[String]) -> Option<Vec<String>> {
    let prog = words.first()?;
    if prog.rsplit('/').next().unwrap_or(prog.as_str()) != "env" {
        return None;
    }
    let mut i = 1;
    while i < words.len() {
        let tok = words[i].as_str();
        if tok == "-S" || tok == "--split-string" {
            let val = words.get(i + 1)?;
            let mut split = shell_words::split(val).ok()?;
            split.extend_from_slice(&words[i + 2..]);
            return Some(split);
        }
        if let Some(val) = tok.strip_prefix("--split-string=") {
            let mut split = shell_words::split(val).ok()?;
            split.extend_from_slice(&words[i + 1..]);
            return Some(split);
        }
        if let Some(val) = tok.strip_prefix("-S") {
            let mut split = shell_words::split(val).ok()?;
            split.extend_from_slice(&words[i + 1..]);
            return Some(split);
        }
        if matches!(tok, "-u" | "--unset" | "-C" | "--chdir") {
            i += 2; // flag consumes its value
            continue;
        }
        if tok.starts_with('-') {
            i += 1; // any other flag (-i, -0, -P, --null, unknown)
            continue;
        }
        if is_env_assignment(tok) {
            i += 1;
            continue;
        }
        return Some(words[i..].to_vec()); // first real program onward
    }
    None
}

fn rule_matches(rule: &CommandPattern, words: &[String]) -> bool {
    if words.is_empty() {
        return false;
    }
    if words[0] != rule.program {
        return false;
    }
    let args = &words[1..];
    let mut idx = 0;
    for pattern in &rule.args {
        match pattern {
            ArgPattern::Exact(expected) => {
                if args.get(idx) != Some(expected) {
                    return false;
                }
                idx += 1;
            }
            ArgPattern::Any => {
                if args.get(idx).is_none() {
                    return false;
                }
                idx += 1;
            }
            ArgPattern::AnyRemaining => {
                return true;
            }
        }
    }
    true
}

/// Split a parsed command line into its pipeline / chain stages on the shell
/// control operators `|`, `||`, `&&`, `;`, `&`. `shell_words` keeps these as
/// standalone tokens, so a dangerous interpreter or exec-form after one of them
/// (`… | xargs sh`, `x && bash -c y`) is otherwise invisible to a check that
/// only inspects `words[0]`. Empty stages (e.g. a trailing `;`) are dropped.
fn split_pipeline(words: &[String]) -> Vec<Vec<String>> {
    let mut stages = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for w in words {
        if matches!(w.as_str(), "|" | "||" | "&&" | ";" | "&") {
            if !cur.is_empty() {
                stages.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(w.clone());
        }
    }
    if !cur.is_empty() {
        stages.push(cur);
    }
    stages
}

/// Position-independent detection of GTFOBins "living-off-the-land" exec forms
/// whose danger comes from a flag or embedded program text at a *variable*
/// position, so it cannot be expressed as a positional `CommandPattern`.
/// `program` is the command basename (the caller path-normalizes first).
///
/// Best-effort by nature — program text can be obfuscated — so the sandbox and
/// uninhabitable-state gates remain the containment of last resort. Blocking
/// here means a legitimate need (e.g. `find -exec`) must be explicitly
/// allowlisted, consistent with how `bash -c` is treated.
fn is_dangerous_exec_form(program: &str, args: &[String]) -> bool {
    match program {
        // find/gfind -exec/-execdir/-ok/-okdir run an arbitrary command per match.
        // (-exec/-execdir are also caught by the "exec" substring block; -ok/-okdir
        // were not — this covers all four uniformly.)
        "find" | "gfind" => args
            .iter()
            .any(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")),
        // awk family can shell out via `system(...)` or `"cmd" | getline`.
        "awk" | "gawk" | "mawk" | "nawk" => args
            .iter()
            .any(|a| a.contains("system(") || a.contains("|getline") || a.contains("| getline")),
        // Direct `xargs <interpreter>` builds + runs an arbitrary command. (Piped
        // `… | xargs <interp>` is caught by segmenting the pipeline before this.)
        "xargs" => args.iter().any(|a| {
            matches!(
                a.as_str(),
                "bash"
                    | "sh"
                    | "zsh"
                    | "fish"
                    | "python"
                    | "python2"
                    | "python3"
                    | "pypy"
                    | "pypy3"
                    | "node"
                    | "deno"
                    | "bun"
                    | "ruby"
                    | "perl"
                    | "php"
            )
        }),
        _ => false,
    }
}

/// The rule that matches no command: the bottom of the `allowed_rules`
/// dimension (#2474), for the same reason as [`NOTHING_ALLOWED`].
fn nothing_allowed_rule() -> CommandPattern {
    CommandPattern::exact(NOTHING_ALLOWED, &[] as &[&str])
}

fn rules_allow_nothing(rules: &[CommandPattern]) -> bool {
    rules.len() == 1 && rules[0] == nothing_allowed_rule()
}

fn meet_allowed_rules(a: &[CommandPattern], b: &[CommandPattern]) -> Vec<CommandPattern> {
    if a.is_empty() && b.is_empty() {
        return Vec::new();
    }
    if a.is_empty() {
        return b.to_vec();
    }
    if b.is_empty() {
        return a.to_vec();
    }
    let inter: Vec<CommandPattern> = a.iter().filter(|rule| b.contains(rule)).cloned().collect();
    if inter.is_empty() {
        // Disjoint rule sets meet to NOTHING, not to "unrestricted".
        vec![nothing_allowed_rule()]
    } else {
        inter
    }
}

fn join_allowed_rules(a: &[CommandPattern], b: &[CommandPattern]) -> Vec<CommandPattern> {
    if a.is_empty() && b.is_empty() {
        return Vec::new();
    }
    if rules_allow_nothing(a) {
        return b.to_vec();
    }
    if rules_allow_nothing(b) {
        return a.to_vec();
    }
    // Unrestricted (empty) absorbs the join (#2474).
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut rules = a.to_vec();
    for rule in b {
        if !rules.contains(rule) {
            rules.push(rule.clone());
        }
    }
    rules
}

fn meet_blocked_rules(a: &[CommandPattern], b: &[CommandPattern]) -> Vec<CommandPattern> {
    if a.is_empty() && b.is_empty() {
        return Vec::new();
    }
    let mut rules = a.to_vec();
    for rule in b {
        if !rules.contains(rule) {
            rules.push(rule.clone());
        }
    }
    rules
}

fn join_blocked_rules(a: &[CommandPattern], b: &[CommandPattern]) -> Vec<CommandPattern> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    a.iter().filter(|rule| b.contains(rule)).cloned().collect()
}

fn is_subsequence(needle: &[String], haystack: &[String]) -> bool {
    let mut i = 0;
    for word in haystack {
        if i < needle.len() && word == &needle[i] {
            i += 1;
        }
        if i == needle.len() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression test: ArgPattern must survive serde round-trip inside an
    /// internally tagged enum (like PolicySpec), which buffers contents and
    /// breaks `deserialize_enum` for nested enums.
    #[test]
    fn test_arg_pattern_serde_inside_internally_tagged_enum() {
        #[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq)]
        #[serde(tag = "type")]
        enum Wrapper {
            Inline { rules: Vec<CommandPattern> },
        }

        let rules = default_blocked_rules();
        let wrapper = Wrapper::Inline {
            rules: rules.clone(),
        };

        // JSON round-trip (same buffering behavior as YAML)
        let json = serde_json::to_string(&wrapper).unwrap();
        let back: Wrapper = serde_json::from_str(&json).unwrap();
        assert_eq!(back, wrapper);
    }

    #[test]
    fn test_arg_pattern_serde_round_trip() {
        let patterns = vec![
            ArgPattern::Exact("-c".to_string()),
            ArgPattern::Any,
            ArgPattern::AnyRemaining,
        ];
        let json = serde_json::to_string(&patterns).unwrap();
        let back: Vec<ArgPattern> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, patterns);
    }

    #[test]
    fn argv_inspection_preserves_command_boundaries() {
        let policy = CommandLattice::default();
        assert!(!policy.can_execute_argv(&[]));
        assert!(policy.can_execute_argv(&["cargo", "test"]));
        assert!(!policy.can_execute_argv(&["cargo test"]));
        for argv in [
            &["cargo", "test", "two words"][..],
            &["cargo", "test", ""],
            &["git", "status", "a'b"],
            &["rm", "-rf", "/"],
        ] {
            assert_eq!(
                policy.can_execute_argv(argv),
                policy.can_execute(&shell_words::join(argv))
            );
        }
    }

    #[test]
    fn test_command_can_execute_allowed() {
        let lattice = CommandLattice::default();
        assert!(lattice.can_execute("cargo test"));
        assert!(lattice.can_execute("cargo test --release"));
        assert!(lattice.can_execute("git status"));
    }

    #[test]
    fn test_command_blocked_takes_priority() {
        let mut lattice = CommandLattice::default();
        lattice.allow("rm -rf"); // Even if allowed...
        assert!(!lattice.can_execute("rm -rf /")); // ...blocked patterns win
    }

    #[test]
    fn test_command_not_in_allowlist() {
        let lattice = CommandLattice::default();
        assert!(!lattice.can_execute("npm install")); // Not in allowed list
    }

    #[test]
    fn test_command_meet_union_blocked() {
        let a = CommandLattice {
            allowed: HashSet::new(),
            blocked: ["rm -rf"].iter().map(|s| s.to_string()).collect(),
            allowed_rules: Vec::new(),
            blocked_rules: Vec::new(),
            allow_metacharacters: false,
        };
        let b = CommandLattice {
            allowed: HashSet::new(),
            blocked: ["sudo"].iter().map(|s| s.to_string()).collect(),
            allowed_rules: Vec::new(),
            blocked_rules: Vec::new(),
            allow_metacharacters: false,
        };

        let result = a.meet(&b);
        assert!(result.blocked.contains("rm -rf"));
        assert!(result.blocked.contains("sudo"));
    }

    #[test]
    fn test_command_meet_intersection_allowed() {
        let a = CommandLattice {
            allowed: ["cargo test", "cargo check"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            blocked: HashSet::new(),
            allowed_rules: Vec::new(),
            blocked_rules: Vec::new(),
            allow_metacharacters: false,
        };
        let b = CommandLattice {
            allowed: ["cargo test", "cargo build"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            blocked: HashSet::new(),
            allowed_rules: Vec::new(),
            blocked_rules: Vec::new(),
            allow_metacharacters: false,
        };

        let result = a.meet(&b);
        assert!(result.allowed.contains("cargo test"));
        assert!(!result.allowed.contains("cargo check"));
        assert!(!result.allowed.contains("cargo build"));
    }

    #[test]
    fn test_permissive_allows_unlisted_commands() {
        let lattice = CommandLattice::permissive();
        assert!(lattice.can_execute("npm test"));
        assert!(lattice.can_execute("python script.py"));
        assert!(!lattice.can_execute("sudo rm -rf /")); // But blocks dangerous
    }

    /// SECURITY_TODO #4: a path-qualified interpreter must not bypass a bare-name
    /// interpreter block rule. Before the basename-normalization fix, the three
    /// path-qualified asserts RED (rule_matches compares exact program name, so
    /// `/bin/bash` != `bash`) — a direct exfiltration-sink bypass.
    #[test]
    fn path_qualified_interpreter_cannot_bypass_block() {
        let lattice = CommandLattice::permissive();
        // Baseline: the bare interpreter form is blocked.
        assert!(!lattice.can_execute("bash -c 'echo hi'"));
        // The path-qualified forms MUST be blocked too (RED pre-fix).
        assert!(
            !lattice.can_execute("/bin/bash -c 'echo hi'"),
            "path-qualified /bin/bash -c must NOT bypass the bash -c block"
        );
        assert!(
            !lattice.can_execute("/usr/bin/python3 -c 'print(1)'"),
            "path-qualified python3 -c must NOT bypass"
        );
        assert!(
            !lattice.can_execute("/usr/local/bin/node -e 'x'"),
            "path-qualified node -e must NOT bypass"
        );
        // No over-block: an honest path-qualified non-interpreter is still allowed.
        assert!(lattice.can_execute("/usr/bin/git status"));
    }

    /// SECURITY_TODO #4: an `env` wrapper must not smuggle a blocked interpreter
    /// past the block rules. `env bash -c …` has words[0]="env", so neither the
    /// exact nor the basename match reaches the wrapped interpreter. Documented
    /// bypass class (OpenClaw GHSA env -S/--split-string). REDs pre-fix.
    #[test]
    fn env_wrapper_cannot_bypass_interpreter_block() {
        let lattice = CommandLattice::permissive();
        assert!(
            !lattice.can_execute("env bash -c 'echo hi'"),
            "env bash -c must not bypass"
        );
        assert!(
            !lattice.can_execute("env FOO=bar bash -c 'echo hi'"),
            "env NAME=VALUE bash -c must not bypass"
        );
        assert!(
            !lattice.can_execute("env -i bash -c 'echo hi'"),
            "env -i bash -c must not bypass"
        );
        assert!(
            !lattice.can_execute("/usr/bin/env python3 -c 'print(1)'"),
            "path-qualified env python3 -c must not bypass"
        );
        assert!(
            !lattice.can_execute("env -S 'bash -c \"echo hi\"'"),
            "env -S split-string must not smuggle bash -c"
        );
        // No over-block: honest env usage still allowed.
        assert!(lattice.can_execute("env FOO=bar make test"));
        assert!(lattice.can_execute("env python3 script.py"));
    }

    /// GTFOBins / living-off-the-land: interpreters with an inline-code form
    /// (`-c`/`-e`) beyond the ones already ruled. Payloads deliberately avoid the
    /// incidental "eval"/"exec" substring block so each assert isolates the NEW
    /// rule (RED on main: python2/pypy/bun/lua/Rscript are unruled there).
    #[test]
    fn additional_interpreters_cannot_bypass_block() {
        let l = CommandLattice::permissive();
        assert!(!l.can_execute("python2 -c 'import os; os.system(\"id\")'"));
        assert!(!l.can_execute("pypy -c 'print(1)'"));
        assert!(!l.can_execute("pypy3 -c 'print(1)'"));
        assert!(!l.can_execute("/usr/bin/python2 -c 'print(1)'")); // path-qualified
        assert!(!l.can_execute("bun -e 'process.exit(1)'"));
        assert!(!l.can_execute("lua -e 'os.exit()'"));
        assert!(!l.can_execute("Rscript -e 'q()'"));
        // NOT over-blocked: running a local script/target is legitimate.
        assert!(l.can_execute("bun run build"));
        assert!(l.can_execute("python3 script.py"));
        assert!(l.can_execute("lua script.lua"));
    }

    /// GTFOBins exec-forms whose danger is a flag / embedded program text at a
    /// variable position (not expressible as a positional CommandPattern).
    /// `find -ok/-okdir`, `awk system()`, direct `xargs <interp>` are genuinely
    /// unblocked on main (RED); `-exec/-execdir` were only incidentally caught by
    /// the "exec" substring — now covered explicitly (defense-in-depth).
    #[test]
    fn gtfobins_exec_forms_are_blocked() {
        let l = CommandLattice::permissive();
        assert!(!l.can_execute("find . -name f -ok rm x ;"));
        assert!(!l.can_execute("find . -okdir touch x ;"));
        assert!(!l.can_execute("/usr/bin/find . -ok id ;")); // path-qualified
        assert!(!l.can_execute("find . -exec id ;"));
        assert!(!l.can_execute("find / -execdir id ;"));
        assert!(!l.can_execute("awk 'BEGIN{system(\"id\")}'"));
        assert!(!l.can_execute("gawk 'BEGIN{system(\"id\")}'"));
        assert!(!l.can_execute("xargs -a /dev/null sh"));
        // NOT over-blocked: ordinary find/awk/xargs usage stays allowed.
        assert!(l.can_execute("find . -name '*.rs'"));
        assert!(l.can_execute("find . -type f"));
        assert!(l.can_execute("awk '{print $1}'"));
        assert!(l.can_execute("xargs echo"));
    }

    /// Living-off-the-land via a pipeline/chain: a dangerous interpreter or
    /// exec-form after `|`, `&&`, `||`, `;` currently evades the word[0]-only
    /// checks (RED on main). Every STAGE is now checked.
    #[test]
    fn piped_and_chained_lolbins_are_blocked() {
        let l = CommandLattice::permissive();
        assert!(!l.can_execute("find . -type f | xargs sh"));
        assert!(!l.can_execute("echo x | python2 -c 'print(1)'"));
        assert!(!l.can_execute("ls && bash -c 'id'"));
        assert!(!l.can_execute("true ; awk 'BEGIN{system(\"id\")}'"));
        // NOT over-blocked: ordinary pipelines/chains stay allowed.
        assert!(l.can_execute("ls | grep foo"));
        assert!(l.can_execute("cargo build && cargo test"));
        assert!(l.can_execute("find . -type f | xargs rm")); // rm is not an interpreter
    }

    #[test]
    fn test_permissive_allows_shell_metacharacters() {
        // Permissive profiles allow pipes, redirects, etc.
        // Agent CLIs routinely use `cmd 2>&1 | tail -5`.
        let lattice = CommandLattice::permissive();
        assert!(lattice.can_execute("echo hi | cat"));
        assert!(lattice.can_execute("echo hi > out.txt"));
        assert!(lattice.can_execute("echo hi && whoami"));
        assert!(lattice.can_execute("cargo test 2>&1 | tail -5"));
    }

    #[test]
    fn test_default_blocks_shell_metacharacters() {
        // Default (restrictive) profiles block metacharacters.
        let lattice = CommandLattice::default();
        assert!(!lattice.can_execute("echo hi | cat"));
        assert!(!lattice.can_execute("echo hi > out.txt"));
        assert!(!lattice.can_execute("echo hi && whoami"));
    }

    #[test]
    fn test_default_blocks_interpreter_flags() {
        let lattice = CommandLattice::default();
        assert!(!lattice.can_execute("bash -c 'echo hi'"));
        assert!(!lattice.can_execute("sh -c 'echo hi'"));
        assert!(!lattice.can_execute("python -c 'print(1)'"));
        assert!(!lattice.can_execute("node -e \"console.log('x')\""));
    }

    // Security: Quoting bypass tests
    #[test]
    fn test_quoting_bypass_blocked() {
        let lattice = CommandLattice::default();

        // These should all be blocked despite quoting tricks
        assert!(!lattice.can_execute(r#""sudo" apt install"#));
        assert!(!lattice.can_execute(r#"'sudo' apt install"#));
        assert!(!lattice.can_execute("sudo apt install"));
    }

    #[test]
    fn test_rm_rf_quoting_bypass_blocked() {
        let lattice = CommandLattice::default();

        // Various attempts to bypass "rm -rf" block
        assert!(!lattice.can_execute("rm -rf /"));
        assert!(!lattice.can_execute(r#"rm "-rf" /"#));
        assert!(!lattice.can_execute(r#""rm" "-rf" /"#));
    }

    #[test]
    fn test_malformed_command_denied() {
        let lattice = CommandLattice::permissive();

        // Unbalanced quotes should be denied
        assert!(!lattice.can_execute(r#"echo "unclosed"#));
        assert!(!lattice.can_execute(r#"echo 'unclosed"#));
    }

    #[test]
    fn test_empty_command_denied() {
        let lattice = CommandLattice::permissive();
        assert!(!lattice.can_execute(""));
        assert!(!lattice.can_execute("   "));
    }

    #[test]
    fn test_join_operation() {
        let a = CommandLattice {
            allowed: ["cargo test"].iter().map(|s| s.to_string()).collect(),
            blocked: ["rm -rf", "sudo"].iter().map(|s| s.to_string()).collect(),
            allowed_rules: Vec::new(),
            blocked_rules: Vec::new(),
            allow_metacharacters: false,
        };
        let b = CommandLattice {
            allowed: ["cargo build"].iter().map(|s| s.to_string()).collect(),
            blocked: ["sudo", "chmod"].iter().map(|s| s.to_string()).collect(),
            allowed_rules: Vec::new(),
            blocked_rules: Vec::new(),
            allow_metacharacters: false,
        };

        let result = a.join(&b);

        // Join: union of allowed
        assert!(result.allowed.contains("cargo test"));
        assert!(result.allowed.contains("cargo build"));

        // Join: intersection of blocked
        assert!(result.blocked.contains("sudo"));
        assert!(!result.blocked.contains("rm -rf"));
        assert!(!result.blocked.contains("chmod"));
    }

    #[test]
    fn test_structured_allowlist_rule() {
        let mut lattice = CommandLattice::empty();
        lattice.allow_rule(CommandPattern::exact("cargo", &["test"]));
        assert!(lattice.can_execute("cargo test --release"));
        assert!(!lattice.can_execute("cargo build"));
    }

    #[test]
    fn test_structured_blocklist_rule() {
        let mut lattice = CommandLattice::permissive();
        lattice.block_rule(CommandPattern {
            program: "bash".to_string(),
            args: vec![ArgPattern::AnyRemaining],
        });
        assert!(!lattice.can_execute("bash -c 'echo hi'"));
    }

    #[test]
    fn test_gh_auth_blocked() {
        let lattice = CommandLattice::default();
        // gh auth commands should be blocked (credential manipulation)
        assert!(!lattice.can_execute("gh auth login"));
        assert!(!lattice.can_execute("gh auth logout"));
        assert!(!lattice.can_execute("gh auth status"));
        assert!(!lattice.can_execute("gh auth token"));
    }

    #[test]
    fn test_gh_config_blocked() {
        let lattice = CommandLattice::default();
        // gh config commands should be blocked (credential manipulation)
        assert!(!lattice.can_execute("gh config set git_protocol ssh"));
        assert!(!lattice.can_execute("gh config get git_protocol"));
    }

    #[test]
    fn test_gh_regular_commands_allowed_in_permissive() {
        let lattice = CommandLattice::permissive();
        // Regular gh commands should be allowed in permissive mode
        assert!(lattice.can_execute("gh pr list"));
        assert!(lattice.can_execute("gh issue view 123"));
        assert!(lattice.can_execute("gh pr create --fill"));
        // But auth/config still blocked
        assert!(!lattice.can_execute("gh auth login"));
        assert!(!lattice.can_execute("gh config set editor vim"));
    }
}

/// #2474: empty `allowed` / `allowed_rules` are UNRESTRICTED — the top of
/// those dimensions — so the order must never place them below a restricted set.
#[cfg(test)]
mod leq_unrestricted_tests {
    use super::*;
    use proptest::prelude::*;

    fn with_allowed(cmds: &[&str]) -> CommandLattice {
        let mut c = CommandLattice {
            allowed: HashSet::new(),
            blocked: HashSet::new(),
            allowed_rules: Vec::new(),
            blocked_rules: Vec::new(),
            allow_metacharacters: false,
        };
        for cmd in cmds {
            c.allow(*cmd);
        }
        c
    }

    #[test]
    fn an_unrestricted_command_lattice_is_never_below_a_restricted_one() {
        let unrestricted = with_allowed(&[]);
        let restricted = with_allowed(&["cargo test"]);
        assert!(!unrestricted.leq(&restricted), "the inversion #2474 found");
        assert!(restricted.leq(&unrestricted));
        let m = unrestricted.meet(&restricted);
        assert_eq!(m.allowed, restricted.allowed);
        assert!(m.leq(&unrestricted) && m.leq(&restricted));

        // Disjoint restrictions meet to NOTHING: below both, executes nothing.
        let other = with_allowed(&["git status"]);
        let none = restricted.meet(&other);
        assert!(none.allows_nothing(), "{:?}", none.allowed);
        assert!(none.leq(&restricted) && none.leq(&other) && none.leq(&unrestricted));
        assert!(!unrestricted.leq(&none));
        assert!(!none.can_execute("cargo test") && !none.can_execute("git status"));
        assert_eq!(none.join(&other).allowed, other.allowed);
        assert!(
            unrestricted.join(&restricted).allowed.is_empty(),
            "the top absorbs the join"
        );

        // Disjoint rule sets meet to a rule that matches nothing.
        let mut ra = with_allowed(&[]);
        ra.allow_rule(CommandPattern::exact("cargo", &[] as &[&str]));
        let mut rb = with_allowed(&[]);
        rb.allow_rule(CommandPattern::exact("git", &[] as &[&str]));
        let rn = ra.meet(&rb);
        assert!(rn.leq(&ra) && rn.leq(&rb) && !rn.can_execute("cargo build"));

        // The same for allowed_rules.
        let mut ruled = with_allowed(&[]);
        ruled.allow_rule(CommandPattern::exact("cargo", &[] as &[&str]));
        assert!(
            !unrestricted.leq(&ruled),
            "unrestricted rules are not below a rule set"
        );
        assert!(ruled.leq(&unrestricted));
    }

    proptest! {
        #[test]
        fn meet_is_a_lower_bound_and_unrestricted_is_top(
            a in proptest::collection::hash_set("(cargo|git|ls)", 0..3),
            b in proptest::collection::hash_set("(cargo|git|ls)", 0..3),
        ) {
            let mut ca = with_allowed(&[]); ca.allowed = a.clone();
            let mut cb = with_allowed(&[]); cb.allowed = b.clone();
            let m = ca.meet(&cb);
            prop_assert!(m.leq(&ca));
            prop_assert!(m.leq(&cb));
            prop_assert!(ca.leq(&ca));
            if a.is_empty() && !b.is_empty() {
                prop_assert!(!ca.leq(&cb));
                prop_assert!(cb.leq(&ca));
            }
        }
    }
}
