//! Child-process environment construction for ACP harness children.
//!
//! Two scopes exist:
//!
//! * [`CredentialScope::Inherit`] — today's behaviour, unchanged. The child
//!   inherits the harness environment; per-persona defaults are injected only
//!   where the operator has not already set them (operator precedence).
//! * [`CredentialScope::None`] — the child environment is **cleared** and
//!   rebuilt from an explicit allowlist. Nothing reaches the child by
//!   inheritance.
//!
//! `None` exists so a harness can run an ACP child that must never hold this
//! agent's Nostr identity — the child translates prompts and never publishes;
//! `buzz-acp` itself keeps the key and does the signing.
//!
//! # This is a capability removal, not transparent hardening
//!
//! The `buzz` CLI takes its identity from `BUZZ_PRIVATE_KEY` in the
//! environment and requires it (`buzz-cli`: `#[arg(long, env =
//! "BUZZ_PRIVATE_KEY")]`). A child spawned under [`CredentialScope::None`]
//! therefore **cannot use the `buzz` CLI at all**. Any agent that shells
//! `buzz messages send` goes mute the moment it is switched to this scope.
//! It must stay opt-in per harness and must never become a default.
//!
//! Contrast `buzz-agent`'s `spawn_one()`, which clears the environment and then
//! deliberately *keeps* `BUZZ_PRIVATE_KEY`/`NOSTR_PRIVATE_KEY`/`BUZZ_AUTH_TAG`
//! ("kept for the buzz CLI"): same mechanism, opposite intent. Its
//! `PASSTHROUGH_ENV` is deliberately **not** reused here — reusing it would
//! hand the child exactly what this scope exists to remove.
//!
//! # Why the exclusions are an assertion, not a filter
//!
//! Credential names are checked against the *built* environment after
//! construction rather than filtered out during it. An allowlist edit that
//! accidentally admits a credential name then fails loudly at spawn instead of
//! leaking quietly. That property is what makes it safe to grow the allowlist.

/// How much of the harness environment an ACP child may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CredentialScope {
    /// Inherit the harness environment (historical behaviour).
    #[default]
    Inherit,
    /// Clear the environment and rebuild it from the allowlist.
    None,
}

/// Env var by which Desktop tells `buzz-acp` which scope a harness declared.
///
/// Reserved (a harness definition may not supply it) and never allowlisted, so
/// it is dropped from the child like any other unlisted name.
pub const CHILD_CREDENTIALS_ENV: &str = "BUZZ_ACP_CHILD_CREDENTIALS";

/// Wire value for the restricted scope.
pub const CHILD_CREDENTIALS_NONE: &str = "none";

/// Wire value for the historical inheriting scope, stated explicitly.
///
/// These two tokens are the entire vocabulary. A third spelling is a refusal,
/// not a fallback — see [`CredentialScope::from_declared`]. The Desktop side
/// keeps its own copy of both constants in
/// `desktop/src-tauri/src/managed_agents/custom_harnesses.rs`; Desktop does not
/// depend on this crate, so the two must be changed together.
pub const CHILD_CREDENTIALS_INHERIT: &str = "inherit";

/// The credential boundary refused to build a child environment.
///
/// Every variant means the same operational thing: **no child process**. The
/// scope exists to decide whether an ACP child may hold this agent's Nostr
/// identity, so a scope we cannot resolve is not a scope we may guess at.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    /// A scope was declared, and it is not one this build understands.
    #[error(
        "credential scope {declared} is not recognised (expected \"none\" or \"inherit\"); refusing to spawn"
    )]
    Unrecognised {
        /// The declared value, quoted and bounded for a log line.
        declared: String,
    },
    /// The scope variable holds bytes that are not valid UTF-8. Previously this
    /// fell through to `Inherit` along with every other read failure.
    #[error(
        "credential scope env var BUZZ_ACP_CHILD_CREDENTIALS is not valid UTF-8; refusing to spawn"
    )]
    NotUnicode,
    /// Construction under [`CredentialScope::None`] admitted a credential name.
    /// The allowlist and the exclusions disagree; the exclusions win.
    #[error(
        "credential_scope=none built an environment containing credential-shaped names: {names}"
    )]
    CredentialAdmitted {
        /// Offending variable names only — never their values.
        names: String,
    },
}

/// Render a declared scope for a diagnostic: quoted, length-bounded, and with
/// control characters replaced.
///
/// A scope token is operator-facing configuration rather than a secret, so it
/// is echoed to help diagnose the typo that caused the refusal. It still
/// arrives from a user-editable JSON file or an ambient environment variable,
/// so it is bounded and escaped rather than interpolated raw into a log line.
fn quote_declared(raw: &str) -> String {
    const MAX_CHARS: usize = 64;
    let mut rendered = String::with_capacity(MAX_CHARS + 16);
    rendered.push('"');
    for character in raw.chars().take(MAX_CHARS) {
        rendered.push(if character.is_control() {
            '\u{fffd}'
        } else {
            character
        });
    }
    rendered.push('"');
    if raw.chars().nth(MAX_CHARS).is_some() {
        rendered.push_str(" (truncated)");
    }
    rendered
}

impl CredentialScope {
    /// Resolve a declared credential scope. Four states, one of which refuses.
    ///
    /// 1. `None` — **absent**. Means [`CredentialScope::Inherit`]: a harness
    ///    definition written before this field existed, or a Desktop that never
    ///    sets the variable, keeps working unchanged.
    /// 2. `Some("inherit")` — [`CredentialScope::Inherit`], stated.
    /// 3. `Some("none")` — [`CredentialScope::None`]: `env_clear()`, rebuild
    ///    from the allowlist, then the credential assertion.
    /// 4. anything else, **including empty and whitespace-only** — `Err`, and
    ///    the caller must not spawn.
    ///
    /// Only *absence* is forgiving, and only because absence is the one state
    /// that carries no operator intent. An earlier revision treated every
    /// non-`none` value as inherit, which inverted the setting exactly where it
    /// mattered: `credential_scope: "nonee"` selected the *unprotected* branch,
    /// so the child received the signing key and auth tag, and the
    /// post-construction credential assertion never ran at all because the
    /// protected branch was never taken. A present-but-wrong value is now loud.
    ///
    /// Surrounding whitespace is trimmed and the token is compared
    /// case-insensitively, so `" None "` is a spelling of `none` rather than a
    /// fourth state. That leniency is deliberate and bounded: it applies to the
    /// two known tokens only and never manufactures a scope from an unknown one.
    pub fn from_declared(declared: Option<&str>) -> Result<Self, ScopeError> {
        let Some(raw) = declared else {
            return Ok(Self::Inherit);
        };
        let token = raw.trim();
        if token.eq_ignore_ascii_case(CHILD_CREDENTIALS_NONE) {
            Ok(Self::None)
        } else if token.eq_ignore_ascii_case(CHILD_CREDENTIALS_INHERIT) {
            Ok(Self::Inherit)
        } else {
            Err(ScopeError::Unrecognised {
                declared: quote_declared(raw),
            })
        }
    }

    /// Read the scope Desktop declared for this harness from the environment.
    ///
    /// Absent maps to state 1 and a non-UTF-8 value maps to state 4; both were
    /// previously swallowed by a catch-all arm that returned `Inherit`.
    pub fn from_process_env() -> Result<Self, ScopeError> {
        match std::env::var(CHILD_CREDENTIALS_ENV) {
            Ok(declared) => Self::from_declared(Some(&declared)),
            Err(std::env::VarError::NotPresent) => Ok(Self::Inherit),
            Err(std::env::VarError::NotUnicode(_)) => Err(ScopeError::NotUnicode),
        }
    }
}

/// Egress correctness. Both cases are required and are not redundant: libcurl
/// deliberately ignores uppercase `HTTP_PROXY` (CGI ambiguity) while most Go
/// and Python tooling reads the uppercase spellings, so keeping one form
/// silently breaks half the toolchain. Dropping them does not degrade a proxied
/// host, it blinds it — the child connects directly, the egress firewall
/// resets, and the transcript is indistinguishable from "no network". The TLS
/// trust pair is the same failure class when a proxy terminates TLS.
const ALLOW_EGRESS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// Non-secret Buzz markers. `BUZZ_MANAGED_AGENT` and its start nonce are the
/// Desktop ownership/reaping markers; the display name is used for attribution.
///
/// `BUZZ_RELAY_URL` is deliberately absent: a scope-`None` child holds no key
/// and never reaches the relay, so it has no use for the URL.
const ALLOW_BUZZ_MARKERS: &[&str] = &[
    "BUZZ_MANAGED_AGENT",
    "BUZZ_MANAGED_AGENT_START_NONCE",
    "BUZZ_ACP_DISPLAY_NAME",
];

#[cfg(windows)]
const ALLOW_PLATFORM: &[&str] = &[
    // Win32/winsock initialisation; sockets fail without it.
    "SystemRoot",
    // Legacy alias some tooling reads instead of SystemRoot.
    "windir",
    // Absolute-path construction.
    "SystemDrive",
    // cmd.exe location, for any child that shells out.
    "ComSpec",
    // Executable resolution.
    "PATH",
    // Executable-extension resolution; bare-name exec fails without it.
    "PATHEXT",
    // std::env::temp_dir(). Without TEMP/TMP/USERPROFILE it resolves to
    // C:\Windows, which child processes cannot write to (PermissionDenied).
    "TEMP",
    "TMP",
    "USERPROFILE",
    // Child-tool config (git and friends).
    "APPDATA",
    // Per-user state directory.
    "LOCALAPPDATA",
];

#[cfg(unix)]
const ALLOW_PLATFORM: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    // Encoding: a wrong or missing locale corrupts non-ASCII I/O.
    "LANG",
    "LC_ALL",
    // Tools that probe terminal capability misbehave when this is unset.
    "TERM",
    // Config discovery when the operator has relocated it.
    "XDG_CONFIG_HOME",
];

/// Shell resolution and git transport. Opt-in per harness: `buzz-agent` needs
/// these because its child shells out and does git over SSH. An ACP translator
/// that does neither should not receive them.
#[cfg(windows)]
const ALLOW_SHELL_OPTIONAL: &[&str] = &[
    "BUZZ_SHELL",
    "GIT_BASH",
    "ProgramFiles",
    "ProgramFiles(x86)",
];
#[cfg(unix)]
const ALLOW_SHELL_OPTIONAL: &[&str] = &[
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GIT_ASKPASS",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_GLOBAL",
];

/// Names that must never appear in a scope-`None` child, whatever the
/// allowlist says.
const DENY_EXACT: &[&str] = &[
    "BUZZ_PRIVATE_KEY",
    "NOSTR_PRIVATE_KEY",
    "BUZZ_ACP_PRIVATE_KEY",
    "BUZZ_AUTH_TAG",
    "BUZZ_API_TOKEN",
    "BUZZ_ACP_API_TOKEN",
];

/// Credential-shaped fragments, matched between `_` boundaries or at either
/// end of the name. Catches `API_KEY`, `AWS_SECRET_ACCESS_KEY`, `MY_TOKEN`,
/// `NSEC`, and friends without matching innocent names like `TOKENIZER_PATH`.
const DENY_FRAGMENTS: &[&str] = &[
    "NSEC",
    "PRIVATE_KEY",
    "AUTH_TAG",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "PASSWORD",
    "COOKIE",
    "CREDENTIALS",
];

/// Environment-variable name comparison.
///
/// Windows environment-variable names are case-insensitive; POSIX names are
/// case-sensitive. Getting this wrong is wrong in *both* directions on Windows:
/// a case-sensitive allowlist misses an operator block spelling `Path`, leaving
/// the child with no `PATH` at all; and a case-sensitive denylist misses
/// `Buzz_Private_Key`, which Windows still resolves for the child.
///
/// Mirrors `is_reserved_env_key` on the Desktop side, which already compares
/// with `eq_ignore_ascii_case`.
/// The platform rule, as data, so both branches are testable on either host.
///
/// `cfg!(windows)` alone would make the Windows branch dead code on Linux/macOS
/// — and Windows is where Desktop actually runs, so that is the branch most
/// worth testing. Keeping the rule as a parameter lets one suite exercise both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameCasing {
    /// Windows: environment-variable names are case-insensitive.
    Insensitive,
    /// POSIX: environment-variable names are case-sensitive.
    Sensitive,
}

/// The casing rule for the host this binary was built for.
pub const fn host_casing() -> NameCasing {
    if cfg!(windows) {
        NameCasing::Insensitive
    } else {
        NameCasing::Sensitive
    }
}

#[inline]
fn name_eq_with(casing: NameCasing, a: &str, b: &str) -> bool {
    match casing {
        NameCasing::Insensitive => a.eq_ignore_ascii_case(b),
        NameCasing::Sensitive => a == b,
    }
}

#[inline]
fn name_eq(a: &str, b: &str) -> bool {
    name_eq_with(host_casing(), a, b)
}

fn list_contains_with(casing: NameCasing, list: &[&str], name: &str) -> bool {
    list.iter()
        .any(|candidate| name_eq_with(casing, candidate, name))
}

fn list_contains(list: &[&str], name: &str) -> bool {
    list_contains_with(host_casing(), list, name)
}

/// True when `name` is a credential this scope must never pass through.
///
/// Fragment matching is always case-insensitive: the fragments describe a
/// *shape*, and a POSIX process can still export `my_secret_value`.
pub fn is_credential_name(name: &str) -> bool {
    if DENY_EXACT
        .iter()
        .any(|denied| denied.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let upper = name.to_ascii_uppercase();
    DENY_FRAGMENTS.iter().any(|fragment| {
        upper.split('_').any(|segment| segment == *fragment)
            || upper.match_indices(fragment).any(|(at, _)| {
                boundary_before(&upper, at) && boundary_after(&upper, at + fragment.len())
            })
    })
}

fn boundary_before(name: &str, at: usize) -> bool {
    at == 0 || name.as_bytes()[at - 1] == b'_'
}

fn boundary_after(name: &str, end: usize) -> bool {
    end == name.len() || name.as_bytes()[end] == b'_'
}

/// True when `name` may be passed to a scope-`None` child.
pub fn is_allowlisted(name: &str, allow_shell: bool) -> bool {
    list_contains(ALLOW_PLATFORM, name)
        || list_contains(ALLOW_EGRESS, name)
        || list_contains(ALLOW_BUZZ_MARKERS, name)
        || (allow_shell && list_contains(ALLOW_SHELL_OPTIONAL, name))
}

/// Build the complete environment for a scope-`None` child.
///
/// Precedence is unchanged from the inheriting path — **operator wins**:
/// parent environment, then persona `extra_env`, then per-runtime defaults.
/// The difference is only that the winner is resolved explicitly and written
/// with `Command::env`; nothing is delivered by inheritance, because there is
/// no inheritance left after `env_clear()`.
///
/// The allowlist is applied to *every* source. A harness definition's `env` is
/// user-editable JSON, so it must not be able to introduce an unlisted name any
/// more than the ambient environment can.
pub fn build_scoped_env(
    extra_env: &[(String, String)],
    runtime_defaults: &[(&str, &str)],
    allow_shell: bool,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |name: &str, value: String| {
        if !is_allowlisted(name, allow_shell) {
            return;
        }
        if out.iter().any(|(existing, _)| name_eq(existing, name)) {
            return; // first writer wins; sources are visited in precedence order
        }
        out.push((name.to_string(), value));
    };

    // 1. Operator/parent environment wins.
    for (name, value) in std::env::vars() {
        push(&name, value);
    }
    // 2. Persona / harness definition values.
    for (name, value) in extra_env {
        push(name, value.clone());
    }
    // 3. Per-runtime defaults.
    for (name, value) in runtime_defaults {
        push(name, (*value).to_string());
    }
    out
}

/// Fail closed if construction admitted a credential name.
///
/// Runs over the built environment so that a future allowlist edit which
/// accidentally admits one is a loud spawn failure, not a silent leak.
pub fn assert_no_credentials(env: &[(String, String)]) -> Result<(), ScopeError> {
    let offenders: Vec<&str> = env
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| is_credential_name(name))
        .collect();
    if offenders.is_empty() {
        Ok(())
    } else {
        // Names only — never values.
        Err(ScopeError::CredentialAdmitted {
            names: offenders.join(", "),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_defaults_to_inherit_unless_explicitly_none() {
        assert_eq!(CredentialScope::default(), CredentialScope::Inherit);
    }

    // ── Four-state credential-scope contract ────────────────────────────────
    //
    // One oracle per state, then the negative control. The states are only
    // meaningfully distinct if a wrong value can neither become `none` nor
    // become `inherit`, so both halves of state 4 are asserted.

    /// State 1: absent means inherit. Old harness definitions, and any Desktop
    /// that never sets the variable, keep working.
    #[test]
    fn state_1_absent_scope_inherits() {
        assert_eq!(
            CredentialScope::from_declared(None),
            Ok(CredentialScope::Inherit)
        );
    }

    /// State 2: an explicit `inherit` means inherit.
    #[test]
    fn state_2_explicit_inherit_inherits() {
        for declared in ["inherit", "INHERIT", "Inherit", "  inherit  "] {
            assert_eq!(
                CredentialScope::from_declared(Some(declared)),
                Ok(CredentialScope::Inherit),
                "{declared:?} should be a spelling of inherit",
            );
        }
    }

    /// State 3: an explicit `none` selects the cleared-and-rebuilt environment.
    #[test]
    fn state_3_explicit_none_restricts() {
        for declared in ["none", "NONE", "None", "  none  "] {
            assert_eq!(
                CredentialScope::from_declared(Some(declared)),
                Ok(CredentialScope::None),
                "{declared:?} should be a spelling of none",
            );
        }
    }

    /// State 4: a declared-but-unrecognised value is refused. Empty and
    /// whitespace-only are declared values, not absence — the distinction only
    /// survives because the declaration is an `Option`.
    #[test]
    fn state_4_unrecognised_scope_is_refused() {
        for declared in [
            "nonee",
            "non",
            "",
            "   ",
            "None ; inherit",
            "0",
            "false",
            "null",
        ] {
            assert!(
                matches!(
                    CredentialScope::from_declared(Some(declared)),
                    Err(ScopeError::Unrecognised { .. })
                ),
                "{declared:?} should be refused, not resolved",
            );
        }
    }

    /// Negative control for Codex blocker 1: `nonee` must not fall through to
    /// inheritance. Before the four-state contract this returned `Inherit`, so
    /// a harness that asked for a credential-free child got one holding the
    /// signing key, and the post-construction assertion never ran because the
    /// protected branch was never selected.
    ///
    /// Asserted as "not any resolved scope" rather than "not `Inherit`": a
    /// future third scope must not silently become the landing spot for typos.
    #[test]
    fn negative_control_misspelled_none_resolves_to_no_scope_at_all() {
        let resolved = CredentialScope::from_declared(Some("nonee"));
        assert!(
            resolved.is_err(),
            "a misspelled scope must not resolve to any scope"
        );
        assert_ne!(resolved, Ok(CredentialScope::Inherit));
        assert_ne!(resolved, Ok(CredentialScope::None));
    }

    /// The refusal names the offending value so an operator can find the typo,
    /// and bounds it so a hostile environment cannot flood a log line.
    #[test]
    fn refusal_quotes_and_bounds_the_declared_value() {
        let Err(ScopeError::Unrecognised { declared }) =
            CredentialScope::from_declared(Some("nonee"))
        else {
            panic!("expected a refusal");
        };
        assert!(
            declared.contains("nonee"),
            "operator needs to see the typo: {declared}"
        );

        let long = "x".repeat(500);
        let Err(ScopeError::Unrecognised { declared }) =
            CredentialScope::from_declared(Some(&long))
        else {
            panic!("expected a refusal");
        };
        assert!(
            declared.chars().count() < 120,
            "unbounded echo: {} chars",
            declared.chars().count()
        );
        assert!(declared.ends_with("(truncated)"));

        // Control characters cannot break the log line they are written to.
        let Err(ScopeError::Unrecognised { declared }) =
            CredentialScope::from_declared(Some("no\nne"))
        else {
            panic!("expected a refusal");
        };
        assert!(
            !declared.contains('\n'),
            "control character survived: {declared:?}"
        );
    }

    /// The two wire tokens are the whole vocabulary, and Desktop hard-codes the
    /// same two strings. A rename on one side without the other silently
    /// refuses every spawn, so pin the spellings.
    #[test]
    fn wire_tokens_are_the_documented_spellings() {
        assert_eq!(CHILD_CREDENTIALS_NONE, "none");
        assert_eq!(CHILD_CREDENTIALS_INHERIT, "inherit");
        assert_eq!(CHILD_CREDENTIALS_ENV, "BUZZ_ACP_CHILD_CREDENTIALS");
    }

    #[test]
    fn credential_names_are_detected_including_case_variants() {
        for name in [
            "BUZZ_PRIVATE_KEY",
            "buzz_private_key",
            "Buzz_Private_Key",
            "NOSTR_PRIVATE_KEY",
            "BUZZ_AUTH_TAG",
            "API_KEY",
            "api_key",
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "PASSWORD",
            "COOKIE",
            "CREDENTIALS",
            "NSEC",
            "Nsec",
            "MY_TOKEN",
            "BUZZ_ACP_API_TOKEN",
        ] {
            assert!(
                is_credential_name(name),
                "{name} must be treated as a credential"
            );
        }
    }

    #[test]
    fn innocent_names_are_not_credentials() {
        // Guards the fragment matcher against over-matching: a substring that
        // is not delimited by `_` boundaries must not trip the check.
        for name in [
            "PATH",
            "TOKENIZER_PATH",
            "SECRETARY_MODE",
            "HOME",
            "BUZZ_MANAGED_AGENT",
            "BUZZ_ACP_DISPLAY_NAME",
        ] {
            assert!(
                !is_credential_name(name),
                "{name} must not be treated as a credential"
            );
        }
    }

    #[test]
    fn buzz_relay_url_is_not_allowlisted() {
        // A keyless child never reaches the relay; least privilege.
        assert!(!is_allowlisted("BUZZ_RELAY_URL", true));
    }

    #[test]
    fn shell_resolution_names_require_opt_in() {
        let name = ALLOW_SHELL_OPTIONAL[0];
        assert!(
            !is_allowlisted(name, false),
            "{name} must be off by default"
        );
        assert!(
            is_allowlisted(name, true),
            "{name} must be available on opt-in"
        );
    }

    #[test]
    fn scope_carrier_env_never_reaches_the_child() {
        assert!(!is_allowlisted(CHILD_CREDENTIALS_ENV, true));
    }

    #[cfg(windows)]
    #[test]
    fn windows_allowlist_matching_is_case_insensitive() {
        // Oracle (h), allowlist direction: an operator block spelling `Path`
        // must still reach the child. A case-sensitive match would leave the
        // child with no PATH at all.
        assert!(is_allowlisted("Path", false));
        assert!(is_allowlisted("systemroot", false));
    }

    #[cfg(unix)]
    #[test]
    fn unix_allowlist_matching_is_case_sensitive() {
        assert!(is_allowlisted("PATH", false));
        assert!(!is_allowlisted("Path", false));
    }

    #[test]
    fn assertion_rejects_a_credential_that_slipped_through() {
        let built = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("BUZZ_PRIVATE_KEY".to_string(), "nsec1example".to_string()),
        ];
        let Err(error) = assert_no_credentials(&built) else {
            panic!("a credential in the built environment must fail the assertion");
        };
        assert!(matches!(error, ScopeError::CredentialAdmitted { .. }));
        // Assert on the rendered message: that is what reaches the operator.
        let rendered = error.to_string();
        assert!(
            rendered.contains("BUZZ_PRIVATE_KEY"),
            "error must name the offender: {rendered}"
        );
        assert!(
            !rendered.contains("nsec1example"),
            "error must never carry the value: {rendered}"
        );
    }

    #[test]
    fn assertion_passes_a_clean_environment() {
        let built = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            (
                "BUZZ_MANAGED_AGENT".to_string(),
                "xyz.block.buzz.app".to_string(),
            ),
        ];
        assert!(assert_no_credentials(&built).is_ok());
    }

    #[test]
    fn unlisted_names_are_dropped_from_every_source() {
        let extra = vec![
            ("FOO_UNLISTED".to_string(), "persona".to_string()),
            (
                "BUZZ_ACP_DISPLAY_NAME".to_string(),
                "persona-name".to_string(),
            ),
        ];
        let built = build_scoped_env(&extra, &[("BAR_UNLISTED", "default")], false);
        let names: Vec<&str> = built.iter().map(|(n, _)| n.as_str()).collect();
        assert!(
            !names.contains(&"FOO_UNLISTED"),
            "harness env must not add unlisted names"
        );
        assert!(
            !names.contains(&"BAR_UNLISTED"),
            "runtime defaults must not add unlisted names"
        );
        assert!(names.contains(&"BUZZ_ACP_DISPLAY_NAME"));
    }

    #[test]
    fn persona_value_is_used_when_the_parent_does_not_set_the_name() {
        // Oracle (f), second half. BUZZ_ACP_DISPLAY_NAME is allowlisted and
        // (in the test process) not set in the parent.
        assert!(
            std::env::var("BUZZ_ACP_DISPLAY_NAME").is_err(),
            "test precondition: the name must be unset in this process"
        );
        let extra = vec![(
            "BUZZ_ACP_DISPLAY_NAME".to_string(),
            "from-persona".to_string(),
        )];
        let built = build_scoped_env(&extra, &[], false);
        let got = built
            .iter()
            .find(|(n, _)| n == "BUZZ_ACP_DISPLAY_NAME")
            .map(|(_, v)| v.as_str());
        assert_eq!(got, Some("from-persona"));
    }

    #[test]
    fn a_credential_in_the_parent_never_survives_construction() {
        // The parent of this test process may legitimately carry the agent
        // key; the built environment must not.
        let built = build_scoped_env(&[], &[], true);
        assert!(assert_no_credentials(&built).is_ok());
        let names: Vec<&str> = built.iter().map(|(n, _)| n.as_str()).collect();
        assert!(!names.contains(&"BUZZ_PRIVATE_KEY"));
        assert!(!names.contains(&"BUZZ_AUTH_TAG"));
    }
}
