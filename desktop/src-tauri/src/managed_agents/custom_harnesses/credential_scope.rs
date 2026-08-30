//! The `credentialScope` contract on the Desktop side.
//!
//! Four states, two of which reject the harness definition outright; see
//! [`HarnessDefinition::credential_scope`] for the field-level rules and
//! [`resolve_credential_scope`] for the resolution. The counterpart lives in
//! `crates/buzz-acp/src/child_env.rs`; Desktop does not link that crate, so
//! the token spellings below and the ones there must be changed together.
//! The env var is the only contract between them.

use serde::{Deserialize, Serialize};

use super::HarnessDefinition;

/// A `credentialScope` value as the JSON actually carried it.
///
/// Three JSON shapes must stay distinguishable — key omitted, key present with
/// `null`, key present with a string — because the first inherits credentials
/// and the other two must refuse the spawn. `Option<String>` cannot express
/// that: serde maps both an absent field (via `#[serde(default)]`) and an
/// explicit `null` to `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum DeclaredCredentialScope {
    /// The key was not present in the JSON object at all.
    #[default]
    Absent,
    /// The key was present, carrying an explicit JSON `null`.
    Null,
    /// The key was present, carrying a JSON string (possibly empty).
    Value(String),
}

impl DeclaredCredentialScope {
    /// True only for the omitted-key shape — the one state that inherits.
    pub(crate) fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

impl<'de> Deserialize<'de> for DeclaredCredentialScope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DeclaredVisitor;

        impl<'de> serde::de::Visitor<'de> for DeclaredVisitor {
            type Value = DeclaredCredentialScope;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a credentialScope string, or null")
            }

            /// `deserialize_option` routes JSON `null` here. Absence never
            /// reaches this impl at all — the derived struct deserializer
            /// supplies `Default` (`Absent`) without calling us — which is
            /// exactly what keeps the two apart.
            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(DeclaredCredentialScope::Null)
            }

            /// Self-describing formats may deliver a unit rather than routing
            /// through `visit_none`; same meaning, same answer.
            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(DeclaredCredentialScope::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                // Deliberately `String`, not a permissive any-value read: a
                // number or object still fails the whole-definition
                // deserialize, so the loader skips the file.
                String::deserialize(deserializer).map(DeclaredCredentialScope::Value)
            }
        }

        deserializer.deserialize_option(DeclaredVisitor)
    }
}

impl Serialize for DeclaredCredentialScope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            // `Absent` is skipped at the field via `skip_serializing_if`, so it
            // is unreachable through `HarnessDefinition`. Handled anyway for a
            // caller that serializes the value on its own.
            Self::Absent | Self::Null => serializer.serialize_none(),
            Self::Value(raw) => serializer.serialize_str(raw),
        }
    }
}

/// Env var by which Desktop tells `buzz-acp` the credential scope its harness
/// declared. Reserved (see `reserved_env_keys.rs`), so a definition's own `env`
/// cannot supply it.
pub(crate) const CHILD_CREDENTIALS_ENV: &str = "BUZZ_ACP_CHILD_CREDENTIALS";

/// Wire value for the restricted scope.
pub(crate) const CHILD_CREDENTIALS_NONE: &str = "none";

/// Wire value for the historical inheriting scope, stated explicitly.
///
/// These two tokens are the entire vocabulary on both sides of the boundary.
/// `buzz-acp` keeps its own copy in `crates/buzz-acp/src/child_env.rs`
/// (`CHILD_CREDENTIALS_NONE` / `CHILD_CREDENTIALS_INHERIT`) — Desktop does not
/// depend on that crate, so the two sets must be changed together. The env var
/// is the only contract between them.
pub(crate) const CHILD_CREDENTIALS_INHERIT: &str = "inherit";

/// How much of the harness environment a definition's ACP child may see.
///
/// Mirrors `buzz_acp::child_env::CredentialScope`. Kept as a separate type
/// because Desktop does not link that crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CredentialScope {
    /// Inherit the harness environment (historical behaviour).
    #[default]
    Inherit,
    /// Clear the child environment and rebuild it from an explicit allowlist.
    None,
}

impl CredentialScope {
    /// The token Desktop writes into `BUZZ_ACP_CHILD_CREDENTIALS` at spawn.
    ///
    /// Always written explicitly, including for `Inherit`. Omitting it for the
    /// inheriting case would work — `buzz-acp` reads absence as inherit — but
    /// then a variable inherited from Desktop's own ambient environment could
    /// masquerade as a declared scope. Writing both tokens means the harness
    /// always sees a value Desktop chose.
    pub(crate) fn wire_value(self) -> &'static str {
        match self {
            Self::Inherit => CHILD_CREDENTIALS_INHERIT,
            Self::None => CHILD_CREDENTIALS_NONE,
        }
    }
}

/// Resolve the credential scope a definition declared.
///
/// Four states; see the field documentation on
/// [`HarnessDefinition::credential_scope`]. `Err` carries an operator-facing
/// reason and means the definition must be rejected — not defaulted.
///
/// Only *absence* is forgiving, because absence is the one state that carries
/// no operator intent. A present-but-wrong value used to mean inherit, which
/// handed the signing key to a child whose harness had explicitly asked to run
/// without one. An explicit `null` is present: the operator typed the key, so
/// it refuses like any other unrecognised value.
pub(crate) fn resolve_credential_scope(
    definition: &HarnessDefinition,
) -> Result<CredentialScope, String> {
    let raw = match &definition.credential_scope {
        DeclaredCredentialScope::Absent => return Ok(CredentialScope::Inherit),
        DeclaredCredentialScope::Null => {
            return Err(format!(
                "credentialScope was supplied as null — a null is a value, not an \
                 omission, and only an omitted field may inherit; use \
                 \"{CHILD_CREDENTIALS_NONE}\", \"{CHILD_CREDENTIALS_INHERIT}\", \
                 or remove the key entirely"
            ));
        }
        DeclaredCredentialScope::Value(raw) => raw.as_str(),
    };
    let token = raw.trim();
    if token.eq_ignore_ascii_case(CHILD_CREDENTIALS_NONE) {
        Ok(CredentialScope::None)
    } else if token.eq_ignore_ascii_case(CHILD_CREDENTIALS_INHERIT) {
        Ok(CredentialScope::Inherit)
    } else {
        Err(format!(
            "credentialScope {:?} is not recognised — use \"{CHILD_CREDENTIALS_NONE}\", \
             \"{CHILD_CREDENTIALS_INHERIT}\", or omit the field",
            // Bound the echoed token: it is operator-facing configuration
            // rather than a secret, but it comes from a user-editable file.
            raw.chars().take(64).collect::<String>()
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::super::{load_custom_harnesses, validate_harness_definition};
    use super::*;

    /// A definition with no declared scope. Each test sets
    /// `credential_scope` to the shape it is about to assert on.
    fn make_def(id: &str, label: &str) -> HarnessDefinition {
        HarnessDefinition {
            id: id.to_string(),
            label: label.to_string(),
            command: format!("{id}-bin"),
            args: vec![],
            env: BTreeMap::new(),
            install_instructions_url: String::new(),
            install_hint: String::new(),
            credential_scope: DeclaredCredentialScope::Absent,
        }
    }

    // ── Four-state credentialScope contract ─────────────────────────────────
    //
    // Desktop half of the contract enforced in `crates/buzz-acp/src/child_env.rs`.
    // One oracle per state, then the negative control, then the deserialize
    // behaviour the four states rest on.

    /// State 1: an absent `credentialScope` inherits, so every definition
    /// written before the field existed keeps working.
    #[test]
    fn state_1_absent_credential_scope_inherits() {
        let def = make_def("absent", "Absent");
        assert_eq!(def.credential_scope, DeclaredCredentialScope::Absent);
        assert_eq!(resolve_credential_scope(&def), Ok(CredentialScope::Inherit));
        assert!(validate_harness_definition(&def).is_ok());
    }

    /// State 2: an explicit `"inherit"` inherits.
    #[test]
    fn state_2_explicit_inherit_inherits() {
        for declared in ["inherit", "INHERIT", "  Inherit  "] {
            let mut def = make_def("explicit-inherit", "Explicit Inherit");
            def.credential_scope = DeclaredCredentialScope::Value(declared.to_string());
            assert_eq!(
                resolve_credential_scope(&def),
                Ok(CredentialScope::Inherit),
                "{declared:?} should be a spelling of inherit",
            );
            assert!(validate_harness_definition(&def).is_ok());
        }
    }

    /// State 3: an explicit `"none"` selects the restricted scope.
    #[test]
    fn state_3_explicit_none_restricts() {
        for declared in ["none", "NONE", "  None  "] {
            let mut def = make_def("explicit-none", "Explicit None");
            def.credential_scope = DeclaredCredentialScope::Value(declared.to_string());
            assert_eq!(
                resolve_credential_scope(&def),
                Ok(CredentialScope::None),
                "{declared:?} should be a spelling of none",
            );
            assert!(validate_harness_definition(&def).is_ok());
        }
    }

    /// State 4: a declared-but-unrecognised scope rejects the definition. Empty
    /// and whitespace-only are declared values, not absence — and so is an
    /// explicit JSON `null`, which is why it is in this list and not state 1.
    #[test]
    fn state_4_unrecognised_credential_scope_rejects_the_definition() {
        let declared_values = ["nonee", "non", "", "   ", "0", "false", "null"]
            .into_iter()
            .map(|s| DeclaredCredentialScope::Value(s.to_string()))
            .chain(std::iter::once(DeclaredCredentialScope::Null));
        for declared in declared_values {
            let mut def = make_def("bad-scope", "Bad Scope");
            def.credential_scope = declared.clone();
            assert!(
                resolve_credential_scope(&def).is_err(),
                "{declared:?} should not resolve to a scope",
            );
            let Err(reason) = validate_harness_definition(&def) else {
                panic!("{declared:?} must reject the definition");
            };
            assert!(
                reason.contains("credentialScope"),
                "reason must name the field: {reason}",
            );
        }
    }

    /// The V4.2 review defect, stated on its own so a regression names itself:
    /// an explicit `null` is a supplied value and must refuse, not inherit.
    /// Only the omitted key inherits.
    #[test]
    fn explicit_null_credential_scope_rejects_and_absent_still_inherits() {
        let null: HarnessDefinition = serde_json::from_str(
            r#"{"id":"a","label":"A","command":"a-bin","credentialScope":null}"#,
        )
        .unwrap();
        assert_eq!(
            null.credential_scope,
            DeclaredCredentialScope::Null,
            "explicit null must not collapse into the absent state",
        );
        let Err(reason) = resolve_credential_scope(&null) else {
            panic!("explicit null must not resolve to a scope");
        };
        assert!(
            reason.contains("null"),
            "reason must say why null is refused: {reason}",
        );
        assert!(validate_harness_definition(&null).is_err());

        // Same JSON minus the key: the compatibility path is untouched.
        let absent: HarnessDefinition =
            serde_json::from_str(r#"{"id":"a","label":"A","command":"a-bin"}"#).unwrap();
        assert_eq!(absent.credential_scope, DeclaredCredentialScope::Absent);
        assert_eq!(
            resolve_credential_scope(&absent),
            Ok(CredentialScope::Inherit),
        );
        assert!(validate_harness_definition(&absent).is_ok());
    }

    /// No-child negative control for explicit `null` at the boundary that
    /// decides whether an agent can be spawned at all: a file declaring
    /// `"credentialScope": null` is never registered, so no descriptor, no
    /// spawn, no child — and in particular it does not fall through to
    /// inheritance the way absence does.
    #[test]
    fn negative_control_explicit_null_is_never_loaded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nulled.json"),
            r#"{"id":"nulled","label":"Nulled","command":"nulled-bin","credentialScope":null}"#,
        )
        .unwrap();
        // A sibling that omits the key proves the loader ran and that the
        // rejection is specific to the present-null shape, not to the file.
        std::fs::write(
            dir.path().join("omitted.json"),
            r#"{"id":"omitted","label":"Omitted","command":"omitted-bin"}"#,
        )
        .unwrap();

        let loaded = load_custom_harnesses(dir.path());
        let ids: Vec<&str> = loaded.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(
            ids,
            ["omitted"],
            "a null credentialScope must not be registered",
        );
        assert_eq!(
            resolve_credential_scope(&loaded[0]),
            Ok(CredentialScope::Inherit),
        );
    }

    /// Round-trip guard: an absent field must serialize back to an absent
    /// field. If it serialized as `null`, save-then-load would turn a valid
    /// definition into a rejected one on the next launch.
    #[test]
    fn absent_credential_scope_round_trips_as_absent() {
        let absent: HarnessDefinition =
            serde_json::from_str(r#"{"id":"a","label":"A","command":"a-bin"}"#).unwrap();
        let json = serde_json::to_string(&absent).unwrap();
        assert!(
            !json.contains("credentialScope"),
            "absent must not be written back as a value: {json}",
        );
        let reloaded: HarnessDefinition = serde_json::from_str(&json).unwrap();
        assert_eq!(reloaded.credential_scope, DeclaredCredentialScope::Absent);
        assert_eq!(
            resolve_credential_scope(&reloaded),
            Ok(CredentialScope::Inherit),
        );

        let declared = HarnessDefinition {
            credential_scope: DeclaredCredentialScope::Value("none".into()),
            ..make_def("declared", "Declared")
        };
        let json = serde_json::to_string(&declared).unwrap();
        assert!(json.contains(r#""credentialScope":"none""#), "{json}");
        let reloaded: HarnessDefinition = serde_json::from_str(&json).unwrap();
        assert_eq!(
            resolve_credential_scope(&reloaded),
            Ok(CredentialScope::None),
        );
    }

    /// Negative control for Codex blocker 1, at the boundary that matters: a
    /// file declaring `"nonee"` is never registered, so no agent can be spawned
    /// against it — and in particular it does not fall through to inheritance
    /// and hand the child the signing key.
    #[test]
    fn negative_control_misspelled_none_is_never_loaded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("typo.json"),
            r#"{"id":"typo","label":"Typo","command":"typo-bin","credentialScope":"nonee"}"#,
        )
        .unwrap();
        // A sibling with a valid scope proves the rejection is per-file and
        // that the loader did run.
        std::fs::write(
            dir.path().join("good.json"),
            r#"{"id":"good","label":"Good","command":"good-bin","credentialScope":"none"}"#,
        )
        .unwrap();

        let loaded = load_custom_harnesses(dir.path());
        let ids: Vec<&str> = loaded.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, ["good"], "only the valid definition may be registered");
        assert_eq!(
            resolve_credential_scope(&loaded[0]),
            Ok(CredentialScope::None),
        );
    }

    /// The distinction the four states rest on: the tri-state keeps all three
    /// JSON shapes apart. Under `#[serde(default)] String` absent and `""`
    /// would both be `""`; under `#[serde(default)] Option<String>` absent and
    /// `null` would both be `None`. Either collapse makes one state wrong no
    /// matter what `resolve_credential_scope` does, so the discrimination is
    /// asserted at the deserialize boundary rather than inferred from it.
    #[test]
    fn every_credential_scope_json_shape_deserializes_distinctly() {
        let cases: [(&str, DeclaredCredentialScope); 4] = [
            ("", DeclaredCredentialScope::Absent),
            (r#","credentialScope":null"#, DeclaredCredentialScope::Null),
            (
                r#","credentialScope":"""#,
                DeclaredCredentialScope::Value(String::new()),
            ),
            (
                r#","credentialScope":"none""#,
                DeclaredCredentialScope::Value("none".to_string()),
            ),
        ];
        let mut seen: Vec<DeclaredCredentialScope> = Vec::new();
        for (fragment, expected) in cases {
            let json = format!(r#"{{"id":"a","label":"A","command":"a-bin"{fragment}}}"#);
            let def: HarnessDefinition = serde_json::from_str(&json).unwrap();
            assert_eq!(def.credential_scope, expected, "{json}");
            assert!(
                !seen.contains(&def.credential_scope),
                "{json} collapsed into an earlier shape",
            );
            seen.push(def.credential_scope.clone());
        }

        // …and the resolutions those shapes carry: only the first inherits.
        assert!(matches!(
            (
                resolve_credential_scope(&HarnessDefinition {
                    credential_scope: DeclaredCredentialScope::Absent,
                    ..make_def("a", "A")
                }),
                resolve_credential_scope(&HarnessDefinition {
                    credential_scope: DeclaredCredentialScope::Null,
                    ..make_def("a", "A")
                }),
                resolve_credential_scope(&HarnessDefinition {
                    credential_scope: DeclaredCredentialScope::Value(String::new()),
                    ..make_def("a", "A")
                }),
            ),
            (Ok(CredentialScope::Inherit), Err(_), Err(_)),
        ));
    }

    /// A non-string `credentialScope` fails the whole-definition deserialize, so
    /// the file is skipped at the loader boundary — state 4 by a different road.
    #[test]
    fn non_string_credential_scope_is_skipped_by_the_loader() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("numeric.json"),
            r#"{"id":"numeric","label":"Numeric","command":"n-bin","credentialScope":5}"#,
        )
        .unwrap();
        assert!(load_custom_harnesses(dir.path()).is_empty());
    }

    /// The wire tokens Desktop writes must be the ones `buzz-acp` parses.
    /// Desktop does not link that crate, so the spellings are pinned on both
    /// sides; a rename on one side alone would refuse every spawn.
    #[test]
    fn wire_tokens_match_the_harness_side_spellings() {
        assert_eq!(CHILD_CREDENTIALS_NONE, "none");
        assert_eq!(CHILD_CREDENTIALS_INHERIT, "inherit");
        assert_eq!(CHILD_CREDENTIALS_ENV, "BUZZ_ACP_CHILD_CREDENTIALS");
        assert_eq!(CredentialScope::None.wire_value(), "none");
        assert_eq!(CredentialScope::Inherit.wire_value(), "inherit");
    }
}
