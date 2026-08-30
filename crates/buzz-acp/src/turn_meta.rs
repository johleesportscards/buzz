//! Trusted `_meta.buzz` construction for the ACP wire (requirements R3-R5).
//!
//! The harness holds the Nostr key and therefore holds the only trustworthy
//! copy of *who this agent is* and *what this turn is about*. A child ACP
//! adapter must never re-derive either from its ambient environment or by
//! parsing routing ids back out of human-readable prompt text. This module
//! builds the metadata the harness asserts on the wire:
//!
//! * `initialize._meta.buzz` - identity (R3), sent once per child process.
//! * `session/prompt._meta.buzz` - per-turn routing (R4).
//! * `session/cancel._meta.buzz` - the subset needed to match a cancel to the
//!   turn it cancels (R4, plus `input_sha256` per CL1 `faca7bb4`).
//!
//! # Versioning (R5)
//!
//! `v` is an integer. Fields may be **added** within a version; a change to the
//! meaning or encoding of an existing field requires a new `v`. A child that
//! does not recognise `v` must reject the turn rather than guess.
//!
//! # Why the digests are framed differently
//!
//! [`batch_key`] is pinned by the requirements to a `|`-joined string, which is
//! safe there because every component has a fixed shape (a UUID, 64-hex event
//! ids). [`input_sha256`] covers **arbitrary prompt bytes**, so a `|`-joined
//! encoding would be ambiguous: a prompt block containing `|` could produce the
//! same preimage as a different split of different blocks, and this digest is
//! exactly what the broker relies on to refuse a mismatched reattach. Every
//! variable-length field there is length-prefixed instead.

use sha2::{Digest, Sha256};

/// Version of the `_meta.buzz` schema this harness emits (R5).
pub const BUZZ_META_VERSION: u32 = 1;

/// Typed diagnostic emitted when a trigger's NIP-10 markers are malformed.
///
/// Ruled by OC1 `8c2f4aa9`: an event carrying only a `root` marker and no
/// `reply` marker stays isolated under its own trigger id and never attaches to
/// the named root. The diagnostic makes that decision visible on the wire
/// instead of leaving the child to infer it from a root that equals the
/// trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadDiagnostic {
    /// `["e", <root-id>, "", "root"]` present with no `reply` marker.
    RootMarkerWithoutReply,
}

impl ThreadDiagnostic {
    /// Wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RootMarkerWithoutReply => "root_marker_without_reply",
        }
    }
}

/// Where a reply produced by this turn should be anchored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyAnchor {
    /// Never null (R4). See [`effective_root_event_id`].
    pub root_event_id: String,
    /// The event being replied to, when the trigger named a usable parent.
    pub parent_event_id: Option<String>,
    /// `Some("root")` when the parent was malformed or absent and the anchor
    /// falls back to the root. Set **explicitly by the harness** so the child
    /// never has to infer a fallback from a missing field.
    pub fallback: Option<&'static str>,
}

/// The context the harness actually put in front of the model this turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Newest event id this turn is answering.
    pub cutoff_event_id: String,
    /// Digest over the hydrated ids - see [`hydrated_event_ids_sha256`].
    pub hydrated_event_ids_sha256: String,
    /// Count of distinct hydrated ids.
    pub hydrated_event_count: usize,
}

/// Identity the key holder asserts on `initialize` (R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityMeta {
    /// 64-hex pubkey of the key this harness signs with.
    pub agent_pubkey: String,
    /// Display name, when the harness knows one.
    pub display_name: Option<String>,
    /// Desktop managed-agent instance id (`BUZZ_MANAGED_AGENT`), when managed.
    pub instance_id: Option<String>,
}

impl IdentityMeta {
    /// `{ v, agent_pubkey, display_name?, instance_id? }`.
    ///
    /// Absent optional members are **omitted**, not null: an adapter may
    /// legitimately distinguish "not supplied" from "explicitly empty", and a
    /// null display name is not a display name.
    pub fn to_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("v".into(), BUZZ_META_VERSION.into());
        map.insert("agent_pubkey".into(), self.agent_pubkey.clone().into());
        if let Some(name) = &self.display_name {
            map.insert("display_name".into(), name.clone().into());
        }
        if let Some(id) = &self.instance_id {
            map.insert("instance_id".into(), id.clone().into());
        }
        serde_json::Value::Object(map)
    }
}

/// Everything the harness knows about one turn, with the digests taken.
#[derive(Debug, Clone)]
pub struct TurnMeta {
    /// 64-hex pubkey of the key this harness signs with.
    pub agent_pubkey: String,
    /// Channel UUID this turn belongs to.
    pub channel_id: String,
    /// Never null - see [`effective_root_event_id`].
    pub root_event_id: String,
    /// Ordered ids of the events in the **current** batch.
    pub trigger_event_ids: Vec<String>,
    /// Anchor for any reply this turn produces.
    pub reply_anchor: ReplyAnchor,
    /// What was in context.
    pub snapshot: Snapshot,
    /// Binds the prompt bytes to this metadata.
    pub input_sha256: String,
    /// The turn key.
    pub batch_key: String,
    /// Present only for a malformed trigger.
    pub thread_diagnostic: Option<ThreadDiagnostic>,
}

/// Inputs for [`TurnMeta::build`]. A struct rather than positional arguments so
/// that adding a field is not a silent argument swap at the call site.
pub struct TurnMetaInput<'a> {
    /// 64-hex pubkey of the key this harness signs with.
    pub agent_pubkey: &'a str,
    /// Channel UUID.
    pub channel_id: &'a str,
    /// Ordered, current batch only. An empty slice yields no metadata.
    pub trigger_event_ids: &'a [String],
    /// `root` marker on the trigger, as parsed by `buzz_core::nip10`.
    pub parsed_root: Option<&'a str>,
    /// `reply` marker on the trigger, resolved to a parent.
    pub parsed_parent: Option<&'a str>,
    /// True when the trigger carried a `root` marker and no `reply` marker.
    pub lone_root_marker: bool,
    /// Every event id present in the live ACP session's context: prior
    /// successfully delivered ids **union** this turn's pending delivery.
    /// Deduplicated and sorted internally.
    ///
    /// Deliberately not the delivery delta. The harness strips already
    /// delivered events from a turn's prompt, so a delta-only set omits
    /// context the child demonstrably holds and would fail R4's root/parent
    /// membership rule on the second turn of any thread.
    pub hydrated_event_ids: &'a [String],
    /// Exact prompt content blocks, in the order they go on the wire.
    pub prompt_blocks: &'a [&'a str],
    /// Control-relevant tags, as `(name, value)`. See [`input_sha256`].
    pub control_tags: &'a [(String, String)],
}

/// `root_event_id` is never null (R4).
///
/// `buzz_core::nip10::ThreadMarkers::resolve()` returns `None` for a top-level
/// event, and forwarding that `None` would collapse every top-level trigger in
/// a channel into a single session. The trigger's own event id is substituted
/// instead, so two distinct top-level triggers yield two distinct roots while a
/// threaded trigger in the same channel yields the thread's root.
///
/// The shared parser is **not** modified: the substitution happens here, in the
/// meta builder, and ACP anchoring still reads ancestry exactly as relay ingest
/// does.
pub fn effective_root_event_id(parsed_root: Option<&str>, trigger_event_id: &str) -> String {
    parsed_root.unwrap_or(trigger_event_id).to_string()
}

/// sha256 over the hydrated event ids.
///
/// Encoding: `"buzz-acp/hydrated-ids/v1\n"`, then each id **deduplicated and
/// sorted ascending**, each followed by `\n`. Sorting makes the digest
/// independent of the order the harness happened to collect the ids in (it
/// builds them from a `HashSet`, whose iteration order is not stable), which is
/// the property the child needs: it is checking *which* events were in context,
/// not the order they were gathered. Event ids are fixed-length hex, so `\n`
/// cannot occur inside one.
pub fn hydrated_event_ids_sha256(ids: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"buzz-acp/hydrated-ids/v1\n");
    for id in sorted_unique(ids) {
        hasher.update(id.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn sorted_unique(ids: &[String]) -> Vec<&str> {
    let mut out: Vec<&str> = ids.iter().map(String::as_str).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The turn key (R4).
///
/// Encoding is pinned by the requirements and reproduced verbatim:
/// `sha256("v1|" + channel_id + "|" + root_event_id + "|" +
/// trigger_event_ids.join(",") + "|" + cutoff_event_id)`.
///
/// Every component has a fixed shape (a UUID, 64-hex event ids), so the
/// `|`-joined form is unambiguous here - unlike [`input_sha256`], which covers
/// arbitrary prompt bytes.
///
/// A redelivered `[A]` and a later `[A, B]` therefore produce different keys.
pub fn batch_key(
    channel_id: &str,
    root_event_id: &str,
    trigger_event_ids: &[String],
    cutoff_event_id: &str,
) -> String {
    let preimage = format!(
        "v1|{channel_id}|{root_event_id}|{}|{cutoff_event_id}",
        trigger_event_ids.join(",")
    );
    hex::encode(Sha256::digest(preimage.as_bytes()))
}

fn write_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Binds the human-readable input to the routing metadata (R4).
///
/// The child recomputes this over what it actually received and rejects a
/// mismatch; the broker stores it immutably per turn and refuses a known-nonce
/// reattach whose digest differs (Codex V3 #1).
///
/// Canonical encoding - every variable-length field is length-prefixed with a
/// big-endian `u64`, and every list is count-prefixed with a big-endian `u32`:
///
/// ```text
/// "buzz-acp/input-sha256/v1\n"
/// u32be(prompt_blocks.len())     then for each: u64be(len) || bytes
/// field(reply_anchor.root_event_id)
/// field(reply_anchor.parent_event_id or "")
/// field(reply_anchor.fallback        or "")
/// field(snapshot.cutoff_event_id)
/// field(snapshot.hydrated_event_ids_sha256)
/// u32be(control_tags.len())      then for each: field(name) || field(value)
/// ```
///
/// Length prefixes rather than a delimiter because prompt blocks are arbitrary
/// user text: under a `|`-joined encoding the block list `["a|b"]` and the
/// block list `["a", "b"]` would hash identically, and this digest is the thing
/// that is supposed to make substituted input detectable.
///
/// `control_tags` are sorted by `(name, value)` so the digest does not depend on
/// the order the harness enumerated them. Which tags count as control-relevant
/// is the caller's to define; the current harness sends no extra tags on the ACP
/// wire and passes an empty slice, and an empty list still contributes its
/// `u32be(0)` count to the preimage.
pub fn input_sha256(
    prompt_blocks: &[&str],
    reply_anchor: &ReplyAnchor,
    snapshot: &Snapshot,
    control_tags: &[(String, String)],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"buzz-acp/input-sha256/v1\n");
    hasher.update((prompt_blocks.len() as u32).to_be_bytes());
    for block in prompt_blocks {
        write_field(&mut hasher, block.as_bytes());
    }
    write_field(&mut hasher, reply_anchor.root_event_id.as_bytes());
    write_field(
        &mut hasher,
        reply_anchor
            .parent_event_id
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
    );
    write_field(&mut hasher, reply_anchor.fallback.unwrap_or("").as_bytes());
    write_field(&mut hasher, snapshot.cutoff_event_id.as_bytes());
    write_field(&mut hasher, snapshot.hydrated_event_ids_sha256.as_bytes());

    let mut tags: Vec<(&str, &str)> = control_tags
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    tags.sort_unstable();
    hasher.update((tags.len() as u32).to_be_bytes());
    for (name, value) in tags {
        write_field(&mut hasher, name.as_bytes());
        write_field(&mut hasher, value.as_bytes());
    }
    hex::encode(hasher.finalize())
}

impl TurnMeta {
    /// Build the per-turn metadata.
    ///
    /// Returns `None` in two cases, on the same principle - a claim the harness
    /// cannot back is worse than no claim:
    ///
    /// * `trigger_event_ids` is empty. A turn with no trigger has no id to
    ///   substitute for a missing root. Heartbeat turns take this path and
    ///   carry no `_meta.buzz` at all.
    /// * the resolved root or reply parent is absent from `hydrated_event_ids`
    ///   (R4 membership, requirements line 75). The child rejects such a meta
    ///   anyway; emitting none lets the turn run untrusted instead of failing
    ///   it. Both cases are logged at `warn` on `acp::turn_meta`.
    pub fn build(input: &TurnMetaInput<'_>) -> Option<Self> {
        // The anchor is the **last** trigger, not the first. `build_turn_meta`
        // parses this turn's thread markers from `batch.events.last()` because
        // that is the event being answered, so anything this function
        // substitutes when those markers are missing or non-anchoring has to
        // name the same event. Anchoring on the first trigger made a
        // chronological top-level batch `[A, B]` report root `A` with cutoff
        // `B` - two different events describing one turn, and a bind to the
        // wrong canonical session (Codex review of `4fc60e2c`, finding 1).
        let anchor_trigger = input.trigger_event_ids.last()?;

        // A lone `root` marker never anchors a reply (OC1 `8c2f4aa9`): the
        // trigger stays isolated under its own id and the named root is
        // reported only as a diagnostic, so `parsed_root` is deliberately not
        // consulted for the anchor in that case.
        let (root_event_id, parent_event_id, thread_diagnostic) = if input.lone_root_marker {
            (
                anchor_trigger.clone(),
                None,
                Some(ThreadDiagnostic::RootMarkerWithoutReply),
            )
        } else {
            (
                effective_root_event_id(input.parsed_root, anchor_trigger),
                input.parsed_parent.map(str::to_string),
                None,
            )
        };

        // R4 membership, fail closed: the hydrated snapshot must contain the
        // root and the reply parent (requirements line 75). The child rejects a
        // meta whose root or parent is missing from the snapshot, so asserting
        // routing the harness cannot back is strictly worse than asserting
        // none - emit no `_meta.buzz` and let the turn run untrusted rather
        // than ship a claim about context the model does not have.
        //
        // Only the parsed-marker path can trip this. The missing-root fallback
        // and the lone-root isolation both anchor on the last trigger, and
        // every trigger is in the batch the caller hydrates from, so those
        // anchors are members by construction (Codex review of `4fc60e2c`,
        // finding 2).
        let hydrated: std::collections::HashSet<&str> = input
            .hydrated_event_ids
            .iter()
            .map(String::as_str)
            .collect();
        if !hydrated.contains(root_event_id.as_str()) {
            tracing::warn!(
                target: "acp::turn_meta",
                channel_id = %input.channel_id,
                root_event_id = %root_event_id,
                hydrated_event_count = hydrated.len(),
                "resolved root is absent from the hydrated snapshot - emitting no _meta.buzz for this turn"
            );
            return None;
        }
        if let Some(parent) = parent_event_id.as_deref() {
            if !hydrated.contains(parent) {
                tracing::warn!(
                    target: "acp::turn_meta",
                    channel_id = %input.channel_id,
                    parent_event_id = %parent,
                    hydrated_event_count = hydrated.len(),
                    "resolved reply parent is absent from the hydrated snapshot - emitting no _meta.buzz for this turn"
                );
                return None;
            }
        }

        let reply_anchor = ReplyAnchor {
            root_event_id: root_event_id.clone(),
            parent_event_id: parent_event_id.clone(),
            // Explicit, never inferred by the child.
            fallback: if parent_event_id.is_none() {
                Some("root")
            } else {
                None
            },
        };

        // The cutoff is the last trigger in the batch - the newest event this
        // turn is answering. Deliberately not `max()` over the hydrated set:
        // hydrated context can contain an event the batch did not trigger on,
        // and the cutoff has to mean "up to and including this trigger".
        let cutoff_event_id = anchor_trigger.clone();

        let snapshot = Snapshot {
            cutoff_event_id: cutoff_event_id.clone(),
            hydrated_event_ids_sha256: hydrated_event_ids_sha256(input.hydrated_event_ids),
            hydrated_event_count: sorted_unique(input.hydrated_event_ids).len(),
        };

        let input_digest = input_sha256(
            input.prompt_blocks,
            &reply_anchor,
            &snapshot,
            input.control_tags,
        );
        let batch = batch_key(
            input.channel_id,
            &root_event_id,
            input.trigger_event_ids,
            &cutoff_event_id,
        );

        Some(Self {
            agent_pubkey: input.agent_pubkey.to_string(),
            channel_id: input.channel_id.to_string(),
            root_event_id,
            trigger_event_ids: input.trigger_event_ids.to_vec(),
            reply_anchor,
            snapshot,
            input_sha256: input_digest,
            batch_key: batch,
            thread_diagnostic,
        })
    }

    /// `session/prompt._meta.buzz`.
    pub fn to_prompt_json(&self) -> serde_json::Value {
        let anchor = serde_json::json!({
            "root_event_id": self.reply_anchor.root_event_id,
            "parent_event_id": self.reply_anchor.parent_event_id,
            "fallback": self.reply_anchor.fallback,
        });

        let mut map = serde_json::Map::new();
        map.insert("v".into(), BUZZ_META_VERSION.into());
        map.insert("agent_pubkey".into(), self.agent_pubkey.clone().into());
        map.insert("channel_id".into(), self.channel_id.clone().into());
        map.insert("root_event_id".into(), self.root_event_id.clone().into());
        map.insert(
            "trigger_event_ids".into(),
            serde_json::Value::Array(
                self.trigger_event_ids
                    .iter()
                    .map(|id| serde_json::Value::String(id.clone()))
                    .collect(),
            ),
        );
        map.insert("reply_anchor".into(), anchor);
        map.insert(
            "snapshot".into(),
            serde_json::json!({
                "cutoff_event_id": self.snapshot.cutoff_event_id,
                "hydrated_event_ids_sha256": self.snapshot.hydrated_event_ids_sha256,
                "hydrated_event_count": self.snapshot.hydrated_event_count,
            }),
        );
        map.insert("input_sha256".into(), self.input_sha256.clone().into());
        map.insert("batch_key".into(), self.batch_key.clone().into());
        // Additive within `v` (R5): present only for a malformed trigger, so an
        // adapter that ignores it still routes every well-formed turn.
        if let Some(diagnostic) = self.thread_diagnostic {
            map.insert("thread_diagnostic".into(), diagnostic.as_str().into());
        }
        serde_json::Value::Object(map)
    }

    /// `session/cancel._meta.buzz` - `{v, batch_key, trigger_event_ids,
    /// input_sha256}`.
    ///
    /// `input_sha256` is echoed here per CL1 `faca7bb4` (Codex V4 blocker 1): a
    /// broker that restarted between the prompt and the cancel has no in-memory
    /// turn to look the digest up in, and must still be able to match the
    /// cancel to the turn it cancels.
    pub fn to_cancel_json(&self) -> serde_json::Value {
        serde_json::json!({
            "v": BUZZ_META_VERSION,
            "batch_key": self.batch_key,
            "trigger_event_ids": self.trigger_event_ids,
            "input_sha256": self.input_sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID_A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const ID_B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";
    const ID_ROOT: &str = "cc00000000000000000000000000000000000000000000000000000000000003";
    const ID_PARENT: &str = "dd00000000000000000000000000000000000000000000000000000000000004";
    const CHANNEL: &str = "a5c95a87-da79-4cf3-9faf-4375bbb8d5cb";
    const PUBKEY: &str = "6c13a511b07fd78c940a7fba94003de9cc3e3394bebf2ede74f912ac8861acbb";

    fn input<'a>(
        triggers: &'a [String],
        parsed_root: Option<&'a str>,
        parsed_parent: Option<&'a str>,
        lone_root_marker: bool,
        hydrated: &'a [String],
        blocks: &'a [&'a str],
    ) -> TurnMetaInput<'a> {
        TurnMetaInput {
            agent_pubkey: PUBKEY,
            channel_id: CHANNEL,
            trigger_event_ids: triggers,
            parsed_root,
            parsed_parent,
            lone_root_marker,
            hydrated_event_ids: hydrated,
            prompt_blocks: blocks,
            control_tags: &[],
        }
    }

    #[test]
    fn top_level_trigger_uses_its_own_id_as_root() {
        // R4: forwarding a null root would collapse every top-level trigger in
        // a channel into one session.
        let triggers = vec![ID_A.to_string()];
        let meta =
            TurnMeta::build(&input(&triggers, None, None, false, &triggers, &["hi"])).unwrap();
        assert_eq!(meta.root_event_id, ID_A);
        assert_eq!(meta.reply_anchor.fallback, Some("root"));
        assert_eq!(meta.reply_anchor.parent_event_id, None);
        assert_eq!(meta.thread_diagnostic, None);
    }

    #[test]
    fn threaded_and_top_level_triggers_in_one_channel_get_different_roots() {
        // The separation oracle: same channel, one threaded trigger and one
        // top-level trigger must not share a root.
        let top = vec![ID_A.to_string()];
        let threaded = vec![ID_B.to_string()];
        let threaded_hydrated = vec![ID_B.to_string(), ID_ROOT.to_string(), ID_PARENT.to_string()];
        let top_meta = TurnMeta::build(&input(&top, None, None, false, &top, &["a"])).unwrap();
        let threaded_meta = TurnMeta::build(&input(
            &threaded,
            Some(ID_ROOT),
            Some(ID_PARENT),
            false,
            &threaded_hydrated,
            &["b"],
        ))
        .unwrap();
        assert_eq!(top_meta.root_event_id, ID_A);
        assert_eq!(threaded_meta.root_event_id, ID_ROOT);
        assert_ne!(top_meta.root_event_id, threaded_meta.root_event_id);
    }

    #[test]
    fn two_distinct_top_level_triggers_yield_two_distinct_roots() {
        let a = vec![ID_A.to_string()];
        let b = vec![ID_B.to_string()];
        let meta_a = TurnMeta::build(&input(&a, None, None, false, &a, &["a"])).unwrap();
        let meta_b = TurnMeta::build(&input(&b, None, None, false, &b, &["b"])).unwrap();
        assert_ne!(meta_a.root_event_id, meta_b.root_event_id);
        assert_ne!(meta_a.batch_key, meta_b.batch_key);
    }

    #[test]
    fn multi_event_top_level_batch_anchors_root_and_cutoff_on_the_last_trigger() {
        // Codex finding 1 on `4fc60e2c`. `build_turn_meta` reads this turn's
        // thread markers from the LAST event in the batch, so the id
        // substituted for a missing root has to be that same event. Before the
        // fix this returned root `A` with cutoff `B`: one turn described by two
        // different events, and a bind to the wrong canonical session.
        let triggers = vec![ID_A.to_string(), ID_B.to_string()];
        let meta =
            TurnMeta::build(&input(&triggers, None, None, false, &triggers, &["hi"])).unwrap();
        assert_eq!(
            meta.root_event_id, ID_B,
            "the newest trigger is the event being answered"
        );
        assert_eq!(
            meta.snapshot.cutoff_event_id, ID_B,
            "cutoff must name the same event as the anchor"
        );
        assert_eq!(
            meta.root_event_id, meta.snapshot.cutoff_event_id,
            "a top-level batch anchors and cuts off on one event"
        );
        assert_ne!(
            meta.root_event_id, ID_A,
            "an earlier event in the batch must not re-anchor the turn"
        );
        assert_eq!(meta.reply_anchor.root_event_id, ID_B);
        assert_eq!(meta.reply_anchor.fallback, Some("root"));
    }

    #[test]
    fn multi_event_batch_with_a_lone_root_marker_isolates_under_the_last_trigger() {
        // Same defect on the isolation path: the lone-`root` case must isolate
        // under the event that actually carried the marker - the last one -
        // not under whichever event happened to open the batch.
        let triggers = vec![ID_A.to_string(), ID_B.to_string()];
        // ID_ROOT is deliberately NOT hydrated: a lone root marker is a
        // diagnostic, never the anchor, so R4 membership must not demand it.
        let meta = TurnMeta::build(&input(
            &triggers,
            Some(ID_ROOT),
            None,
            true,
            &triggers,
            &["orphan"],
        ))
        .unwrap();
        assert_eq!(
            meta.root_event_id, ID_B,
            "isolate under the marker-bearing last trigger"
        );
        assert_eq!(meta.snapshot.cutoff_event_id, ID_B);
        assert_ne!(meta.root_event_id, ID_A, "not the first trigger");
        assert_ne!(
            meta.root_event_id, ID_ROOT,
            "a lone root marker still never becomes the anchor"
        );
        assert_eq!(meta.reply_anchor.parent_event_id, None);
        assert_eq!(
            meta.thread_diagnostic,
            Some(ThreadDiagnostic::RootMarkerWithoutReply)
        );
    }

    #[test]
    fn a_single_trigger_batch_is_unchanged_by_the_last_trigger_anchor() {
        // Negative control for the two tests above: with one trigger, first and
        // last are the same event, so the fix must be invisible here. If this
        // ever fails, the anchor change did more than it was meant to.
        let triggers = vec![ID_A.to_string()];
        let meta =
            TurnMeta::build(&input(&triggers, None, None, false, &triggers, &["hi"])).unwrap();
        assert_eq!(meta.root_event_id, ID_A);
        assert_eq!(meta.snapshot.cutoff_event_id, ID_A);
    }

    #[test]
    fn lone_root_marker_stays_isolated_and_carries_the_typed_diagnostic() {
        // OC1 ruling `8c2f4aa9`: the named root must NOT become the anchor.
        let triggers = vec![ID_A.to_string()];
        let meta = TurnMeta::build(&input(
            &triggers,
            Some(ID_ROOT),
            None,
            true,
            &triggers,
            &["orphan"],
        ))
        .unwrap();
        assert_eq!(
            meta.root_event_id, ID_A,
            "must not attach to the named root"
        );
        assert_eq!(meta.reply_anchor.root_event_id, ID_A);
        assert_eq!(
            meta.thread_diagnostic,
            Some(ThreadDiagnostic::RootMarkerWithoutReply)
        );
        let json = meta.to_prompt_json();
        assert_eq!(json["thread_diagnostic"], "root_marker_without_reply");
    }

    #[test]
    fn well_formed_turn_omits_the_diagnostic_field_entirely() {
        // Negative control for the oracle above: the diagnostic must appear for
        // exactly that shape and nowhere else.
        let triggers = vec![ID_A.to_string()];
        let hydrated = vec![ID_A.to_string(), ID_ROOT.to_string(), ID_PARENT.to_string()];
        let meta = TurnMeta::build(&input(
            &triggers,
            Some(ID_ROOT),
            Some(ID_PARENT),
            false,
            &hydrated,
            &["hi"],
        ))
        .unwrap();
        let json = meta.to_prompt_json();
        assert!(json.get("thread_diagnostic").is_none());
    }

    #[test]
    fn malformed_parent_sets_fallback_root_explicitly() {
        // The child must never infer the fallback; it is stated on the wire.
        let triggers = vec![ID_A.to_string()];
        let hydrated = vec![ID_A.to_string(), ID_ROOT.to_string()];
        let meta = TurnMeta::build(&input(
            &triggers,
            Some(ID_ROOT),
            None,
            false,
            &hydrated,
            &["hi"],
        ))
        .unwrap();
        assert_eq!(meta.root_event_id, ID_ROOT);
        assert_eq!(meta.reply_anchor.fallback, Some("root"));
        let json = meta.to_prompt_json();
        assert_eq!(json["reply_anchor"]["fallback"], "root");
        assert!(json["reply_anchor"]["parent_event_id"].is_null());
    }

    #[test]
    fn resolved_parent_sets_no_fallback() {
        let triggers = vec![ID_A.to_string()];
        let hydrated = vec![ID_A.to_string(), ID_ROOT.to_string(), ID_PARENT.to_string()];
        let meta = TurnMeta::build(&input(
            &triggers,
            Some(ID_ROOT),
            Some(ID_PARENT),
            false,
            &hydrated,
            &["hi"],
        ))
        .unwrap();
        let json = meta.to_prompt_json();
        assert!(json["reply_anchor"]["fallback"].is_null());
        assert_eq!(json["reply_anchor"]["parent_event_id"], ID_PARENT);
    }

    #[test]
    fn redelivered_single_event_and_a_later_pair_differ_in_batch_key() {
        // R4's stated oracle: `[A]` and `[A,B]` are different turns.
        let single = vec![ID_A.to_string()];
        let pair = vec![ID_A.to_string(), ID_B.to_string()];
        let one = TurnMeta::build(&input(&single, None, None, false, &single, &["x"])).unwrap();
        let two = TurnMeta::build(&input(&pair, None, None, false, &pair, &["x"])).unwrap();
        assert_ne!(one.batch_key, two.batch_key);
        // ...and the cutoff advances to the newest trigger, not the first.
        assert_eq!(one.snapshot.cutoff_event_id, ID_A);
        assert_eq!(two.snapshot.cutoff_event_id, ID_B);
    }

    #[test]
    fn redelivering_the_same_batch_reproduces_the_same_keys() {
        // The other half of the oracle: idempotent redelivery must be
        // recognisable as the same turn.
        let triggers = vec![ID_A.to_string()];
        let hydrated = vec![ID_A.to_string(), ID_B.to_string()];
        let first =
            TurnMeta::build(&input(&triggers, None, None, false, &hydrated, &["x"])).unwrap();
        let again =
            TurnMeta::build(&input(&triggers, None, None, false, &hydrated, &["x"])).unwrap();
        assert_eq!(first.batch_key, again.batch_key);
        assert_eq!(first.input_sha256, again.input_sha256);
    }

    #[test]
    fn changing_prompt_text_changes_the_input_digest() {
        // The mutant R4 asks for: prompt text edited without updating the
        // digest must be detectable.
        let triggers = vec![ID_A.to_string()];
        let before =
            TurnMeta::build(&input(&triggers, None, None, false, &triggers, &["hello"])).unwrap();
        let after =
            TurnMeta::build(&input(&triggers, None, None, false, &triggers, &["hello "])).unwrap();
        assert_ne!(before.input_sha256, after.input_sha256);
    }

    #[test]
    fn block_splitting_cannot_collide_in_the_input_digest() {
        // Why the encoding is length-prefixed rather than delimiter-joined:
        // these two block lists share every byte of content and must not share
        // a digest.
        let triggers = vec![ID_A.to_string()];
        let joined =
            TurnMeta::build(&input(&triggers, None, None, false, &triggers, &["a|b"])).unwrap();
        let split =
            TurnMeta::build(&input(&triggers, None, None, false, &triggers, &["a", "b"])).unwrap();
        assert_ne!(joined.input_sha256, split.input_sha256);
    }

    #[test]
    fn hydrated_digest_is_order_independent_but_content_sensitive() {
        // The harness collects these ids from a HashSet, so iteration order is
        // not stable; the digest must not depend on it, and must still change
        // when the set does.
        let forward = vec![ID_A.to_string(), ID_B.to_string()];
        let reversed = vec![ID_B.to_string(), ID_A.to_string()];
        let duplicated = vec![ID_A.to_string(), ID_B.to_string(), ID_A.to_string()];
        let smaller = vec![ID_A.to_string()];
        assert_eq!(
            hydrated_event_ids_sha256(&forward),
            hydrated_event_ids_sha256(&reversed)
        );
        assert_eq!(
            hydrated_event_ids_sha256(&forward),
            hydrated_event_ids_sha256(&duplicated)
        );
        assert_ne!(
            hydrated_event_ids_sha256(&forward),
            hydrated_event_ids_sha256(&smaller)
        );
    }

    // R4/R7 known-answer vectors (Codex review of `4fc60e2c`, finding 4).
    //
    // These literals were produced by a separate implementation written from
    // the encoding prose in `PLANS/GROK_ACCEPTANCE_REQUIREMENTS_FOR_BUZZ_ACP.md`
    // (R4), not read back out of this module, so they are a genuine oracle
    // rather than a transcription of current behaviour. `grok-acp` pins the
    // same three values offline without a Rust build.
    //
    // The relational tests above (ordering, dedup, mutation, separation) all
    // still pass if an encoding changes in a self-consistent way. These do not:
    // any change to either preimage breaks them, which is the point - an
    // encoding change requires a `_meta.buzz` version bump (R5), never a silent
    // re-pin of the expected hex.
    const HYDRATED_KAT: &str = "ef7c37fa65d5c887f75c5ffdbb677d84b044918bb23fbfbc857d0db8b3944e46";
    const INPUT_KAT_THREADED: &str =
        "cfd41d2e4c7f2b558383a8df97478c5101197193e885e2643201b92c03b02dd7";
    const INPUT_KAT_TOPLEVEL: &str =
        "7c812257771d542e60d153783107c1e2731b6df79cdac10922a1c4c76bf5ffdc";

    #[test]
    fn hydrated_digest_matches_the_fixed_known_answer_vector() {
        // R4's stated fixture shape: unsorted input carrying a duplicate must
        // produce the same fixed hex as the sorted unique set.
        let unsorted = vec![ID_B.to_string(), ID_A.to_string(), ID_B.to_string()];
        let sorted_unique = vec![ID_A.to_string(), ID_B.to_string()];
        assert_eq!(hydrated_event_ids_sha256(&unsorted), HYDRATED_KAT);
        assert_eq!(hydrated_event_ids_sha256(&sorted_unique), HYDRATED_KAT);
    }

    #[test]
    fn input_digest_matches_the_fixed_known_answer_vectors() {
        let snapshot = Snapshot {
            cutoff_event_id: ID_B.to_string(),
            hydrated_event_ids_sha256: HYDRATED_KAT.to_string(),
            hydrated_event_count: 2,
        };
        let threaded = ReplyAnchor {
            root_event_id: ID_ROOT.to_string(),
            parent_event_id: Some(ID_PARENT.to_string()),
            fallback: None,
        };
        let top_level = ReplyAnchor {
            root_event_id: ID_B.to_string(),
            parent_event_id: None,
            fallback: Some("root"),
        };
        assert_eq!(
            input_sha256(&["a", "b"], &threaded, &snapshot, &[]),
            INPUT_KAT_THREADED
        );
        // Identical blocks and snapshot - only the anchor differs. Pinning both
        // shapes pins the optional-field encoding too: a present parent with no
        // fallback, and an absent parent with the explicit `root` fallback.
        assert_eq!(
            input_sha256(&["a", "b"], &top_level, &snapshot, &[]),
            INPUT_KAT_TOPLEVEL
        );
        assert_ne!(INPUT_KAT_THREADED, INPUT_KAT_TOPLEVEL);
    }

    #[test]
    fn built_turn_meta_reproduces_the_known_answer_vectors_end_to_end() {
        // The two tests above pin the encodings. This one pins the wiring: that
        // `build` feeds the anchor and snapshot into `input_sha256` in the
        // documented order, with the documented fallback string, over an
        // unsorted duplicate-bearing hydrated set.
        let triggers = vec![ID_B.to_string()];
        let hydrated = vec![ID_B.to_string(), ID_A.to_string(), ID_B.to_string()];
        let meta =
            TurnMeta::build(&input(&triggers, None, None, false, &hydrated, &["a", "b"])).unwrap();
        assert_eq!(meta.snapshot.hydrated_event_ids_sha256, HYDRATED_KAT);
        assert_eq!(meta.snapshot.hydrated_event_count, 2);
        assert_eq!(meta.snapshot.cutoff_event_id, ID_B);
        assert_eq!(meta.reply_anchor.fallback, Some("root"));
        assert_eq!(meta.input_sha256, INPUT_KAT_TOPLEVEL);
    }

    #[test]
    fn hydrated_count_is_distinct_ids_not_raw_length() {
        let triggers = vec![ID_A.to_string()];
        let hydrated = vec![ID_A.to_string(), ID_B.to_string(), ID_A.to_string()];
        let meta =
            TurnMeta::build(&input(&triggers, None, None, false, &hydrated, &["x"])).unwrap();
        assert_eq!(meta.snapshot.hydrated_event_count, 2);
    }

    #[test]
    fn snapshot_digest_is_inside_the_input_digest() {
        // R4 rev 4: the hydrated-snapshot digest lives *inside* input_sha256,
        // so a changed context set invalidates the input binding too.
        let triggers = vec![ID_A.to_string()];
        let with_a = vec![ID_A.to_string()];
        let with_ab = vec![ID_A.to_string(), ID_B.to_string()];
        let one = TurnMeta::build(&input(&triggers, None, None, false, &with_a, &["x"])).unwrap();
        let two = TurnMeta::build(&input(&triggers, None, None, false, &with_ab, &["x"])).unwrap();
        assert_ne!(one.input_sha256, two.input_sha256);
    }

    #[test]
    fn control_tags_are_order_independent_but_content_sensitive() {
        let anchor = ReplyAnchor {
            root_event_id: ID_A.to_string(),
            parent_event_id: None,
            fallback: Some("root"),
        };
        let snapshot = Snapshot {
            cutoff_event_id: ID_A.to_string(),
            hydrated_event_ids_sha256: hydrated_event_ids_sha256(&[]),
            hydrated_event_count: 0,
        };
        let forward = vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
        ];
        let reversed = vec![
            ("b".to_string(), "2".to_string()),
            ("a".to_string(), "1".to_string()),
        ];
        let changed = vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "3".to_string()),
        ];
        let digest = |tags: &[(String, String)]| input_sha256(&["x"], &anchor, &snapshot, tags);
        assert_eq!(digest(&forward), digest(&reversed));
        assert_ne!(digest(&forward), digest(&changed));
        assert_ne!(digest(&forward), digest(&[]));
    }

    #[test]
    fn empty_trigger_list_yields_no_metadata() {
        // Heartbeat turns: no trigger, so no id to substitute for the root.
        // Emitting a guessed root would be worse than emitting nothing.
        assert!(TurnMeta::build(&input(&[], None, None, false, &[], &["tick"])).is_none());
    }

    #[test]
    fn prompt_json_carries_every_required_member() {
        let triggers = vec![ID_A.to_string(), ID_B.to_string()];
        let hydrated = vec![
            ID_A.to_string(),
            ID_B.to_string(),
            ID_ROOT.to_string(),
            ID_PARENT.to_string(),
        ];
        let meta = TurnMeta::build(&input(
            &triggers,
            Some(ID_ROOT),
            Some(ID_PARENT),
            false,
            &hydrated,
            &["x"],
        ))
        .unwrap();
        let json = meta.to_prompt_json();
        assert_eq!(json["v"], BUZZ_META_VERSION);
        assert_eq!(json["agent_pubkey"], PUBKEY);
        assert_eq!(json["channel_id"], CHANNEL);
        assert_eq!(json["root_event_id"], ID_ROOT);
        assert_eq!(json["trigger_event_ids"][0], ID_A);
        assert_eq!(json["trigger_event_ids"][1], ID_B);
        assert_eq!(json["reply_anchor"]["root_event_id"], ID_ROOT);
        assert_eq!(json["snapshot"]["cutoff_event_id"], ID_B);
        assert_eq!(json["snapshot"]["hydrated_event_count"], 4);
        assert!(json["input_sha256"].as_str().is_some_and(|s| s.len() == 64));
        assert!(json["batch_key"].as_str().is_some_and(|s| s.len() == 64));
    }

    #[test]
    fn cancel_json_is_the_matching_subset_including_the_input_digest() {
        // CL1 `faca7bb4` / Codex V4 blocker 1: a restarted broker must be able
        // to match a cancel to its turn without in-memory state.
        let triggers = vec![ID_A.to_string()];
        let meta =
            TurnMeta::build(&input(&triggers, None, None, false, &triggers, &["x"])).unwrap();
        let json = meta.to_cancel_json();
        assert_eq!(json["v"], BUZZ_META_VERSION);
        assert_eq!(json["batch_key"], meta.batch_key);
        assert_eq!(json["input_sha256"], meta.input_sha256);
        assert_eq!(json["trigger_event_ids"][0], ID_A);
        // The cancel subset carries nothing else - no pubkey, no snapshot.
        assert_eq!(json.as_object().unwrap().len(), 4);
    }

    #[test]
    fn identity_json_omits_absent_optionals_rather_than_nulling_them() {
        let bare = IdentityMeta {
            agent_pubkey: PUBKEY.to_string(),
            display_name: None,
            instance_id: None,
        };
        let json = bare.to_json();
        assert_eq!(json["v"], BUZZ_META_VERSION);
        assert_eq!(json["agent_pubkey"], PUBKEY);
        assert!(json.get("display_name").is_none());
        assert!(json.get("instance_id").is_none());

        let full = IdentityMeta {
            agent_pubkey: PUBKEY.to_string(),
            display_name: Some("CL2".to_string()),
            instance_id: Some("xyz.block.buzz.app".to_string()),
        };
        let json = full.to_json();
        assert_eq!(json["display_name"], "CL2");
        assert_eq!(json["instance_id"], "xyz.block.buzz.app");
    }

    #[test]
    fn batch_key_matches_the_encoding_pinned_by_the_requirements() {
        // Pinned literally so a refactor that "tidies" the preimage is caught:
        // grok-acp computes this independently and must agree byte for byte.
        let triggers = vec![ID_A.to_string(), ID_B.to_string()];
        let expected = hex::encode(Sha256::digest(
            format!("v1|{CHANNEL}|{ID_ROOT}|{ID_A},{ID_B}|{ID_B}").as_bytes(),
        ));
        assert_eq!(batch_key(CHANNEL, ID_ROOT, &triggers, ID_B), expected);
    }
}
