//! The shared runtime-receipt fixture and the R8 `startNonce` receipt tests.
//!
//! Split out of `tests.rs` so that file stays inside the repository
//! file-size limit; the pair-validation tests stay beside the rest of the
//! runtime tests. `super::super` is `runtime`, matching `cli_tests.rs`.

pub(super) fn receipt_fixture(
    key: crate::managed_agents::ManagedAgentRuntimeKey,
) -> crate::managed_agents::ManagedAgentRuntimeReceipt {
    crate::managed_agents::ManagedAgentRuntimeReceipt {
        key,
        pid: std::process::id(),
        desktop_instance_id: "test-instance".into(),
        started_at: "now".into(),
        start_nonce: Some("test-nonce".into()),
    }
}

#[test]
fn pre_upgrade_receipt_without_start_nonce_still_deserializes_and_validates() {
    // The compatibility fixture for R8. A receipt written by the build *before*
    // `startNonce` existed must keep parsing after the upgrade.
    //
    // This is not a formality: `read_all_agent_runtime_receipts` drops an
    // undeserializable receipt with no error, no log and no counter, and
    // reconcile/reap use that reader to decide which agents still have a live
    // runtime. Had `start_nonce` been a required field, the first restart after
    // upgrade would have made every existing receipt vanish silently — Desktop
    // would conclude the running harnesses have no receipt and orphan or
    // double-spawn live agents.
    let json = serde_json::json!({
        "key": { "pubkey": "aa".repeat(32), "relayUrl": "wss://relay.example" },
        "pid": std::process::id(),
        "desktopInstanceId": "test-instance",
        "startedAt": "now",
    });
    let receipt: crate::managed_agents::ManagedAgentRuntimeReceipt =
        serde_json::from_value(json).expect("a pre-upgrade receipt must still deserialize");
    // Absent means "no nonce to compare", never a match.
    assert_eq!(receipt.start_nonce, None);

    // Injectable seam, as the neighbouring receipt tests use: the real
    // `valid_agent_runtime_receipt` introspects the pid for a Buzz ownership
    // marker, and the `cargo test` process carries none, so it would report
    // "invalid" for reasons that have nothing to do with the missing nonce.
    let path = std::path::PathBuf::from(format!("{}.json", receipt.key.runtime_id()));
    assert!(
        super::super::valid_agent_runtime_receipt_with(
            &path,
            &receipt,
            "test-instance",
            |_pid| true,
            |_pid, _iid| true,
        ),
        "a pre-upgrade receipt must still yield a live-runtime match"
    );
}

#[test]
fn receipt_round_trips_through_the_camel_case_wire_key() {
    // The serialized key is `startNonce`, not `start_nonce`: a mismatch would
    // read back as `None` on every restart and silently disable the binding
    // this field exists to provide.
    let receipt = receipt_fixture(
        crate::managed_agents::ManagedAgentRuntimeKey::new("aa".repeat(32), "wss://relay.example")
            .unwrap(),
    );
    let value = serde_json::to_value(&receipt).unwrap();
    assert_eq!(value["startNonce"], "test-nonce");
    let parsed: crate::managed_agents::ManagedAgentRuntimeReceipt =
        serde_json::from_value(value).unwrap();
    assert_eq!(parsed, receipt);
}
