//! One bounded example per eval pod. Never treat a missing sample as agreement.
use super::EgressMeter;
use portcullis::Operation;
use serde_json::json;
use std::io::Write;

impl EgressMeter {
    pub(crate) fn sample_eval_refusals(&self) {
        self.eval_sample.get_or_init(Default::default);
    }

    pub(crate) fn observe_ceiling_refusal(&self, refusal: portcullis::EgressRefusal, label: &str) {
        if matches!(refusal, portcullis::EgressRefusal::CeilingExhausted { .. })
            && let Some(operation) = crate::broker::parse_operation(label)
        {
            self.sample_refusal(operation, "byte_ceiling");
        }
    }

    pub(crate) fn observe_eval_refusal(&self, operation: Operation) {
        self.sample_refusal(operation, "policy");
    }

    fn sample_refusal(&self, operation: Operation, gate: &'static str) {
        let Some(sample) = self.eval_sample.get() else {
            return;
        };
        let Ok(mut saved) = sample.lock() else { return };
        if *saved {
            return;
        }
        // Try once per process, including on I/O failure, so a guest that repeats
        // a denied request cannot exhaust the host's signer, log or storage.
        *saved = true;
        if let Err(error) = self.write_refusal(operation, gate) {
            tracing::warn!(%error, pod = %self.pod_id, "could not sample broker policy refusal");
        }
    }

    fn write_refusal(&self, operation: Operation, gate: &str) -> std::io::Result<()> {
        let dest = self
            .pod_dir
            .join(nucleus_spec::live_boot::EVAL_CELL_HOST_DECISIONS);
        let decision = json!({
            "version": 1, "sequence": 1, "previous_record_sha256": "", "pod_id": self.pod_id,
            "refusal_gate": gate, "operation": operation, "host": "denied", "guest": null, "enforced": "denied",
        });
        let canonical = serde_json_canonicalizer::to_vec(&decision)?;
        let signature = self.signer.sign_enforced_decision(&canonical);
        let mut file = tempfile::NamedTempFile::new_in(&self.pod_dir)?;
        serde_json::to_writer(
            &mut file,
            &json!({"decision": decision, "signature": signature}),
        )?;
        writeln!(file)?;
        file.as_file().sync_all()?;
        match file.persist_noclobber(dest) {
            Ok(_) => Ok(()),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e.error),
        }
    }
}
