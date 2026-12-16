//! Exercise the host byte ceiling through the admitted cell's ordinary relay.
use super::*;
use std::sync::atomic::Ordering;

pub(super) async fn exercise(node: &Node, proxy: &str, pod: Uuid) -> Result<()> {
    let before = node.calls.load(Ordering::SeqCst);
    let proxy = proxy.strip_prefix("http://").unwrap_or(proxy);
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?
        .post(format!("http://{proxy}/v1/egress/receipt-fixture/echo"))
        .header("x-nucleus-approval-wait-seconds", "0")
        .body("eval-cell fixture")
        .send()
        .await?;
    let status = response.status();
    let detail = response.text().await?;
    ensure!(
        status.is_client_error() && detail.contains("egress budget exhausted (egress.max_bytes)"),
        "expected the host byte ceiling to refuse the relay: {status} {detail}"
    );
    ensure!(
        node.calls.load(Ordering::SeqCst) == before,
        "eval-cell request reached the fixture"
    );
    let journal = node
        .state
        .join("pods")
        .join(pod.to_string())
        .join(live_boot::EVAL_CELL_HOST_DECISIONS);
    // The broker may finish sending its reply just before publishing its observation.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match std::fs::read(&journal) {
                Ok(bytes) => {
                    let record: serde_json::Value = serde_json::from_slice(&bytes)?;
                    let d = &record["decision"];
                    ensure!(
                        d["pod_id"] == pod.to_string()
                            && d["operation"] == "web_fetch"
                            && d["refusal_gate"] == "byte_ceiling"
                            && d["host"] == "denied"
                            && d["enforced"] == "denied"
                            && record["signature"].is_string(),
                        "unexpected eval-cell decision"
                    );
                    return Ok::<_, anyhow::Error>(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(e) => return Err(e.into()),
            }
        }
    })
    .await
    .context("waiting for the signed eval-cell decision")??;
    Ok(())
}
