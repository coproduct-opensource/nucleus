//! C2 local-driver conformance. Each scenario owns its node, identity and state.
//! The Firecracker/vsock proof remains a separate required job.
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Deserialize)]
struct Pod {
    id: String,
    name: String,
    parent_pod_id: Option<String>,
}

fn listing(data: &Value) -> Result<Vec<Pod>> {
    Ok(serde_json::from_value(
        data.get("pods").unwrap_or(data).clone(),
    )?)
}

fn verify(
    ids: [&str; 3],
    names: [&str; 3],
    operator: &Value,
    scoped: Option<&Value>,
) -> Result<()> {
    let [a, b, c] = ids;
    ensure!(
        ids.iter().all(|id| !id.trim().is_empty()) && a != b && a != c && b != c,
        "expected three distinct pod IDs"
    );
    let pods = listing(operator)?;
    ensure!(pods.len() == 3, "unexpected operator listing size");
    for ((id, name), parent) in ids.into_iter().zip(names).zip([None, None, Some(a)]) {
        let pod = pods
            .iter()
            .find(|p| p.id == id)
            .context("created pod missing from operator listing")?;
        ensure!(
            pod.name == name && pod.parent_pod_id.as_deref() == parent,
            "incorrect lineage for {name}"
        );
    }
    if let Some(view) = scoped {
        let rows = view
            .get("pods")
            .unwrap_or(view)
            .as_array()
            .context("missing scoped listing")?;
        ensure!(
            rows.len() == 2
                && [a, c]
                    .iter()
                    .all(|id| rows.iter().any(|p| p["id"].as_str() == Some(*id))),
            "expected exactly the caller and its child in the scoped listing"
        );
    }
    Ok(())
}

fn controls() -> Result<()> {
    let check = |parent: &str, view: Value| {
        let op = json!([{"id":"a","name":"A"},{"id":"b","name":"B"},{"id":"c","name":"C","parent_pod_id":parent}]);
        verify(["a", "b", "c"], ["A", "B", "C"], &op, Some(&view))
    };
    let valid = json!({"pods":[{"id":"a"},{"id":"c"}]});
    check("a", valid.clone())?;
    ensure!(check("b", valid).is_err(), "wrong parent passed");
    for bad in [
        json!([]),
        json!([{"id":"a"}]),
        json!([{"id":"a"},{"id":"b"}]),
        json!([{"id":"a"},{"id":"c"},{"id":"b"}]),
    ] {
        ensure!(check("a", bad).is_err(), "invalid scoped listing passed");
    }
    Ok(())
}

struct Bins {
    node: PathBuf,
    cli: PathBuf,
    proxy: PathBuf,
}

fn build(root: &Path) -> Result<Bins> {
    let output = Command::new("cargo")
        .current_dir(root)
        .args([
            "build",
            "--locked",
            "-p",
            "nucleus-node",
            "--features",
            "local-driver",
            "-p",
            "nucleus-cli",
            "-p",
            "nucleus-tool-proxy",
            "--message-format=json-render-diagnostics",
        ])
        .stderr(Stdio::inherit())
        .output()?;
    ensure!(output.status.success(), "C2 binary build failed");
    let mut paths = std::collections::BTreeMap::new();
    for line in std::str::from_utf8(&output.stdout)?.lines() {
        let record: Value = serde_json::from_str(line)?;
        if let (Some(name), Some(file)) = (
            record["target"]["name"].as_str(),
            record["executable"].as_str(),
        ) {
            paths.insert(name.to_owned(), PathBuf::from(file));
        }
    }
    Ok(Bins {
        node: paths.remove("nucleus-node").context("missing node")?,
        cli: paths.remove("nucleus").context("missing CLI")?,
        proxy: paths
            .remove("nucleus-tool-proxy")
            .context("missing proxy")?,
    })
}

struct Node(Child);
impl Node {
    fn stop(&mut self) -> Result<()> {
        if let Some(status) = self.0.try_wait()? {
            bail!("node exited early: {status}");
        }
        ensure!(
            Command::new("/bin/kill")
                .args(["-TERM", &self.0.id().to_string()])
                .status()?
                .success(),
            "cannot request node drain"
        );
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(35) {
            if let Some(status) = self.0.try_wait()? {
                ensure!(status.success(), "node drain failed: {status}");
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        bail!("node drain timed out")
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(Some(_))) {
            return;
        }
        if self.stop().is_ok() || matches!(self.0.try_wait(), Ok(Some(_))) {
            return;
        }
        // Signal the local proxies too, before reaping the process group leader.
        #[cfg(unix)]
        let _ = Command::new("/bin/kill")
            .args(["-TERM", &format!("-{}", self.0.id())])
            .status();
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn local(program: &Path, home: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("RUST_LOG", "error")
        .current_dir(home);
    cmd
}

fn response(cmd: &mut Command) -> Result<Value> {
    let out = cmd.stderr(Stdio::inherit()).output()?;
    ensure!(
        out.status.success(),
        "{} failed with {}",
        cmd.get_program().to_string_lossy(),
        out.status
    );
    serde_json::from_slice(&out.stdout).context("expected JSON response")
}

fn post(proxy: &str, route: &str, body: Value) -> Result<Value> {
    let addr: SocketAddr = proxy
        .strip_prefix("http://")
        .context("expected local HTTP proxy")?
        .parse()?;
    ensure!(addr.ip().is_loopback(), "nonlocal proxy");
    response(Command::new("curl").args([
        "--disable",
        "--noproxy",
        "*",
        "--silent",
        "--fail",
        "--max-time",
        "20",
        "--json",
        &body.to_string(),
        &format!("http://{addr}/v1/pod/{route}"),
    ]))
}

fn scenario(bins: &Bins, scoped: bool) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let work = tmp.path().canonicalize()?;
    // Keep runtime state and audit records outside the pod workspace.
    let workspace = work.join("workspace");
    fs::create_dir(&workspace)?;
    let listen = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let url = format!("https://{listen}");
    let mut cmd = local(&bins.node, &work);
    cmd.current_dir(&workspace);
    // Linux detects MemTotal. Other local hosts need an explicit fixture budget.
    #[cfg(not(target_os = "linux"))]
    cmd.args(["--node-memory-mib", "4096"]);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut node = Node(
        cmd.args(["--listen", &listen.to_string(), "--state-dir"])
            .arg(work.join("state"))
            .args([
                "--driver",
                "local",
                "--allow-local-driver",
                "--root-minter-spiffe-id",
                "spiffe://nucleus.local/ns/default/sa/test-cli",
                "--operator-identity-dir",
            ])
            .arg(work.join("operator"))
            .arg("--tool-proxy-path")
            .arg(&bins.proxy)
            .stdout(Stdio::null())
            .spawn()?,
    );
    let cli = || {
        let mut call = local(&bins.cli, &work);
        call.args([
            "node",
            "--url",
            &url,
            "--tls-cert",
            "operator/cert.pem",
            "--tls-key",
            "operator/key.pem",
            "--trust-bundle",
            "operator/trust-bundle.pem",
        ]);
        call
    };
    let start = Instant::now();
    loop {
        if let Some(status) = node.0.try_wait()? {
            bail!("node startup failed: {status}");
        }
        if work.join("operator/trust-bundle.pem").is_file()
            && cli().arg("health").output()?.status.success()
        {
            break;
        }
        if start.elapsed() > Duration::from_secs(20) {
            bail!("C2 node did not become healthy");
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let names = if scoped {
        ["orch-a", "sibling-b", "child-c"]
    } else {
        ["pod-a", "pod-b", "pod-a-child"]
    };
    let spec = |i: usize| {
        let mut metadata = json!({"name":names[i]});
        let profile = if !scoped {
            "demo"
        } else if i == 0 {
            metadata["labels"] = json!({"enable_pod_mgmt":"true"});
            "orchestrator"
        } else {
            "read-only"
        };
        json!({"apiVersion":"nucleus/v1","kind":"Pod","metadata":metadata,"spec":{
            "work_dir":workspace,"timeout_seconds":120,"policy":{"type":"profile","name":profile},
            "budget_model":{"base_cost_usd":0.000001,"cost_per_second_usd":0.0001},"seccomp":{"mode":"default"}
        }}).to_string()
    };
    let create = |i: usize, parent: Option<&str>| {
        let file = work.join(format!("{i}.yaml"));
        fs::write(&file, spec(i))?;
        let mut call = cli();
        call.arg("create").arg(file);
        if let Some(id) = parent {
            call.args(["--parent-pod-id", id]);
        }
        response(&mut call).with_context(|| format!("creating {}", names[i]))
    };
    let a = create(0, None)?;
    let b = create(1, None)?;
    let aid = a["id"].as_str().context("missing caller ID")?;
    let bid = b["id"].as_str().context("missing sibling ID")?;
    let (child, view) = if scoped {
        let proxy = a["proxy_addr"].as_str().context("missing proxy")?;
        let child = post(
            proxy,
            "create",
            json!({"spec_yaml":spec(2),"reason":"C2 lineage control"}),
        )?;
        (
            child["pod_id"].clone(),
            Some(post(proxy, "list", json!({}))?),
        )
    } else {
        (create(2, Some(aid))?["id"].clone(), None)
    };
    let operator = response(cli().arg("pods"))?;
    verify(
        [aid, bid, child.as_str().context("missing child ID")?],
        names,
        &operator,
        view.as_ref(),
    )?;
    node.stop()
}

pub fn run(root: &Path, self_test: bool) -> Result<()> {
    if self_test {
        controls()?;
    }
    let bins = build(root)?;
    scenario(&bins, false).context("operator-created lineage")?;
    println!("C2 operator-created child and two top-level pods verified");
    scenario(&bins, true).context("proxy-created lineage")?;
    println!("C2 scoped listing includes caller and child and excludes sibling");
    Ok(())
}

#[test]
fn listing_controls() {
    controls().unwrap();
}
