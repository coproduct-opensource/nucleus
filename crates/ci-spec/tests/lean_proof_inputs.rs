use std::{fs, path::Path, process::Command};

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn step(workflow_path: &str, job_id: &str, step_name: &str) -> String {
    let text = fs::read_to_string(root().join(workflow_path)).unwrap();
    let workflow = ci_spec::loader::parse_workflow(workflow_path, &text).unwrap();
    let job = workflow.jobs.iter().find(|job| job.id == job_id).unwrap();
    let position = job
        .steps
        .iter()
        .position(|step| step.name == step_name)
        .unwrap();
    let save = job
        .steps
        .iter()
        .position(|step| step.name == "Save Lake build output")
        .unwrap();
    assert!(position < save, "cache publication precedes {step_name}");
    job.steps[position].run.clone().unwrap()
}

fn passes(script: &str, dir: &Path) -> bool {
    Command::new("bash")
        .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", script])
        .current_dir(dir)
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
fn aeneas_proof_scan_requires_every_declared_input() {
    let script = step(
        ".github/workflows/aeneas.yml",
        "aeneas-translate",
        "Reject sorry (proof holes)",
    );
    let source = root().join("crates/portcullis-core/lean");
    let fixture = tempfile::tempdir().unwrap();
    let dir = fixture.path();
    for entry in source.read_dir().unwrap() {
        let entry = entry.unwrap();
        if entry.path().extension().is_some_and(|ext| ext == "lean") {
            fs::copy(entry.path(), dir.join(entry.file_name())).unwrap();
        }
    }
    let generated = dir.join("generated/PortcullisCore");
    fs::create_dir_all(&generated).unwrap();
    for file in ["FunsExternal.lean", "CoreFuns.lean"] {
        fs::copy(
            source.join("generated/PortcullisCore").join(file),
            generated.join(file),
        )
        .unwrap();
    }

    assert!(passes(&script, dir));
    assert!(!passes(&format!("grep() {{ return 2; }}\n{script}"), dir));
    let proof = generated.join("CoreFuns.lean");
    fs::write(&proof, "theorem fixture : True := by sorry\n").unwrap();
    assert!(!passes(&script, dir));
    fs::write(&proof, "").unwrap();
    assert!(!passes(&script, dir));
    fs::remove_file(proof).unwrap();
    assert!(!passes(&script, dir));
}

#[test]
fn uniform_spine_rejects_missing_proof_and_failed_scans() {
    let workflow = ".github/workflows/uniform-primitive-lean.yml";
    let job = "uniform-primitive-lean";
    let hole_guard = step(
        workflow,
        job,
        "Reject sorry / admit (the spine must stay sorry-free)",
    );
    let axiom_guard = step(
        workflow,
        job,
        "Axiom ratchet (layer-bridge count = distance-to-done; may only drop)",
    );
    let fixture = tempfile::tempdir().unwrap();
    let dir = fixture.path();
    let proof = dir.join("UniformPrimitive.lean");
    fs::write(dir.join(".uniform-primitive-axiom-baseline"), "0\n").unwrap();

    assert!(!passes(&hole_guard, dir));
    fs::write(&proof, "").unwrap();
    assert!(!passes(&hole_guard, dir));
    fs::write(&proof, "theorem fixture : True := True.intro\n").unwrap();
    for guard in [&hole_guard, &axiom_guard] {
        assert!(passes(guard, dir));
        assert!(!passes(&format!("grep() {{ return 2; }}\n{guard}"), dir));
    }
    fs::write(&proof, "theorem fixture : True := by\n  admit\n").unwrap();
    assert!(!passes(&hole_guard, dir));
    fs::write(&proof, "axiom added : True\n").unwrap();
    assert!(!passes(&axiom_guard, dir));
}
