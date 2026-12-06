//! Cargo rustc wrapper for the proof-obligations gate. Only the selected target is inspected.
#![feature(rustc_private)]
extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_middle;

use rustc_driver::{Callbacks, Compilation};
use rustc_hir::{
    Body, Expr, ExprKind, PatKind,
    def::{DefKind, Res},
};
use rustc_interface::interface;
use rustc_middle::ty::{self, Ty, TyCtxt, TypeckResults};
use std::{env, process::ExitCode};

fn scalar(ty: Ty<'_>) -> bool {
    matches!(ty.kind(), ty::Bool | ty::Int(_) | ty::Uint(_))
}

fn local_arithmetic<'tcx>(expr: &'tcx Expr<'tcx>, types: &TypeckResults<'tcx>) -> bool {
    if !scalar(types.expr_ty(expr))
        || !types.expr_adjustments(expr).is_empty()
        || types.type_dependent_def_id(expr.hir_id).is_some()
    {
        return false;
    }
    match &expr.kind {
        ExprKind::Lit(_) => true,
        ExprKind::Path(qpath) => matches!(types.qpath_res(qpath, expr.hir_id), Res::Local(_)),
        ExprKind::Binary(_, lhs, rhs) => {
            local_arithmetic(lhs, types) && local_arithmetic(rhs, types)
        }
        ExprKind::Block(block, _) if block.stmts.is_empty() => {
            block.expr.is_some_and(|tail| local_arithmetic(tail, types))
        }
        _ => false,
    }
}

fn leaf<'tcx>(body: &'tcx Body<'tcx>, types: &TypeckResults<'tcx>) -> bool {
    body.params.iter().all(|param| {
        matches!(param.pat.kind, PatKind::Binding(_, _, _, None)) && scalar(types.pat_ty(param.pat))
    }) && local_arithmetic(body.value, types)
}

struct Probe {
    module_path: String,
    report: std::path::PathBuf,
}

impl Callbacks for Probe {
    fn after_analysis<'tcx>(&mut self, _: &interface::Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        let mut matches = Vec::new();
        for id in tcx.hir_body_owners() {
            if !matches!(tcx.def_kind(id), DefKind::Fn | DefKind::AssocFn)
                || tcx.def_path_str(id) != self.module_path
            {
                continue;
            }
            let span = tcx.hir_span_with_body(tcx.local_def_id_to_hir_id(id));
            let snippet = tcx.sess.source_map().span_to_snippet(span).ok();
            let body = tcx.hir_body_owned_by(id);
            let eligible = !span.from_expansion() && leaf(body, tcx.typeck(id));
            let types = tcx.typeck(id);
            let signature = body
                .params
                .iter()
                .map(|p| types.pat_ty(p.pat))
                .chain(std::iter::once(types.expr_ty_adjusted(body.value)))
                .map(|t| t.to_string())
                .collect::<Vec<_>>()
                .join(",");
            matches.push((eligible, signature, snippet));
        }
        // Only the unique typed item can supply the token stream to compare with the registry.
        let report = match matches.as_slice() {
            [] => "absent".to_owned(),
            [(true, signature, Some(source))] => format!("eligible\n{signature}\n{source}"),
            _ => "ineligible".to_owned(),
        };
        std::fs::write(&self.report, report).expect("writing compiled mirror observation");
        Compilation::Continue
    }
}

fn main() -> ExitCode {
    use std::os::unix::process::CommandExt;
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    let Some(index) = args.iter().position(|s| {
        s.to_str()
            .is_some_and(|v| v.starts_with("--mirror-report="))
    }) else {
        panic!(
            "could not invoke rustc: {}",
            std::process::Command::new(&args[0]).args(&args[1..]).exec()
        );
    };
    let option = args.remove(index).into_string().unwrap();
    let report = std::path::PathBuf::from(option.strip_prefix("--mirror-report=").unwrap());
    let Ok(module_path) = env::var("NUCLEUS_MIRROR_ITEM") else {
        return ExitCode::FAILURE;
    };
    let args: Vec<_> = args
        .into_iter()
        .map(|s| s.into_string().expect("non-UTF8 rustc argument"))
        .collect();
    rustc_driver::catch_with_exit_code(|| {
        rustc_driver::run_compiler(
            &args,
            &mut Probe {
                module_path,
                report,
            },
        );
    })
}
