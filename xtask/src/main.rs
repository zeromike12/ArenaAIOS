//! `xtask` — the canonical ArenaOS engineering command runner.
//!
//! ```text
//! cargo xtask doctor                 # environment report; exit 1 when a gap exists
//! cargo xtask build [--mode image|full]
//! cargo xtask run [--image arenaos.img] [--timeout 30]
//! cargo xtask test --lane quick      # host tests, lints, purity, quick compile
//! cargo xtask test --lane guest      # guest boot of the qualification image only
//! cargo xtask test --lane phase --mode image|full
//! cargo xtask test --lane release    # not implemented (always fails, never green)
//! cargo xtask accept --mode image|full   # phase acceptance: build + gate + archive
//! cargo xtask verify <dir>           # independently verify an archive
//! cargo xtask selftest               # xtask's own negative tests
//! ```
//!
//! Exit status is meaningful everywhere: `0` only for a verified pass, `1` for
//! a gate failure, `2` for usage errors, `3` for "not implemented".

mod build;
mod classify;
mod env;
mod json;
mod pipeline;
mod purity;
mod report;
mod screenshot;
mod sha;
mod sys;
mod verify;
mod vm;

use std::process::ExitCode;

fn main() -> ExitCode {
    // A panic in the runner is a bug, but the runner is also the only thing
    // that writes evidence. Report the location as an annotation so a failing
    // gate can be diagnosed without access to the job log, then still exit
    // non-zero.
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".into());
        let message = info.payload();
        let text = message
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| message.downcast_ref::<String>().map(|s| s.as_str()))
            .unwrap_or("non-string panic payload");
        eprintln!("xtask: PANIC at {location}: {text}");
        crate::sys::annotate("error", &format!("xtask panic at {location}: {text}"));
    }));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("doctor") => pipeline::doctor(),
        Some("build") => pipeline::build(&args[1..]),
        Some("run") => pipeline::run(&args[1..]),
        Some("test") => pipeline::test(&args[1..]),
        Some("accept") => pipeline::accept(&args[1..]),
        Some("verify") => pipeline::verify_cmd(&args[1..]),
        Some("selftest") => pipeline::selftest(),
        Some("-h") | Some("--help") | None => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        Some(other) => {
            eprintln!("xtask: unknown command {other:?}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };
    ExitCode::from(code)
}

fn usage() -> &'static str {
    "ArenaOS xtask — canonical engineering runner\n\
     \n\
     cargo xtask doctor                       inspect environment; exit 1 on gaps\n\
     cargo xtask build [--mode image|full]    build product images (default image)\n\
     cargo xtask run [--image NAME] [--timeout S]  boot the product image in QEMU\n\
     cargo xtask test --lane quick            host tests, lints, purity, quick build\n\
     cargo xtask test --lane guest            qualification image guest boot\n\
     cargo xtask test --lane phase [--mode image|full]  phase gate\n\
     cargo xtask test --lane release          not implemented (exit 3)\n\
     cargo xtask accept [--mode image|full]   phase acceptance + archive\n\
     cargo xtask verify <archive-dir>         verify an extracted archive\n\
     cargo xtask selftest                     xtask negative self-tests\n"
}
