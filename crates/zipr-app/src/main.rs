mod preview_pane;
mod state;
mod theme;
mod workbench;

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::ExitCode;

use gpui::{AppContext, Application, Bounds, TaskExt, WindowBounds, WindowOptions, px, size};
use gpui_component::Root;
use workbench::ZiprWorkbench;
use zipr_core::{IntegrationConfig, IntegrationOptions, IntegrationReport, ZIPR_VERSION};

fn print_integration_report(heading: &str, report: &IntegrationReport) {
    println!("{heading}");
    for action in &report.actions {
        println!("  [ok] {action}");
    }
    for warning in &report.warnings {
        eprintln!("  [warn] {warning}");
    }
    for detail in &report.status.details {
        println!("  [info] {detail}");
    }
}

fn run_setup_flag() -> ExitCode {
    let opts = IntegrationOptions::default();
    match zipr_core::apply_integration(&opts) {
        Ok(report) => {
            print_integration_report("zipR system integration applied.", &report);
            let cfg = IntegrationConfig {
                prompted: true,
                version: ZIPR_VERSION.to_string(),
                context_menu: opts.context_menu,
                file_associations: opts.file_associations,
                add_to_path: opts.add_to_path,
                desktop_entry: opts.desktop_entry,
            };
            if let Err(e) = cfg.save() {
                eprintln!("zipr-gui --setup failed to save config: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("zipr-gui --setup failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_uninstall_flag() -> ExitCode {
    match zipr_core::remove_integration() {
        Ok(report) => {
            print_integration_report("zipR system integration removed.", &report);
            let cfg = IntegrationConfig {
                prompted: true,
                version: ZIPR_VERSION.to_string(),
                context_menu: false,
                file_associations: false,
                add_to_path: false,
                desktop_entry: false,
            };
            if let Err(e) = cfg.save() {
                eprintln!("zipr-gui --uninstall failed to save config: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("zipr-gui --uninstall failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let first_arg = std::env::args_os().nth(1);
    match first_arg.as_deref().and_then(OsStr::to_str) {
        Some("--setup") => return run_setup_flag(),
        Some("--uninstall") => return run_uninstall_flag(),
        _ => {}
    }

    let initial_archive = first_arg
        .filter(|arg| arg.to_str().is_none_or(|s| !s.starts_with("--")))
        .map(PathBuf::from);
    let app: Application = gpui_platform::application();
    app.run(move |cx| {
        gpui_component::init(cx);
        let bounds = Bounds::centered(None, size(px(1280.0), px(820.0)), cx);
        let opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            ..Default::default()
        };
        cx.open_window(opts, move |window, cx| {
            let workbench = cx.new(|cx| ZiprWorkbench::new(initial_archive.clone(), window, cx));
            cx.new(|cx| Root::new(workbench, window, cx))
        })
        .detach_and_log_err(cx);
    });
    ExitCode::SUCCESS
}
