mod preview_pane;
mod state;
mod theme;
mod workbench;

use std::path::PathBuf;

use gpui::{AppContext, Application, Bounds, TaskExt, WindowBounds, WindowOptions, px, size};
use gpui_component::Root;
use workbench::ZiprWorkbench;

fn main() {
    let initial_archive = std::env::args_os().nth(1).map(PathBuf::from);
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
}
