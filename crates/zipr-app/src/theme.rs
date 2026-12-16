use gpui::{Hsla, hsla};

pub struct ZiprPalette;

impl ZiprPalette {
    pub fn canvas_bg() -> Hsla {
        hsla(222.0 / 360.0, 0.22, 0.06, 1.0) // #0D1017 Obsidian
    }
    pub fn panel_bg() -> Hsla {
        hsla(222.0 / 360.0, 0.19, 0.09, 1.0) // #131722
    }
    pub fn elevated_bg() -> Hsla {
        hsla(222.0 / 360.0, 0.17, 0.13, 1.0) // #1A202E
    }
    pub fn border_subtle() -> Hsla {
        hsla(222.0 / 360.0, 0.15, 0.18, 1.0)
    }
    pub fn text_primary() -> Hsla {
        hsla(216.0 / 360.0, 0.20, 0.92, 1.0)
    }
    pub fn text_muted() -> Hsla {
        hsla(218.0 / 360.0, 0.14, 0.58, 1.0)
    }
    pub fn accent_amber() -> Hsla {
        hsla(36.0 / 360.0, 0.92, 0.56, 1.0) // #F5A623
    }
    pub fn accent_cyan() -> Hsla {
        hsla(192.0 / 360.0, 0.85, 0.55, 1.0)
    }
    pub fn success_green() -> Hsla {
        hsla(150.0 / 360.0, 0.65, 0.48, 1.0)
    }
    pub fn row_selected() -> Hsla {
        hsla(216.0 / 360.0, 0.45, 0.18, 1.0)
    }
}
