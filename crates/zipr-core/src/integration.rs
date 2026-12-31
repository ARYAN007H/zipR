//! Cross-platform, zero-admin OS integration for zipR.
//!
//! All operations target per-user locations only (XDG user directories on Linux,
//! `~/Library/Services` and user shell profiles on macOS, `HKCU` on Windows) so
//! no root, `sudo`, or UAC elevation is ever required.
//!
//! CLI argument ordering note: `zipr pack` (`zipr a`) takes `<SOURCE>` FIRST
//! and `<DEST>` SECOND (`zipr a <src> <dest>`).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{Result, ZiprError};

/// Reverse-DNS application identifier shared across desktop entries and bundles.
pub const ZIPR_APP_ID: &str = "io.github.aryan007h.zipr";

/// Crate/workspace version embedded at compile time.
pub const ZIPR_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Clean geometric zipper/archive SVG icon using zipR brand colors:
/// `#26398C` rounded square background, `#E8B55A` zipper teeth/slider, `#F05A37` accent tab.
pub const ZIPR_ICON_SVG: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256" role="img" aria-label="zipR">
  <rect x="16" y="16" width="224" height="224" rx="48" ry="48" fill="#26398C"/>
  <rect x="116" y="28" width="24" height="200" rx="4" fill="#1B2966"/>
  <g fill="#E8B55A">
    <rect x="104" y="42" width="24" height="10" rx="3"/>
    <rect x="128" y="56" width="24" height="10" rx="3"/>
    <rect x="104" y="70" width="24" height="10" rx="3"/>
    <rect x="128" y="84" width="24" height="10" rx="3"/>
    <rect x="104" y="98" width="24" height="10" rx="3"/>
    <rect x="128" y="112" width="24" height="10" rx="3"/>
    <rect x="104" y="196" width="24" height="10" rx="3"/>
    <rect x="128" y="210" width="24" height="10" rx="3"/>
    <rect x="98" y="128" width="60" height="36" rx="10"/>
    <rect x="114" y="138" width="28" height="16" rx="5" fill="#26398C"/>
  </g>
  <rect x="108" y="158" width="40" height="52" rx="12" fill="#F05A37"/>
  <rect x="120" y="176" width="16" height="20" rx="6" fill="#26398C"/>
</svg>
"##;

/// Safe archive, installer, and disk-image extensions registered by zipR.
/// Deliberately excludes executable/library formats (`.exe`, `.dll`, `.elf`, `.bin`, `.dylib`).
pub const ARCHIVE_EXTENSIONS: &[&str] = &[
    ".zipr",
    ".zip",
    ".7z",
    ".rar",
    ".tar",
    ".tgz",
    ".tbz2",
    ".txz",
    ".tzst",
    ".gz",
    ".bz2",
    ".xz",
    ".zst",
    ".lz4",
    ".lzma",
    ".br",
    ".cab",
    ".iso",
    ".dmg",
    ".wim",
    ".xar",
    ".cpio",
    ".arj",
    ".lzh",
    ".lha",
    ".chm",
    ".nsis",
    ".rpm",
    ".deb",
    ".vhd",
    ".vhdx",
    ".vmdk",
    ".vdi",
    ".qcow2",
    ".sqfs",
    ".squashfs",
    ".001",
];

/// Linux MIME types declared in `zipr.desktop` and Dolphin service menus.
pub const ARCHIVE_MIME_TYPES: &[&str] = &[
    "application/x-zipr",
    "application/zip",
    "application/x-7z-compressed",
    "application/vnd.rar",
    "application/x-rar-compressed",
    "application/x-tar",
    "application/gzip",
    "application/x-compressed-tar",
    "application/x-xz-compressed-tar",
    "application/x-zstd-compressed-tar",
    "application/x-bzip-compressed-tar",
    "application/x-bzip2",
    "application/x-xz",
    "application/zstd",
    "application/x-lz4",
    "application/x-lzma",
    "application/vnd.ms-cab-compressed",
    "application/x-cd-image",
    "application/x-apple-diskimage",
    "application/x-ms-wim",
    "application/x-xar",
    "application/x-cpio",
    "application/x-arj",
    "application/x-lha",
    "application/vnd.ms-htmlhelp",
    "application/x-rpm",
    "application/vnd.debian.binary-package",
];

const PATH_BLOCK_START: &str = "# >>> zipR PATH >>>";
const PATH_BLOCK_END: &str = "# <<< zipR PATH <<<";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// User-selected OS integration components to install or update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationOptions {
    pub context_menu: bool,
    pub file_associations: bool,
    pub add_to_path: bool,
    pub desktop_entry: bool,
}

impl Default for IntegrationOptions {
    fn default() -> Self {
        Self {
            context_menu: true,
            file_associations: true,
            add_to_path: true,
            desktop_entry: true,
        }
    }
}

fn default_version() -> String {
    ZIPR_VERSION.to_string()
}

/// Persisted first-run prompt state and chosen OS integration preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationConfig {
    #[serde(default)]
    pub prompted: bool,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub context_menu: bool,
    #[serde(default)]
    pub file_associations: bool,
    #[serde(default)]
    pub add_to_path: bool,
    #[serde(default)]
    pub desktop_entry: bool,
}

impl Default for IntegrationConfig {
    fn default() -> Self {
        Self {
            prompted: false,
            version: ZIPR_VERSION.to_string(),
            context_menu: false,
            file_associations: false,
            add_to_path: false,
            desktop_entry: false,
        }
    }
}

impl IntegrationConfig {
    /// Returns the per-user config JSON path for the current platform:
    /// - Linux: `$XDG_CONFIG_HOME/zipr/config.json` or `~/.config/zipr/config.json`
    /// - macOS: `~/Library/Application Support/zipR/config.json`
    /// - Windows: `%APPDATA%\zipR\config.json`
    pub fn config_path() -> Option<PathBuf> {
        #[cfg(target_os = "macos")]
        {
            home_dir().map(|h| {
                h.join("Library")
                    .join("Application Support")
                    .join("zipR")
                    .join("config.json")
            })
        }
        #[cfg(target_os = "windows")]
        {
            let base = std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .filter(|p| !p.as_os_str().is_empty())
                .or_else(|| {
                    std::env::var_os("USERPROFILE")
                        .map(PathBuf::from)
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(|h| h.join("AppData").join("Roaming"))
                })?;
            Some(base.join("zipR").join("config.json"))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| home_dir().map(|h| h.join(".config")))?;
            Some(base.join("zipr").join("config.json"))
        }
    }

    /// Loads saved config from disk, returning `Default` (`prompted: false`) when missing or corrupt.
    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    /// Atomically writes config JSON to disk (temp file in same directory + sync + rename).
    pub fn save(&self) -> Result<()> {
        let path = Self::config_path().ok_or_else(|| {
            ZiprError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "could not determine per-user zipR config directory",
            ))
        })?;
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| ZiprError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        bytes.push(b'\n');
        atomic_write_with_mode(&path, &bytes, None)
    }
}

fn static_platform_str(s: &str) -> &'static str {
    match s {
        "linux" => "linux",
        "macos" => "macos",
        "windows" => "windows",
        "ios" => "ios",
        "android" => "android",
        "freebsd" => "freebsd",
        "dragonfly" => "dragonfly",
        "openbsd" => "openbsd",
        "netbsd" => "netbsd",
        "solaris" => "solaris",
        "illumos" => "illumos",
        "haiku" => "haiku",
        "aix" => "aix",
        "hurd" => "hurd",
        _ => "unknown",
    }
}

/// Snapshot of currently detected OS integration state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IntegrationStatus {
    pub platform: &'static str,
    pub context_menu: bool,
    pub file_associations: bool,
    pub desktop_entry: bool,
    pub in_path: bool,
    pub cli_path: Option<PathBuf>,
    pub gui_path: Option<PathBuf>,
    pub details: Vec<String>,
}

impl<'de> Deserialize<'de> for IntegrationStatus {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct IntegrationStatusDe {
            platform: String,
            context_menu: bool,
            file_associations: bool,
            desktop_entry: bool,
            in_path: bool,
            cli_path: Option<PathBuf>,
            gui_path: Option<PathBuf>,
            details: Vec<String>,
        }

        let raw = IntegrationStatusDe::deserialize(deserializer)?;
        Ok(Self {
            platform: static_platform_str(&raw.platform),
            context_menu: raw.context_menu,
            file_associations: raw.file_associations,
            desktop_entry: raw.desktop_entry,
            in_path: raw.in_path,
            cli_path: raw.cli_path,
            gui_path: raw.gui_path,
            details: raw.details,
        })
    }
}

/// Result summary returned by [`apply_integration`] and [`remove_integration`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationReport {
    pub actions: Vec<String>,
    pub warnings: Vec<String>,
    pub status: IntegrationStatus,
}

// ---------------------------------------------------------------------------
// Pure cross-platform validation, escaping, and template generators
// ---------------------------------------------------------------------------

/// Validates an executable or directory path before embedding it into scripts,
/// `.desktop` files, plists, shell profiles, or registry entries.
pub fn validate_exe_path(path: &Path) -> Result<String> {
    let s = path.to_str().ok_or_else(|| {
        ZiprError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path is not valid UTF-8: {}", path.display()),
        ))
    })?;
    if s.is_empty() {
        return Err(ZiprError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must not be empty",
        )));
    }
    if s.chars()
        .any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control())
    {
        return Err(ZiprError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains forbidden control characters",
        )));
    }
    Ok(s.to_owned())
}

/// Escapes XML special characters (`&`, `<`, `>`, `"`, `'`) for SVG, MIME XML, and plists.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Single-quotes an arbitrary string for safe POSIX `sh`/`bash`/`zsh` evaluation.
pub fn sh_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Quotes an argument for a Freedesktop `.desktop` `Exec=` line.
/// Escapes `\`, `"`, `` ` ``, `$` inside double quotes and doubles `%` to `%%`
/// so literal percent signs are never misread as Desktop Entry field codes.
pub fn desktop_exec_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' | '"' | '`' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Returns a POSIX `sh` snippet that extracts the archive stem from shell variable `var`
/// into `stem`, stripping compound `.tar.*` suffixes as well as single extensions, and
/// falling back to `<basename>_extracted` for dotfiles or extensionless filenames.
pub fn strip_archive_stem_expr(var: &str) -> String {
    format!(
        "_zipr_base=\"${{{var}##*/}}\"; \
case \"$_zipr_base\" in \
*.tar.gz|*.tar.bz2|*.tar.xz|*.tar.zst|*.tar.lzma|*.tar.lz4|*.tar.br) \
stem=\"${{_zipr_base%.*}}\"; stem=\"${{stem%.*}}\" ;; \
*.*) stem=\"${{_zipr_base%.*}}\" ;; \
*) stem=\"${{_zipr_base}}_extracted\" ;; \
esac; \
if [ -z \"$stem\" ] || [ \"$stem\" = \"$_zipr_base\" ]; then stem=\"${{_zipr_base}}_extracted\"; fi"
    )
}

/// Builds the Freedesktop application entry `~/.local/share/applications/zipr.desktop`.
pub fn build_linux_desktop_entry(gui_path: &str) -> String {
    let exec_gui = desktop_exec_quote(gui_path);
    let mimes = ARCHIVE_MIME_TYPES.join(";");
    format!(
        "[Desktop Entry]\n\
Type=Application\n\
Name=zipR\n\
GenericName=Archive Manager\n\
Comment=Fast cross-platform archive manager supporting .zipr, .zip, .7z, .rar, and disk images\n\
Exec={exec_gui} %f\n\
Icon=zipr\n\
Terminal=false\n\
StartupNotify=true\n\
StartupWMClass=zipr-gui\n\
Categories=Utility;Archiving;Compression;\n\
Keywords=archive;zip;zipr;7z;rar;tar;compress;extract;\n\
MimeType={mimes};\n"
    )
}

/// Builds the Freedesktop shared-mime-info XML declaring `application/x-zipr` (`*.zipr`).
pub fn build_linux_mime_xml() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n\
  <mime-type type=\"application/x-zipr\">\n\
    <comment>zipR Parallel Archive</comment>\n\
    <icon name=\"zipr\"/>\n\
    <glob pattern=\"*.zipr\"/>\n\
  </mime-type>\n\
</mime-info>\n"
        .to_string()
}

/// Builds a single-line POSIX `sh` script for `sh -c <script> zipr %F` actions.
/// Positional arguments (`"$@"`) carry selected file paths safely without interpolation.
fn posix_extract_here_script(cli_path: &str) -> String {
    let cli = sh_single_quote(cli_path);
    format!(
        "cli={cli}; \
for f in \"$@\"; do \
dir=\"${{f%/*}}\"; \
[ \"$dir\" = \"$f\" ] && dir=\".\"; \
[ -z \"$dir\" ] && dir=\"/\"; \
\"$cli\" x \"$f\" -o \"$dir\" || {{ command -v notify-send >/dev/null 2>&1 && notify-send -u critical \"zipR\" \"Extraction failed: ${{f##*/}}\"; exit 1; }}; \
done"
    )
}

fn posix_extract_subfolder_script(cli_path: &str) -> String {
    let cli = sh_single_quote(cli_path);
    let stem_expr = strip_archive_stem_expr("f");
    format!(
        "cli={cli}; \
for f in \"$@\"; do \
dir=\"${{f%/*}}\"; \
[ \"$dir\" = \"$f\" ] && dir=\".\"; \
[ -z \"$dir\" ] && dir=\"/\"; \
{stem_expr}; \
out=\"$dir/$stem\"; \
[ \"$dir\" = \"/\" ] && out=\"/$stem\"; \
\"$cli\" x \"$f\" -o \"$out\" || {{ command -v notify-send >/dev/null 2>&1 && notify-send -u critical \"zipR\" \"Extraction failed: ${{f##*/}}\"; exit 1; }}; \
done"
    )
}

fn posix_verify_script(cli_path: &str) -> String {
    let cli = sh_single_quote(cli_path);
    format!(
        "cli={cli}; \
for f in \"$@\"; do \
if \"$cli\" t \"$f\" >/dev/null 2>&1; then \
command -v notify-send >/dev/null 2>&1 && notify-send \"zipR\" \"Verified OK: ${{f##*/}}\"; \
else \
command -v notify-send >/dev/null 2>&1 && notify-send -u critical \"zipR\" \"Integrity check failed: ${{f##*/}}\"; \
exit 1; \
fi; \
done"
    )
}

fn posix_compress_script(cli_path: &str, ext: &str) -> String {
    let cli = sh_single_quote(cli_path);
    let ext_q = sh_single_quote(ext);
    format!(
        "cli={cli}; \
for f in \"$@\"; do \
src=\"${{f%/}}\"; \
[ -z \"$src\" ] && src=\"/\"; \
\"$cli\" a \"$src\" \"${{src}}\"{ext_q} || {{ command -v notify-send >/dev/null 2>&1 && notify-send -u critical \"zipR\" \"Compression failed: ${{src##*/}}\"; exit 1; }}; \
done"
    )
}

/// Builds the KDE Dolphin service menu (`zipr.desktop`) for Plasma 5 and Plasma 6.
/// Contains Open with zipR, Extract Here, Extract to Subfolder, Verify Integrity,
/// Compress to .zip, and Compress to .zipr actions inside a `zipR` submenu.
pub fn build_dolphin_service_menu(cli_path: &str, gui_path: &str) -> String {
    let mimes = ARCHIVE_MIME_TYPES.join(";");
    let open_exec = format!("{} %F", desktop_exec_quote(gui_path));
    let extract_here_exec = format!(
        "/bin/sh -c {} zipr %F",
        desktop_exec_quote(&posix_extract_here_script(cli_path))
    );
    let extract_sub_exec = format!(
        "/bin/sh -c {} zipr %F",
        desktop_exec_quote(&posix_extract_subfolder_script(cli_path))
    );
    let verify_exec = format!(
        "/bin/sh -c {} zipr %F",
        desktop_exec_quote(&posix_verify_script(cli_path))
    );
    let zip_exec = format!(
        "/bin/sh -c {} zipr %F",
        desktop_exec_quote(&posix_compress_script(cli_path, ".zip"))
    );
    let zipr_exec = format!(
        "/bin/sh -c {} zipr %F",
        desktop_exec_quote(&posix_compress_script(cli_path, ".zipr"))
    );

    format!(
        "[Desktop Entry]\n\
Type=Service\n\
X-KDE-ServiceTypes=KonqPopupMenu/Plugin\n\
MimeType={mimes};\n\
X-KDE-Submenu=zipR\n\
Icon=zipr\n\
Actions=OpenZipr;ExtractHere;ExtractSubfolder;VerifyIntegrity;CompressZip;CompressZipr;\n\
\n\
[Desktop Action OpenZipr]\n\
Name=Open with zipR\n\
Icon=zipr\n\
Exec={open_exec}\n\
\n\
[Desktop Action ExtractHere]\n\
Name=Extract Here\n\
Icon=archive-extract\n\
Exec={extract_here_exec}\n\
\n\
[Desktop Action ExtractSubfolder]\n\
Name=Extract to Subfolder\n\
Icon=archive-extract\n\
Exec={extract_sub_exec}\n\
\n\
[Desktop Action VerifyIntegrity]\n\
Name=Verify Integrity\n\
Icon=dialog-ok-apply\n\
Exec={verify_exec}\n\
\n\
[Desktop Action CompressZip]\n\
Name=Compress to .zip\n\
Icon=archive-insert\n\
Exec={zip_exec}\n\
\n\
[Desktop Action CompressZipr]\n\
Name=Compress to .zipr\n\
Icon=zipr\n\
Exec={zipr_exec}\n"
    )
}

/// Builds a Nemo `.nemo_action` file definition.
/// Pass `extensions: None` to match any file or folder (`Extensions=any;`).
pub fn build_nemo_action(
    name: &str,
    comment: &str,
    exec: &str,
    extensions: Option<&[&str]>,
    selection: &str,
    icon_name: &str,
) -> String {
    let ext_value = match extensions {
        Some(list) if !list.is_empty() => {
            let mut joined = String::new();
            for ext in list {
                let clean = ext.trim_start_matches('.');
                if !clean.is_empty() {
                    joined.push_str(clean);
                    joined.push(';');
                }
            }
            if joined.is_empty() {
                "any;".to_string()
            } else {
                joined
            }
        }
        _ => "any;".to_string(),
    };
    format!(
        "[Nemo Action]\n\
Active=true\n\
Name={name}\n\
Comment={comment}\n\
Exec={exec}\n\
Icon-Name={icon_name}\n\
Selection={selection}\n\
Extensions={ext_value}\n\
Quote=double\n\
EscapeSpaces=false\n"
    )
}

/// Builds a safe Nautilus script that iterates `$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS`
/// line-by-line via `while IFS= read -r f` (never interpolating paths into `sh -c`).
pub fn build_nautilus_script(body: &str) -> String {
    build_file_manager_script("NAUTILUS_SCRIPT_SELECTED_FILE_PATHS", body)
}

fn build_file_manager_script(env_var: &str, body: &str) -> String {
    let trimmed = body.trim_matches('\n');
    format!(
        "#!/bin/sh\n\
set -eu\n\
printf '%s\\n' \"${{{env_var}:-}}\" | while IFS= read -r f; do\n\
  [ -n \"$f\" ] || continue\n\
{trimmed}\n\
done\n"
    )
}

/// Builds the `Contents/Info.plist` for a macOS Finder Quick Action `.workflow` bundle.
pub fn build_macos_workflow_plist(name: &str) -> String {
    let escaped_name = xml_escape(name);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>NSServices</key>\n\
  <array>\n\
    <dict>\n\
      <key>NSBackgroundColorName</key>\n\
      <string>background</string>\n\
      <key>NSIconName</key>\n\
      <string>NSActionTemplate</string>\n\
      <key>NSMenuItem</key>\n\
      <dict>\n\
        <key>default</key>\n\
        <string>{escaped_name}</string>\n\
      </dict>\n\
      <key>NSMessage</key>\n\
      <string>runWorkflowAsService</string>\n\
      <key>NSRequiredContext</key>\n\
      <dict>\n\
        <key>NSApplicationIdentifier</key>\n\
        <string>com.apple.finder</string>\n\
      </dict>\n\
      <key>NSSendFileTypes</key>\n\
      <array>\n\
        <string>public.item</string>\n\
      </array>\n\
    </dict>\n\
  </array>\n\
</dict>\n\
</plist>\n"
    )
}

/// Builds the `Contents/document.wflow` plist for a macOS Automator Quick Action
/// invoking `Run Shell Script` with `inputMethod = 1` (selected paths passed as `"$@"`).
pub fn build_macos_workflow_wflow(script: &str) -> String {
    let escaped_script = xml_escape(script);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>AMApplicationBuild</key>\n\
  <string>523</string>\n\
  <key>AMApplicationVersion</key>\n\
  <string>2.10</string>\n\
  <key>AMDocumentVersion</key>\n\
  <string>2</string>\n\
  <key>actions</key>\n\
  <array>\n\
    <dict>\n\
      <key>action</key>\n\
      <dict>\n\
        <key>AMAccepts</key>\n\
        <dict>\n\
          <key>Container</key>\n\
          <string>List</string>\n\
          <key>Optional</key>\n\
          <true/>\n\
          <key>Types</key>\n\
          <array>\n\
            <string>com.apple.cocoa.string</string>\n\
          </array>\n\
        </dict>\n\
        <key>AMActionVersion</key>\n\
        <string>2.0.3</string>\n\
        <key>AMParameterProperties</key>\n\
        <dict>\n\
          <key>COMMAND_STRING</key>\n\
          <dict/>\n\
          <key>CheckedForUserDefaultShell</key>\n\
          <dict/>\n\
          <key>inputMethod</key>\n\
          <dict/>\n\
          <key>shell</key>\n\
          <dict/>\n\
          <key>source</key>\n\
          <dict/>\n\
        </dict>\n\
        <key>AMProvides</key>\n\
        <dict>\n\
          <key>Container</key>\n\
          <string>List</string>\n\
          <key>Types</key>\n\
          <array>\n\
            <string>com.apple.cocoa.string</string>\n\
          </array>\n\
        </dict>\n\
        <key>ActionBundlePath</key>\n\
        <string>/System/Library/Automator/Run Shell Script.action</string>\n\
        <key>ActionName</key>\n\
        <string>Run Shell Script</string>\n\
        <key>ActionParameters</key>\n\
        <dict>\n\
          <key>COMMAND_STRING</key>\n\
          <string>{escaped_script}</string>\n\
          <key>CheckedForUserDefaultShell</key>\n\
          <true/>\n\
          <key>inputMethod</key>\n\
          <integer>1</integer>\n\
          <key>shell</key>\n\
          <string>/bin/sh</string>\n\
          <key>source</key>\n\
          <string></string>\n\
        </dict>\n\
        <key>BundleIdentifier</key>\n\
        <string>com.apple.RunShellScript</string>\n\
        <key>CFBundleVersion</key>\n\
        <string>2.0.3</string>\n\
        <key>CanShowSelectedItemsWhenRun</key>\n\
        <false/>\n\
        <key>CanShowWhenRun</key>\n\
        <true/>\n\
        <key>Category</key>\n\
        <array>\n\
          <string>AMCategoryUtilities</string>\n\
        </array>\n\
        <key>Class Name</key>\n\
        <string>RunShellScriptAction</string>\n\
        <key>InputUUID</key>\n\
        <string>E3A7F2D1-4B6C-4D8E-9A0B-1C2D3E4F5A01</string>\n\
        <key>Keywords</key>\n\
        <array>\n\
          <string>Shell</string>\n\
          <string>Script</string>\n\
          <string>Command</string>\n\
          <string>Run</string>\n\
          <string>Unix</string>\n\
        </array>\n\
        <key>OutputUUID</key>\n\
        <string>E3A7F2D1-4B6C-4D8E-9A0B-1C2D3E4F5A02</string>\n\
        <key>UUID</key>\n\
        <string>E3A7F2D1-4B6C-4D8E-9A0B-1C2D3E4F5A03</string>\n\
        <key>isViewVisible</key>\n\
        <integer>1</integer>\n\
        <key>location</key>\n\
        <string>309.000000:253.000000</string>\n\
        <key>nibPath</key>\n\
        <string>/System/Library/Automator/Run Shell Script.action/Contents/Resources/Base.lproj/main.nib</string>\n\
      </dict>\n\
      <key>isViewVisible</key>\n\
      <integer>1</integer>\n\
    </dict>\n\
  </array>\n\
  <key>connectors</key>\n\
  <dict/>\n\
  <key>workflowMetaData</key>\n\
  <dict>\n\
    <key>applicationBundleID</key>\n\
    <string>com.apple.finder</string>\n\
    <key>applicationBundleIDsByPath</key>\n\
    <dict>\n\
      <key>/System/Library/CoreServices/Finder.app</key>\n\
      <string>com.apple.finder</string>\n\
    </dict>\n\
    <key>applicationPath</key>\n\
    <string>/System/Library/CoreServices/Finder.app</string>\n\
    <key>applicationPaths</key>\n\
    <array>\n\
      <string>/System/Library/CoreServices/Finder.app</string>\n\
    </array>\n\
    <key>inputTypeIdentifier</key>\n\
    <string>com.apple.Automator.fileSystemObject</string>\n\
    <key>outputTypeIdentifier</key>\n\
    <string>com.apple.Automator.nothing</string>\n\
    <key>presentationMode</key>\n\
    <integer>15</integer>\n\
    <key>processesInput</key>\n\
    <integer>0</integer>\n\
    <key>serviceApplicationBundleID</key>\n\
    <string>com.apple.finder</string>\n\
    <key>serviceApplicationPath</key>\n\
    <string>/System/Library/CoreServices/Finder.app</string>\n\
    <key>serviceInputTypeIdentifier</key>\n\
    <string>com.apple.Automator.fileSystemObject</string>\n\
    <key>serviceOutputTypeIdentifier</key>\n\
    <string>com.apple.Automator.nothing</string>\n\
    <key>serviceProcessesInput</key>\n\
    <integer>0</integer>\n\
    <key>systemImageName</key>\n\
    <string>NSActionTemplate</string>\n\
    <key>useAutomaticInputType</key>\n\
    <integer>0</integer>\n\
    <key>workflowTypeIdentifier</key>\n\
    <string>com.apple.Automator.servicesMenu</string>\n\
  </dict>\n\
</dict>\n\
</plist>\n"
    )
}

/// Removes any matched `# >>> zipR PATH >>>` ... `# <<< zipR PATH <<<` block from a shell profile.
/// Unclosed start markers are preserved verbatim so user shell configs are never truncated.
pub fn strip_path_block(existing: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut block_buf: Vec<&str> = Vec::new();
    let mut in_block = false;
    let mut removed_any = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if !in_block && trimmed == PATH_BLOCK_START {
            in_block = true;
            block_buf.clear();
            block_buf.push(line);
        } else if in_block {
            block_buf.push(line);
            if trimmed == PATH_BLOCK_END {
                in_block = false;
                block_buf.clear();
                removed_any = true;
                if kept.last().is_some_and(|l| l.is_empty()) {
                    kept.pop();
                }
            }
        } else {
            kept.push(line);
        }
    }

    if in_block {
        kept.extend(block_buf);
    }

    if !removed_any {
        return existing.to_string();
    }
    if kept.is_empty() {
        return String::new();
    }
    let mut out = kept.join("\n");
    out.push('\n');
    out
}

/// Idempotently inserts or replaces the `# >>> zipR PATH >>>` ... `# <<< zipR PATH <<<`
/// block in a POSIX shell profile (`~/.profile`, `~/.bashrc`, `~/.zshrc`, `~/.zprofile`).
/// Callers should validate `bin_dir` via [`validate_exe_path`] before writing to disk.
pub fn upsert_path_block(existing: &str, bin_dir: &str) -> String {
    let base = strip_path_block(existing);
    let quoted = sh_single_quote(bin_dir);
    let block = format!(
        "{PATH_BLOCK_START}\n\
_zipr_bin={quoted}\n\
case \":$PATH:\" in\n\
  *\":$_zipr_bin:\"*) ;;\n\
  *) export PATH=\"$_zipr_bin:$PATH\" ;;\n\
esac\n\
unset _zipr_bin\n\
{PATH_BLOCK_END}\n"
    );

    if base.is_empty() {
        block
    } else if base.ends_with("\n\n") {
        format!("{base}{block}")
    } else if base.ends_with('\n') {
        format!("{base}\n{block}")
    } else {
        format!("{base}\n\n{block}")
    }
}

#[cfg(any(target_os = "linux", test))]
fn fish_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\\' || ch == '\'' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('\'');
    out
}

#[cfg(any(target_os = "linux", test))]
fn build_fish_path_config(bin_dir: &str) -> String {
    let quoted = fish_single_quote(bin_dir);
    format!(
        "{PATH_BLOCK_START}\n\
set -l _zipr_bin {quoted}\n\
if not contains -- $_zipr_bin $PATH\n\
    set -gx PATH $_zipr_bin $PATH\n\
end\n\
{PATH_BLOCK_END}\n"
    )
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_cmd_extract_here(cli: &str) -> String {
    format!("cmd.exe /c \"for %I in (\"%1\") do \"{cli}\" x \"%~fI\" -o \"%~dpI.\" || pause\"")
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_cmd_extract_subfolder(cli: &str) -> String {
    format!(
        "cmd.exe /c \"for %I in (\"%1\") do for %J in (\"%~dpnI\") do \
if /I \"%~xJ\"==\".tar\" (\"{cli}\" x \"%~fI\" -o \"%~dpnJ.\" || pause) \
else (\"{cli}\" x \"%~fI\" -o \"%~dpnI.\" || pause)\""
    )
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_cmd_verify(cli: &str) -> String {
    format!("cmd.exe /c \"\"{cli}\" t \"%1\" & pause\"")
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_cmd_compress(cli: &str, ext: &str) -> String {
    format!("cmd.exe /c \"\"{cli}\" a \"%1\" \"%1{ext}\" || pause\"")
}

// ---------------------------------------------------------------------------
// Shared filesystem & discovery helpers
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "windows"))]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

fn atomic_write_with_mode(path: &Path, contents: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        ZiprError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target path has no parent directory: {}", path.display()),
        ))
    })?;
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let mut attempts = 0u32;
    let (tmp_path, mut file) = loop {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".zipr-tmp-{pid}-{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 64 => {
                attempts += 1;
            }
            Err(e) => return Err(ZiprError::Io(e)),
        }
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(m))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        drop(file);
        fs::rename(&tmp_path, path)
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ZiprError::Io(e));
    }
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn binary_names() -> (&'static str, &'static str) {
    if cfg!(target_os = "windows") {
        ("zipr.exe", "zipr-gui.exe")
    } else {
        ("zipr", "zipr-gui")
    }
}

/// Discovers `(cli_path, gui_path)` by searching the sibling directory of `current_exe()`,
/// `PATH`, and standard per-user/system install directories.
pub fn discover_binaries() -> (Option<PathBuf>, Option<PathBuf>) {
    let (cli_name, gui_name) = binary_names();
    let mut dirs: Vec<PathBuf> = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }

    #[cfg(not(target_os = "windows"))]
    if let Some(home) = home_dir() {
        dirs.push(home.join(".local").join("bin"));
        #[cfg(target_os = "macos")]
        {
            dirs.push(PathBuf::from("/Applications/zipR.app/Contents/MacOS"));
            dirs.push(
                home.join("Applications")
                    .join("zipR.app")
                    .join("Contents")
                    .join("MacOS"),
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        let sys_app = PathBuf::from("/Applications/zipR.app/Contents/MacOS");
        if !dirs.contains(&sys_app) {
            dirs.push(sys_app);
        }
    }

    #[cfg(target_os = "windows")]
    if let Some(local) = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
    {
        dirs.push(local.join("Programs").join("zipR"));
    }

    let mut cli_path = None;
    let mut gui_path = None;
    for dir in dirs {
        if cli_path.is_none() {
            let candidate = dir.join(cli_name);
            if is_executable_file(&candidate) {
                cli_path = Some(candidate);
            }
        }
        if gui_path.is_none() {
            let candidate = dir.join(gui_name);
            if is_executable_file(&candidate) {
                gui_path = Some(candidate);
            }
        }
        if cli_path.is_some() && gui_path.is_some() {
            break;
        }
    }

    (cli_path, gui_path)
}

fn dir_in_env_path(dir: &Path) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    let Some(target) = dir.to_str() else {
        return false;
    };
    let target_norm = normalize_dir_for_compare(target);
    std::env::split_paths(&path_var).any(|entry| {
        entry
            .to_str()
            .is_some_and(|s| normalize_dir_for_compare(s) == target_norm)
    })
}

fn normalize_dir_for_compare(dir: &str) -> String {
    let trimmed = dir.trim();
    if cfg!(target_os = "windows") {
        let lower = trimmed.replace('/', "\\").to_ascii_lowercase();
        if lower.len() > 3 {
            lower.trim_end_matches('\\').to_string()
        } else {
            lower
        }
    } else if trimmed.len() > 1 {
        trimmed.trim_end_matches('/').to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_best_effort(program: &str, args: &[&str], warnings: &mut Vec<String>) -> bool {
    match std::process::Command::new(program).args(args).output() {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let detail = stderr.trim();
            if detail.is_empty() {
                warnings.push(format!(
                    "{program} {} exited with status {}",
                    args.join(" "),
                    out.status
                ));
            } else {
                warnings.push(format!("{program} {}: {detail}", args.join(" ")));
            }
            false
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            warnings.push(format!("optional tool '{program}' not found; skipped"));
            false
        }
        Err(e) => {
            warnings.push(format!("failed to run '{program}': {e}"));
            false
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn update_shell_profile(path: &Path, bin_dir: &str, actions: &mut Vec<String>) -> Result<()> {
    let existing = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(ZiprError::Io(e)),
    };
    let updated = upsert_path_block(&existing, bin_dir);
    if updated != existing {
        atomic_write_with_mode(path, updated.as_bytes(), Some(0o644))?;
        actions.push(format!("Updated PATH block in {}", path.display()));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_shell_profile_block(path: &Path, actions: &mut Vec<String>) -> Result<()> {
    let existing = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ZiprError::Io(e)),
    };
    if !existing.contains(PATH_BLOCK_START) {
        return Ok(());
    }
    let updated = strip_path_block(&existing);
    if updated != existing {
        atomic_write_with_mode(path, updated.as_bytes(), Some(0o644))?;
        actions.push(format!("Removed PATH block from {}", path.display()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_file_if_exists(path: &Path, actions: &mut Vec<String>) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            actions.push(format!("Removed {}", path.display()));
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ZiprError::Io(e)),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_dir_if_exists(path: &Path, actions: &mut Vec<String>) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => {
            actions.push(format!("Removed {}", path.display()));
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ZiprError::Io(e)),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn validated_pair(
    cli_path: Option<&Path>,
    gui_path: Option<&Path>,
) -> Result<(Option<String>, Option<String>)> {
    let cli = cli_path.map(validate_exe_path).transpose()?;
    let gui = gui_path.map(validate_exe_path).transpose()?;
    Ok((cli, gui))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn preferred_bin_dir(home: &Path, cli_path: Option<&Path>, gui_path: Option<&Path>) -> PathBuf {
    cli_path
        .and_then(Path::parent)
        .or_else(|| gui_path.and_then(Path::parent))
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".local").join("bin"))
}

// ---------------------------------------------------------------------------
// Linux implementation (zero root/sudo)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;

    const CORE_ASSOCIATION_MIME_TYPES: &[&str] = &[
        "application/x-zipr",
        "application/zip",
        "application/x-7z-compressed",
        "application/vnd.rar",
        "application/x-rar-compressed",
        "application/x-tar",
        "application/gzip",
        "application/x-compressed-tar",
        "application/x-xz-compressed-tar",
        "application/x-zstd-compressed-tar",
        "application/x-bzip-compressed-tar",
    ];

    fn xdg_data_home(home: &Path) -> PathBuf {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".local").join("share"))
    }

    fn xdg_config_home(home: &Path) -> PathBuf {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".config"))
    }

    fn dolphin_compress_service_menu(cli_path: &str) -> String {
        let zip_exec = format!(
            "/bin/sh -c {} zipr %F",
            desktop_exec_quote(&posix_compress_script(cli_path, ".zip"))
        );
        let zipr_exec = format!(
            "/bin/sh -c {} zipr %F",
            desktop_exec_quote(&posix_compress_script(cli_path, ".zipr"))
        );
        format!(
            "[Desktop Entry]\n\
Type=Service\n\
X-KDE-ServiceTypes=KonqPopupMenu/Plugin\n\
MimeType=all/all;\n\
X-KDE-Submenu=zipR\n\
Icon=zipr\n\
Actions=CompressZip;CompressZipr;\n\
\n\
[Desktop Action CompressZip]\n\
Name=Compress to .zip\n\
Icon=archive-insert\n\
Exec={zip_exec}\n\
\n\
[Desktop Action CompressZipr]\n\
Name=Compress to .zipr\n\
Icon=zipr\n\
Exec={zipr_exec}\n"
        )
    }

    fn script_open_body(gui: &str) -> String {
        let q = sh_single_quote(gui);
        format!("  {q} \"$f\" >/dev/null 2>&1 &")
    }

    fn script_extract_here_body(cli: &str) -> String {
        let q = sh_single_quote(cli);
        format!(
            "  dir=\"${{f%/*}}\"\n\
  [ \"$dir\" = \"$f\" ] && dir=\".\"\n\
  [ -z \"$dir\" ] && dir=\"/\"\n\
  {q} x \"$f\" -o \"$dir\" || {{ command -v notify-send >/dev/null 2>&1 && notify-send -u critical \"zipR\" \"Extraction failed: ${{f##*/}}\"; exit 1; }}"
        )
    }

    fn script_extract_subfolder_body(cli: &str) -> String {
        let q = sh_single_quote(cli);
        let stem_expr = strip_archive_stem_expr("f");
        format!(
            "  dir=\"${{f%/*}}\"\n\
  [ \"$dir\" = \"$f\" ] && dir=\".\"\n\
  [ -z \"$dir\" ] && dir=\"/\"\n\
  {stem_expr}\n\
  out=\"$dir/$stem\"\n\
  [ \"$dir\" = \"/\" ] && out=\"/$stem\"\n\
  {q} x \"$f\" -o \"$out\" || {{ command -v notify-send >/dev/null 2>&1 && notify-send -u critical \"zipR\" \"Extraction failed: ${{f##*/}}\"; exit 1; }}"
        )
    }

    fn script_verify_body(cli: &str) -> String {
        let q = sh_single_quote(cli);
        format!(
            "  if {q} t \"$f\" >/dev/null 2>&1; then\n\
    command -v notify-send >/dev/null 2>&1 && notify-send \"zipR\" \"Verified OK: ${{f##*/}}\"\n\
  else\n\
    command -v notify-send >/dev/null 2>&1 && notify-send -u critical \"zipR\" \"Integrity check failed: ${{f##*/}}\"\n\
    exit 1\n\
  fi"
        )
    }

    fn script_compress_body(cli: &str, ext: &str) -> String {
        let q = sh_single_quote(cli);
        let ext_q = sh_single_quote(ext);
        format!(
            "  src=\"${{f%/}}\"\n\
  [ -z \"$src\" ] && src=\"/\"\n\
  {q} a \"$src\" \"${{src}}\"{ext_q} || {{ command -v notify-send >/dev/null 2>&1 && notify-send -u critical \"zipR\" \"Compression failed: ${{src##*/}}\"; exit 1; }}"
        )
    }

    pub fn status() -> IntegrationStatus {
        let (cli_path, gui_path) = discover_binaries();
        let mut details = Vec::new();
        let mut context_menu = false;
        let mut desktop_entry = false;
        let mut file_associations = false;

        if let Some(home) = home_dir() {
            let data = xdg_data_home(&home);
            let cfg = xdg_config_home(&home);

            let desktop_file = data.join("applications").join("zipr.desktop");
            let icon_file = data
                .join("icons")
                .join("hicolor")
                .join("scalable")
                .join("apps")
                .join("zipr.svg");
            let mime_file = data.join("mime").join("packages").join("zipr.xml");
            desktop_entry = desktop_file.is_file();
            if desktop_entry {
                details.push(format!("Desktop entry: {}", desktop_file.display()));
            }
            if icon_file.is_file() {
                details.push(format!("Icon: {}", icon_file.display()));
            }
            if mime_file.is_file() {
                details.push(format!("MIME XML: {}", mime_file.display()));
            }

            let dolphin6 = data.join("kio").join("servicemenus").join("zipr.desktop");
            let dolphin5 = data
                .join("kservices5")
                .join("ServiceMenus")
                .join("zipr.desktop");
            let nemo = data
                .join("nemo")
                .join("actions")
                .join("zipr-extract-here.nemo_action");
            let nautilus = data
                .join("nautilus")
                .join("scripts")
                .join("zipR")
                .join("Extract Here");
            let caja = cfg
                .join("caja")
                .join("scripts")
                .join("zipR")
                .join("Extract Here");
            for (label, path) in [
                ("KDE Dolphin (Plasma 6)", &dolphin6),
                ("KDE Dolphin (Plasma 5)", &dolphin5),
                ("Nemo", &nemo),
                ("Nautilus", &nautilus),
                ("Caja", &caja),
            ] {
                if path.is_file() {
                    context_menu = true;
                    details.push(format!("{label}: {}", path.display()));
                }
            }
        }

        if let Ok(out) = std::process::Command::new("xdg-mime")
            .args(["query", "default", "application/x-zipr"])
            .output()
        {
            if out.status.success() {
                let handler = String::from_utf8_lossy(&out.stdout);
                if handler.trim() == "zipr.desktop" {
                    file_associations = true;
                    details
                        .push("Default handler for application/x-zipr: zipr.desktop".to_string());
                }
            }
        }

        let in_path = cli_path
            .as_deref()
            .and_then(Path::parent)
            .is_some_and(dir_in_env_path);

        IntegrationStatus {
            platform: std::env::consts::OS,
            context_menu,
            file_associations,
            desktop_entry,
            in_path,
            cli_path,
            gui_path,
            details,
        }
    }

    pub fn apply(opts: &IntegrationOptions) -> Result<IntegrationReport> {
        let home = home_dir().ok_or_else(|| {
            ZiprError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "HOME environment variable is not set",
            ))
        })?;
        let data = xdg_data_home(&home);
        let cfg = xdg_config_home(&home);
        let (cli_path, gui_path) = discover_binaries();
        let (cli_str, gui_str) = validated_pair(cli_path.as_deref(), gui_path.as_deref())?;

        let mut actions = Vec::new();
        let mut warnings = Vec::new();

        if opts.desktop_entry {
            let icon_path = data
                .join("icons")
                .join("hicolor")
                .join("scalable")
                .join("apps")
                .join("zipr.svg");
            atomic_write_with_mode(&icon_path, ZIPR_ICON_SVG.as_bytes(), Some(0o644))?;
            actions.push(format!("Wrote {}", icon_path.display()));

            let mime_dir = data.join("mime");
            let mime_xml_path = mime_dir.join("packages").join("zipr.xml");
            atomic_write_with_mode(&mime_xml_path, build_linux_mime_xml().as_bytes(), Some(0o644))?;
            actions.push(format!("Wrote {}", mime_xml_path.display()));

            let apps_dir = data.join("applications");
            if let Some(gui) = gui_str.as_deref() {
                let desktop_path = apps_dir.join("zipr.desktop");
                atomic_write_with_mode(
                    &desktop_path,
                    build_linux_desktop_entry(gui).as_bytes(),
                    Some(0o644),
                )?;
                actions.push(format!("Wrote {}", desktop_path.display()));
            } else {
                warnings.push(
                    "zipr-gui binary not found; skipped ~/.local/share/applications/zipr.desktop"
                        .to_string(),
                );
            }

            if let Some(s) = mime_dir.to_str() {
                run_best_effort("update-mime-database", &[s], &mut warnings);
            }
            if let Some(s) = apps_dir.to_str() {
                run_best_effort("update-desktop-database", &[s], &mut warnings);
            }
            let icon_theme_dir = data.join("icons").join("hicolor");
            if let Some(s) = icon_theme_dir.to_str() {
                run_best_effort("gtk-update-icon-cache", &["-f", "-t", s], &mut warnings);
            }
        }

        if opts.file_associations {
            let desktop_file = data.join("applications").join("zipr.desktop");
            if desktop_file.is_file() || gui_str.is_some() {
                let mut ok_count = 0usize;
                for mime in CORE_ASSOCIATION_MIME_TYPES {
                    if run_best_effort(
                        "xdg-mime",
                        &["default", "zipr.desktop", mime],
                        &mut warnings,
                    ) {
                        ok_count += 1;
                    }
                }
                if ok_count > 0 {
                    actions.push(format!(
                        "Registered zipr.desktop as default handler for {ok_count} archive MIME types"
                    ));
                }
            } else {
                warnings.push(
                    "zipr.desktop not installed and zipr-gui not found; skipped xdg-mime associations"
                        .to_string(),
                );
            }
        }

        if opts.context_menu {
            if let (Some(cli), Some(gui)) = (cli_str.as_deref(), gui_str.as_deref()) {
                let dolphin_archive = build_dolphin_service_menu(cli, gui);
                let dolphin_compress = dolphin_compress_service_menu(cli);
                for dir in [
                    data.join("kio").join("servicemenus"),
                    data.join("kservices5").join("ServiceMenus"),
                ] {
                    let archive_file = dir.join("zipr.desktop");
                    let compress_file = dir.join("zipr-compress.desktop");
                    atomic_write_with_mode(
                        &archive_file,
                        dolphin_archive.as_bytes(),
                        Some(0o755),
                    )?;
                    atomic_write_with_mode(
                        &compress_file,
                        dolphin_compress.as_bytes(),
                        Some(0o755),
                    )?;
                    actions.push(format!("Wrote Dolphin service menus in {}", dir.display()));
                }
            } else {
                warnings.push(
                    "Both zipr and zipr-gui are required for Dolphin service menus; skipped"
                        .to_string(),
                );
            }

            // Nemo actions
            let nemo_dir = data.join("nemo").join("actions");
            if let Some(gui) = gui_str.as_deref() {
                let p = nemo_dir.join("zipr-open.nemo_action");
                let content = build_nemo_action(
                    "Open with zipR",
                    "Open archive in zipR",
                    &format!("{} %F", desktop_exec_quote(gui)),
                    Some(ARCHIVE_EXTENSIONS),
                    "s",
                    "zipr",
                );
                atomic_write_with_mode(&p, content.as_bytes(), Some(0o644))?;
                actions.push(format!("Wrote {}", p.display()));
            }
            if let Some(cli) = cli_str.as_deref() {
                let items = [
                    (
                        "zipr-extract-here.nemo_action",
                        "Extract Here (zipR)",
                        "Extract archive into its parent directory",
                        format!(
                            "/bin/sh -c {} zipr %F",
                            desktop_exec_quote(&posix_extract_here_script(cli))
                        ),
                        Some(ARCHIVE_EXTENSIONS),
                        "archive-extract",
                    ),
                    (
                        "zipr-extract-subfolder.nemo_action",
                        "Extract to Subfolder (zipR)",
                        "Extract archive into a named subfolder",
                        format!(
                            "/bin/sh -c {} zipr %F",
                            desktop_exec_quote(&posix_extract_subfolder_script(cli))
                        ),
                        Some(ARCHIVE_EXTENSIONS),
                        "archive-extract",
                    ),
                    (
                        "zipr-verify.nemo_action",
                        "Verify Integrity (zipR)",
                        "Verify archive checksums",
                        format!(
                            "/bin/sh -c {} zipr %F",
                            desktop_exec_quote(&posix_verify_script(cli))
                        ),
                        Some(ARCHIVE_EXTENSIONS),
                        "dialog-ok-apply",
                    ),
                    (
                        "zipr-compress-zip.nemo_action",
                        "Compress to .zip (zipR)",
                        "Pack selected files or folders into a .zip archive",
                        format!(
                            "/bin/sh -c {} zipr %F",
                            desktop_exec_quote(&posix_compress_script(cli, ".zip"))
                        ),
                        None,
                        "archive-insert",
                    ),
                    (
                        "zipr-compress-zipr.nemo_action",
                        "Compress to .zipr (zipR)",
                        "Pack selected files or folders into a .zipr archive",
                        format!(
                            "/bin/sh -c {} zipr %F",
                            desktop_exec_quote(&posix_compress_script(cli, ".zipr"))
                        ),
                        None,
                        "zipr",
                    ),
                ];
                for (fname, name, comment, exec, exts, icon) in items {
                    let p = nemo_dir.join(fname);
                    let content = build_nemo_action(name, comment, &exec, exts, "notnone", icon);
                    atomic_write_with_mode(&p, content.as_bytes(), Some(0o644))?;
                    actions.push(format!("Wrote {}", p.display()));
                }
            } else {
                warnings.push(
                    "zipr CLI binary not found; skipped Nemo extract/verify/compress actions"
                        .to_string(),
                );
            }

            // Nautilus & Caja scripts (0755, safe line-by-line loop)
            let script_targets = [
                (
                    data.join("nautilus").join("scripts").join("zipR"),
                    "NAUTILUS_SCRIPT_SELECTED_FILE_PATHS",
                    "Nautilus",
                ),
                (
                    cfg.join("caja").join("scripts").join("zipR"),
                    "CAJA_SCRIPT_SELECTED_FILE_PATHS",
                    "Caja",
                ),
            ];
            let mut bodies: Vec<(&str, String)> = Vec::new();
            if let Some(gui) = gui_str.as_deref() {
                bodies.push(("Open with zipR", script_open_body(gui)));
            }
            if let Some(cli) = cli_str.as_deref() {
                bodies.push(("Extract Here", script_extract_here_body(cli)));
                bodies.push(("Extract to Subfolder", script_extract_subfolder_body(cli)));
                bodies.push(("Verify Integrity", script_verify_body(cli)));
                bodies.push(("Compress to .zip", script_compress_body(cli, ".zip")));
                bodies.push(("Compress to .zipr", script_compress_body(cli, ".zipr")));
            }
            if !bodies.is_empty() {
                for (dir, env_var, label) in script_targets {
                    for (name, body) in &bodies {
                        let content = if env_var == "NAUTILUS_SCRIPT_SELECTED_FILE_PATHS" {
                            build_nautilus_script(body)
                        } else {
                            build_file_manager_script(env_var, body)
                        };
                        let p = dir.join(name);
                        atomic_write_with_mode(&p, content.as_bytes(), Some(0o755))?;
                    }
                    actions.push(format!(
                        "Wrote {} {label} scripts in {}",
                        bodies.len(),
                        dir.display()
                    ));
                }
            }
        }

        if opts.add_to_path {
            let bin_dir = preferred_bin_dir(&home, cli_path.as_deref(), gui_path.as_deref());
            let bin_str = validate_exe_path(&bin_dir)?;
            update_shell_profile(&home.join(".profile"), &bin_str, &mut actions)?;
            for name in [".bashrc", ".zshrc"] {
                let p = home.join(name);
                if p.is_file() {
                    update_shell_profile(&p, &bin_str, &mut actions)?;
                }
            }
            let fish_dir = cfg.join("fish");
            if fish_dir.is_dir() {
                let fish_file = fish_dir.join("conf.d").join("zipr.fish");
                atomic_write_with_mode(
                    &fish_file,
                    build_fish_path_config(&bin_str).as_bytes(),
                    Some(0o644),
                )?;
                actions.push(format!("Wrote {}", fish_file.display()));
            }
        }

        Ok(IntegrationReport {
            actions,
            warnings,
            status: status(),
        })
    }

    pub fn remove() -> Result<IntegrationReport> {
        let home = home_dir().ok_or_else(|| {
            ZiprError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "HOME environment variable is not set",
            ))
        })?;
        let data = xdg_data_home(&home);
        let cfg = xdg_config_home(&home);
        let mut actions = Vec::new();
        let mut warnings = Vec::new();

        for path in [
            data.join("applications").join("zipr.desktop"),
            data.join("icons")
                .join("hicolor")
                .join("scalable")
                .join("apps")
                .join("zipr.svg"),
            data.join("mime").join("packages").join("zipr.xml"),
            data.join("kio").join("servicemenus").join("zipr.desktop"),
            data.join("kio")
                .join("servicemenus")
                .join("zipr-compress.desktop"),
            data.join("kservices5")
                .join("ServiceMenus")
                .join("zipr.desktop"),
            data.join("kservices5")
                .join("ServiceMenus")
                .join("zipr-compress.desktop"),
            cfg.join("fish").join("conf.d").join("zipr.fish"),
        ] {
            remove_file_if_exists(&path, &mut actions)?;
        }

        let nemo_dir = data.join("nemo").join("actions");
        if let Ok(entries) = fs::read_dir(&nemo_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with("zipr-") && name.ends_with(".nemo_action") {
                        remove_file_if_exists(&p, &mut actions)?;
                    }
                }
            }
        }

        remove_dir_if_exists(&data.join("nautilus").join("scripts").join("zipR"), &mut actions)?;
        remove_dir_if_exists(&cfg.join("caja").join("scripts").join("zipR"), &mut actions)?;

        for name in [".profile", ".bashrc", ".zshrc"] {
            remove_shell_profile_block(&home.join(name), &mut actions)?;
        }

        let mime_dir = data.join("mime");
        if mime_dir.is_dir() {
            if let Some(s) = mime_dir.to_str() {
                run_best_effort("update-mime-database", &[s], &mut warnings);
            }
        }
        let apps_dir = data.join("applications");
        if apps_dir.is_dir() {
            if let Some(s) = apps_dir.to_str() {
                run_best_effort("update-desktop-database", &[s], &mut warnings);
            }
        }
        let icon_theme_dir = data.join("icons").join("hicolor");
        if icon_theme_dir.is_dir() {
            if let Some(s) = icon_theme_dir.to_str() {
                run_best_effort("gtk-update-icon-cache", &["-f", "-t", s], &mut warnings);
            }
        }

        Ok(IntegrationReport {
            actions,
            warnings,
            status: status(),
        })
    }
}

// ---------------------------------------------------------------------------
// macOS implementation (zero root/sudo)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;

    const PBS_PATH: &str = "/System/Library/CoreServices/pbs";
    const LSREGISTER_PATH: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

    const WORKFLOW_NAMES: &[&str] = &[
        "zipR - Open with zipR.workflow",
        "zipR - Extract Here.workflow",
        "zipR - Extract to Folder.workflow",
        "zipR - Verify Integrity.workflow",
        "zipR - Compress to .zip.workflow",
        "zipR - Compress to .zipr.workflow",
    ];

    fn find_app_bundle(gui_path: Option<&Path>) -> Option<PathBuf> {
        if let Some(gui) = gui_path {
            for ancestor in gui.ancestors() {
                if ancestor
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("zipR.app"))
                    && ancestor.is_dir()
                {
                    return Some(ancestor.to_path_buf());
                }
            }
        }
        let sys_app = PathBuf::from("/Applications/zipR.app");
        if sys_app.is_dir() {
            return Some(sys_app);
        }
        if let Some(home) = home_dir() {
            let user_app = home.join("Applications").join("zipR.app");
            if user_app.is_dir() {
                return Some(user_app);
            }
        }
        None
    }

    fn workflow_open_script(gui_path: &str) -> String {
        let gui = sh_single_quote(gui_path);
        format!(
            "for f in \"$@\"; do\n  {gui} \"$f\" >/dev/null 2>&1 &\ndone\n"
        )
    }

    fn workflow_extract_here_script(cli_path: &str) -> String {
        let cli = sh_single_quote(cli_path);
        format!(
            "cli={cli}\n\
for f in \"$@\"; do\n\
  dir=\"${{f%/*}}\"\n\
  [ \"$dir\" = \"$f\" ] && dir=\".\"\n\
  [ -z \"$dir\" ] && dir=\"/\"\n\
  \"$cli\" x \"$f\" -o \"$dir\" || exit 1\n\
done\n"
        )
    }

    fn workflow_extract_folder_script(cli_path: &str) -> String {
        let cli = sh_single_quote(cli_path);
        let stem_expr = strip_archive_stem_expr("f");
        format!(
            "cli={cli}\n\
for f in \"$@\"; do\n\
  dir=\"${{f%/*}}\"\n\
  [ \"$dir\" = \"$f\" ] && dir=\".\"\n\
  [ -z \"$dir\" ] && dir=\"/\"\n\
  {stem_expr}\n\
  out=\"$dir/$stem\"\n\
  [ \"$dir\" = \"/\" ] && out=\"/$stem\"\n\
  \"$cli\" x \"$f\" -o \"$out\" || exit 1\n\
done\n"
        )
    }

    fn workflow_verify_script(cli_path: &str) -> String {
        let cli = sh_single_quote(cli_path);
        format!(
            "cli={cli}\n\
for f in \"$@\"; do\n\
  base=\"${{f##*/}}\"\n\
  if \"$cli\" t \"$f\" >/dev/null 2>&1; then\n\
    osascript -e 'on run argv' -e 'display notification (item 1 of argv) with title \"zipR\"' -e 'end run' -- \"Verified OK: $base\" >/dev/null 2>&1 || true\n\
  else\n\
    osascript -e 'on run argv' -e 'display notification (item 1 of argv) with title \"zipR\"' -e 'end run' -- \"Integrity check failed: $base\" >/dev/null 2>&1 || true\n\
    exit 1\n\
  fi\n\
done\n"
        )
    }

    fn workflow_compress_script(cli_path: &str, ext: &str) -> String {
        let cli = sh_single_quote(cli_path);
        let ext_q = sh_single_quote(ext);
        format!(
            "cli={cli}\n\
for f in \"$@\"; do\n\
  src=\"${{f%/}}\"\n\
  [ -z \"$src\" ] && src=\"/\"\n\
  \"$cli\" a \"$src\" \"${{src}}\"{ext_q} || exit 1\n\
done\n"
        )
    }

    fn write_workflow(services_dir: &Path, bundle_name: &str, menu_label: &str, script: &str) -> Result<()> {
        let contents = services_dir.join(bundle_name).join("Contents");
        atomic_write_with_mode(
            &contents.join("Info.plist"),
            build_macos_workflow_plist(menu_label).as_bytes(),
            Some(0o644),
        )?;
        atomic_write_with_mode(
            &contents.join("document.wflow"),
            build_macos_workflow_wflow(script).as_bytes(),
            Some(0o644),
        )?;
        Ok(())
    }

    pub fn status() -> IntegrationStatus {
        let (cli_path, gui_path) = discover_binaries();
        let mut details = Vec::new();
        let mut installed_workflows = 0usize;

        if let Some(home) = home_dir() {
            let services = home.join("Library").join("Services");
            for name in WORKFLOW_NAMES {
                if services.join(name).is_dir() {
                    installed_workflows += 1;
                }
            }
        }
        let context_menu = installed_workflows > 0;
        if context_menu {
            details.push(format!(
                "Installed {installed_workflows}/{} Finder Quick Actions in ~/Library/Services",
                WORKFLOW_NAMES.len()
            ));
            details.push(
                "If Quick Actions are hidden, enable them in System Settings → Privacy & Security → Extensions → Finder."
                    .to_string(),
            );
        }

        let app_bundle = find_app_bundle(gui_path.as_deref());
        let file_associations = app_bundle.is_some();
        let desktop_entry = app_bundle.is_some();
        if let Some(bundle) = &app_bundle {
            details.push(format!("App bundle: {}", bundle.display()));
            details.push(
                "To set zipR as the default app on macOS: right-click any archive → Get Info → Open with → zipR → Change All."
                    .to_string(),
            );
        }

        let in_path = cli_path
            .as_deref()
            .and_then(Path::parent)
            .is_some_and(dir_in_env_path);

        IntegrationStatus {
            platform: std::env::consts::OS,
            context_menu,
            file_associations,
            desktop_entry,
            in_path,
            cli_path,
            gui_path,
            details,
        }
    }

    pub fn apply(opts: &IntegrationOptions) -> Result<IntegrationReport> {
        let home = home_dir().ok_or_else(|| {
            ZiprError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "HOME environment variable is not set",
            ))
        })?;
        let (cli_path, gui_path) = discover_binaries();
        let (cli_str, gui_str) = validated_pair(cli_path.as_deref(), gui_path.as_deref())?;
        let mut actions = Vec::new();
        let mut warnings = Vec::new();

        if opts.context_menu {
            let services = home.join("Library").join("Services");
            if let Some(gui) = gui_str.as_deref() {
                write_workflow(
                    &services,
                    "zipR - Open with zipR.workflow",
                    "zipR - Open with zipR",
                    &workflow_open_script(gui),
                )?;
                actions.push("Installed Quick Action: zipR - Open with zipR".to_string());
            } else {
                warnings.push(
                    "zipr-gui binary not found; skipped 'zipR - Open with zipR' Quick Action"
                        .to_string(),
                );
            }

            if let Some(cli) = cli_str.as_deref() {
                let items = [
                    (
                        "zipR - Extract Here.workflow",
                        "zipR - Extract Here",
                        workflow_extract_here_script(cli),
                    ),
                    (
                        "zipR - Extract to Folder.workflow",
                        "zipR - Extract to Folder",
                        workflow_extract_folder_script(cli),
                    ),
                    (
                        "zipR - Verify Integrity.workflow",
                        "zipR - Verify Integrity",
                        workflow_verify_script(cli),
                    ),
                    (
                        "zipR - Compress to .zip.workflow",
                        "zipR - Compress to .zip",
                        workflow_compress_script(cli, ".zip"),
                    ),
                    (
                        "zipR - Compress to .zipr.workflow",
                        "zipR - Compress to .zipr",
                        workflow_compress_script(cli, ".zipr"),
                    ),
                ];
                for (bundle, label, script) in items {
                    write_workflow(&services, bundle, label, &script)?;
                    actions.push(format!("Installed Quick Action: {label}"));
                }
            } else {
                warnings.push(
                    "zipr CLI binary not found; skipped extract/verify/compress Quick Actions"
                        .to_string(),
                );
            }

            run_best_effort(PBS_PATH, &["-update"], &mut warnings);
        }

        if opts.file_associations {
            if let Some(bundle) = find_app_bundle(gui_path.as_deref()) {
                let bundle_str = validate_exe_path(&bundle)?;
                if run_best_effort(LSREGISTER_PATH, &["-f", &bundle_str], &mut warnings) {
                    actions.push(format!(
                        "Registered {} with LaunchServices",
                        bundle.display()
                    ));
                }
            } else {
                warnings.push(
                    "zipR.app bundle not found; skipped lsregister file-association registration"
                        .to_string(),
                );
            }
        }

        if opts.add_to_path {
            let bin_dir = preferred_bin_dir(&home, cli_path.as_deref(), gui_path.as_deref());
            let bin_str = validate_exe_path(&bin_dir)?;
            update_shell_profile(&home.join(".zprofile"), &bin_str, &mut actions)?;
            for name in [".zshrc", ".bash_profile"] {
                let p = home.join(name);
                if p.is_file() {
                    update_shell_profile(&p, &bin_str, &mut actions)?;
                }
            }
        }

        Ok(IntegrationReport {
            actions,
            warnings,
            status: status(),
        })
    }

    pub fn remove() -> Result<IntegrationReport> {
        let home = home_dir().ok_or_else(|| {
            ZiprError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "HOME environment variable is not set",
            ))
        })?;
        let mut actions = Vec::new();
        let mut warnings = Vec::new();

        let services = home.join("Library").join("Services");
        for name in WORKFLOW_NAMES {
            remove_dir_if_exists(&services.join(name), &mut actions)?;
        }
        run_best_effort(PBS_PATH, &["-update"], &mut warnings);

        for name in [".zprofile", ".zshrc", ".bash_profile"] {
            remove_shell_profile_block(&home.join(name), &mut actions)?;
        }

        Ok(IntegrationReport {
            actions,
            warnings,
            status: status(),
        })
    }
}

// ---------------------------------------------------------------------------
// Windows implementation (HKCU strictly, zero UAC)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod windows_impl {
    use super::*;
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const PROGID: &str = "zipR.Archive";
    const APP_DESC: &str =
        "Fast cross-platform archive manager supporting .zipr, .zip, .7z, .rar, and disk images";

    fn reg_cmd() -> std::process::Command {
        let mut cmd = std::process::Command::new("reg.exe");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    fn ps_cmd() -> std::process::Command {
        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]);
        cmd
    }

    fn reg_key_exists(key: &str) -> bool {
        reg_cmd()
            .args(["query", key])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn reg_value_exists(key: &str, name: &str) -> bool {
        reg_cmd()
            .args(["query", key, "/v", name])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn reg_query_default(key: &str) -> Option<String> {
        let out = reg_cmd().args(["query", key, "/ve"]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            for kind in ["REG_EXPAND_SZ", "REG_SZ"] {
                if let Some((left, right)) = trimmed.split_once(kind) {
                    if (left.is_empty() || left.ends_with(char::is_whitespace))
                        && right.starts_with(char::is_whitespace)
                    {
                        return Some(right.trim().to_string());
                    }
                }
            }
        }
        None
    }

    fn reg_add_default(key: &str, data: &str) -> Result<()> {
        let out = reg_cmd()
            .args(["add", key, "/ve", "/t", "REG_SZ", "/d", data, "/f"])
            .output()?;
        if !out.status.success() {
            return Err(ZiprError::Io(io::Error::other(format!(
                "reg.exe add {key} (default) failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))));
        }
        Ok(())
    }

    fn reg_add_sz(key: &str, name: &str, data: &str) -> Result<()> {
        let out = reg_cmd()
            .args(["add", key, "/v", name, "/t", "REG_SZ", "/d", data, "/f"])
            .output()?;
        if !out.status.success() {
            return Err(ZiprError::Io(io::Error::other(format!(
                "reg.exe add {key}\\{name} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))));
        }
        Ok(())
    }

    fn reg_delete_tree_if_exists(key: &str, actions: &mut Vec<String>) -> Result<()> {
        if !reg_key_exists(key) {
            return Ok(());
        }
        let out = reg_cmd().args(["delete", key, "/f"]).output()?;
        if out.status.success() {
            actions.push(format!("Deleted registry key {key}"));
            Ok(())
        } else {
            Err(ZiprError::Io(io::Error::other(format!(
                "reg.exe delete {key} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))))
        }
    }

    fn reg_delete_value_if_exists(key: &str, name: &str, actions: &mut Vec<String>) -> Result<()> {
        if !reg_value_exists(key, name) {
            return Ok(());
        }
        let out = reg_cmd()
            .args(["delete", key, "/v", name, "/f"])
            .output()?;
        if out.status.success() {
            actions.push(format!("Deleted registry value {key}\\{name}"));
            Ok(())
        } else {
            Err(ZiprError::Io(io::Error::other(format!(
                "reg.exe delete {key}\\{name} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))))
        }
    }

    fn reg_delete_default_if_matches(
        key: &str,
        expected: &str,
        actions: &mut Vec<String>,
    ) -> Result<()> {
        if reg_query_default(key).as_deref() != Some(expected) {
            return Ok(());
        }
        let out = reg_cmd().args(["delete", key, "/ve", "/f"]).output()?;
        if out.status.success() {
            actions.push(format!("Cleared default value of {key}"));
            Ok(())
        } else {
            Err(ZiprError::Io(io::Error::other(format!(
                "reg.exe delete {key} (default) failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))))
        }
    }

    fn add_user_path(bin_dir: &str) -> Result<bool> {
        let script = r#"
$raw = $env:ZIPR_TARGET_DIR
function Norm($p) { $t = $p.Trim(); if ($t.Length -gt 3) { $t.TrimEnd('\') } else { $t } }
$dir = Norm $raw
$cur = [Environment]::GetEnvironmentVariable('Path', 'User')
$parts = @()
if (-not [string]::IsNullOrEmpty($cur)) {
    $parts = @($cur -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}
$exists = @($parts | Where-Object { (Norm $_) -ieq $dir })
if ($exists.Count -eq 0) {
    $newParts = @($parts) + @($dir)
    [Environment]::SetEnvironmentVariable('Path', ($newParts -join ';'), 'User')
    Write-Output 'ADDED'
} else {
    Write-Output 'PRESENT'
}
"#;
        let out = ps_cmd()
            .env("ZIPR_TARGET_DIR", bin_dir)
            .args(["-Command", script])
            .output()?;
        if !out.status.success() {
            return Err(ZiprError::Io(io::Error::other(format!(
                "PowerShell PATH update failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))));
        }
        Ok(String::from_utf8_lossy(&out.stdout).contains("ADDED"))
    }

    fn remove_user_path(bin_dir: &str) -> Result<bool> {
        let script = r#"
$raw = $env:ZIPR_TARGET_DIR
function Norm($p) { $t = $p.Trim(); if ($t.Length -gt 3) { $t.TrimEnd('\') } else { $t } }
$dir = Norm $raw
$cur = [Environment]::GetEnvironmentVariable('Path', 'User')
if ([string]::IsNullOrEmpty($cur)) {
    Write-Output 'ABSENT'
    exit 0
}
$parts = @($cur -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
$kept = @($parts | Where-Object { (Norm $_) -ine $dir })
if ($kept.Count -ne $parts.Count) {
    [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
    Write-Output 'REMOVED'
} else {
    Write-Output 'ABSENT'
}
"#;
        let out = ps_cmd()
            .env("ZIPR_TARGET_DIR", bin_dir)
            .args(["-Command", script])
            .output()?;
        if !out.status.success() {
            return Err(ZiprError::Io(io::Error::other(format!(
                "PowerShell PATH removal failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))));
        }
        Ok(String::from_utf8_lossy(&out.stdout).contains("REMOVED"))
    }

    fn default_install_dir() -> Option<PathBuf> {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .map(|d| d.join("Programs").join("zipR"))
    }

    fn add_submenu_root(root: &str, gui_icon: Option<&str>) -> Result<()> {
        reg_add_sz(root, "MUIVerb", "zipR")?;
        reg_add_sz(root, "SubCommands", "")?;
        if let Some(icon) = gui_icon {
            reg_add_sz(root, "Icon", icon)?;
        }
        Ok(())
    }

    fn add_submenu_item(
        parent_shell: &str,
        key_name: &str,
        label: &str,
        command: &str,
        icon: Option<&str>,
    ) -> Result<()> {
        let item = format!("{parent_shell}\\{key_name}");
        reg_add_default(&item, label)?;
        reg_add_sz(&item, "MUIVerb", label)?;
        if let Some(ic) = icon {
            reg_add_sz(&item, "Icon", ic)?;
        }
        reg_add_default(&format!("{item}\\command"), command)?;
        Ok(())
    }

    pub fn status() -> IntegrationStatus {
        let (cli_path, gui_path) = discover_binaries();
        let context_menu = reg_key_exists(r"HKCU\Software\Classes\*\shell\zipR")
            || reg_key_exists(r"HKCU\Software\Classes\Directory\shell\zipR");
        let file_associations = reg_key_exists(r"HKCU\Software\Classes\zipR.Archive")
            && reg_key_exists(r"HKCU\Software\zipR\Capabilities");
        let in_path = cli_path
            .as_deref()
            .and_then(Path::parent)
            .is_some_and(dir_in_env_path);

        let mut details = Vec::new();
        if context_menu {
            details.push(
                "Registered HKCU cascaded zipR menu (on Windows 11, check \"Show more options\" or press Shift+F10)."
                    .to_string(),
            );
        }
        if file_associations {
            details.push(
                "Registered HKCU\\Software\\RegisteredApplications\\zipR for Settings → Default Apps."
                    .to_string(),
            );
        }

        IntegrationStatus {
            platform: std::env::consts::OS,
            context_menu,
            file_associations,
            desktop_entry: false,
            in_path,
            cli_path,
            gui_path,
            details,
        }
    }

    pub fn apply(opts: &IntegrationOptions) -> Result<IntegrationReport> {
        let (cli_path, gui_path) = discover_binaries();
        let cli_str = cli_path.as_deref().map(validate_exe_path).transpose()?;
        let gui_str = gui_path.as_deref().map(validate_exe_path).transpose()?;
        let gui_icon = gui_str.as_deref().map(|g| format!("\"{g}\",0"));
        let mut actions = Vec::new();
        let mut warnings = Vec::new();

        if opts.file_associations {
            if let Some(gui) = gui_str.as_deref() {
                let open_cmd = format!("\"{gui}\" \"%1\"");
                let icon_val = format!("\"{gui}\",0");

                reg_add_default(&format!(r"HKCU\Software\Classes\{PROGID}"), "zipR Archive")?;
                reg_add_default(
                    &format!(r"HKCU\Software\Classes\{PROGID}\DefaultIcon"),
                    &icon_val,
                )?;
                reg_add_default(
                    &format!(r"HKCU\Software\Classes\{PROGID}\shell\open\command"),
                    &open_cmd,
                )?;

                reg_add_default(r"HKCU\Software\Classes\.zipr", PROGID)?;
                for ext in ARCHIVE_EXTENSIONS {
                    reg_add_sz(
                        &format!(r"HKCU\Software\Classes\{ext}\OpenWithProgids"),
                        PROGID,
                        "",
                    )?;
                }

                let app_key = r"HKCU\Software\Classes\Applications\zipr-gui.exe";
                reg_add_sz(app_key, "FriendlyAppName", "zipR")?;
                reg_add_default(&format!(r"{app_key}\shell\open\command"), &open_cmd)?;
                for ext in ARCHIVE_EXTENSIONS {
                    reg_add_sz(&format!(r"{app_key}\SupportedTypes"), ext, "")?;
                }

                let cap_key = r"HKCU\Software\zipR\Capabilities";
                reg_add_sz(cap_key, "ApplicationName", "zipR")?;
                reg_add_sz(cap_key, "ApplicationDescription", APP_DESC)?;
                for ext in ARCHIVE_EXTENSIONS {
                    reg_add_sz(&format!(r"{cap_key}\FileAssociations"), ext, PROGID)?;
                }
                reg_add_sz(
                    r"HKCU\Software\RegisteredApplications",
                    "zipR",
                    r"Software\zipR\Capabilities",
                )?;
                actions.push(format!(
                    "Registered HKCU ProgID, OpenWithProgids, and Default Apps capabilities for {} extensions",
                    ARCHIVE_EXTENSIONS.len()
                ));
            } else {
                warnings.push(
                    "zipr-gui.exe not found; skipped HKCU file-association registration"
                        .to_string(),
                );
            }
        }

        if opts.context_menu {
            if cli_str.is_none() && gui_str.is_none() {
                warnings.push(
                    "Neither zipr.exe nor zipr-gui.exe found; skipped context menu registration"
                        .to_string(),
                );
            } else {
                // All files (*)
                let star_root = r"HKCU\Software\Classes\*\shell\zipR";
                let star_shell = r"HKCU\Software\Classes\*\shell\zipR\shell";
                add_submenu_root(star_root, gui_icon.as_deref())?;
                if let Some(gui) = gui_str.as_deref() {
                    add_submenu_item(
                        star_shell,
                        "01_open",
                        "Open with zipR",
                        &format!("\"{gui}\" \"%1\""),
                        gui_icon.as_deref(),
                    )?;
                }
                if let Some(cli) = cli_str.as_deref() {
                    add_submenu_item(
                        star_shell,
                        "02_zip",
                        "Compress to .zip",
                        &build_windows_cmd_compress(cli, ".zip"),
                        None,
                    )?;
                    add_submenu_item(
                        star_shell,
                        "03_zipr",
                        "Compress to .zipr",
                        &build_windows_cmd_compress(cli, ".zipr"),
                        gui_icon.as_deref(),
                    )?;
                }

                // Directories
                if let Some(cli) = cli_str.as_deref() {
                    let dir_root = r"HKCU\Software\Classes\Directory\shell\zipR";
                    let dir_shell = r"HKCU\Software\Classes\Directory\shell\zipR\shell";
                    add_submenu_root(dir_root, gui_icon.as_deref())?;
                    add_submenu_item(
                        dir_shell,
                        "01_zip",
                        "Compress to .zip",
                        &build_windows_cmd_compress(cli, ".zip"),
                        None,
                    )?;
                    add_submenu_item(
                        dir_shell,
                        "02_zipr",
                        "Compress to .zipr",
                        &build_windows_cmd_compress(cli, ".zipr"),
                        gui_icon.as_deref(),
                    )?;
                }

                // Archive extensions via SystemFileAssociations
                for ext in ARCHIVE_EXTENSIONS {
                    let root = format!(r"HKCU\Software\Classes\SystemFileAssociations\{ext}\shell\zipR");
                    let shell = format!(r"{root}\shell");
                    add_submenu_root(&root, gui_icon.as_deref())?;
                    if let Some(gui) = gui_str.as_deref() {
                        add_submenu_item(
                            &shell,
                            "01_open",
                            "Open with zipR",
                            &format!("\"{gui}\" \"%1\""),
                            gui_icon.as_deref(),
                        )?;
                    }
                    if let Some(cli) = cli_str.as_deref() {
                        add_submenu_item(
                            &shell,
                            "02_extract_here",
                            "Extract Here",
                            &build_windows_cmd_extract_here(cli),
                            None,
                        )?;
                        add_submenu_item(
                            &shell,
                            "03_extract_sub",
                            "Extract to Subfolder",
                            &build_windows_cmd_extract_subfolder(cli),
                            None,
                        )?;
                        add_submenu_item(
                            &shell,
                            "04_verify",
                            "Verify Integrity",
                            &build_windows_cmd_verify(cli),
                            None,
                        )?;
                        add_submenu_item(
                            &shell,
                            "05_zipr",
                            "Compress to .zipr",
                            &build_windows_cmd_compress(cli, ".zipr"),
                            gui_icon.as_deref(),
                        )?;
                    }
                }
                actions.push(format!(
                    "Registered HKCU cascaded zipR context menu for files, folders, and {} archive extensions",
                    ARCHIVE_EXTENSIONS.len()
                ));
            }
        }

        if opts.add_to_path {
            let bin_dir = cli_path
                .as_deref()
                .and_then(Path::parent)
                .or_else(|| gui_path.as_deref().and_then(Path::parent))
                .map(Path::to_path_buf)
                .or_else(default_install_dir);
            if let Some(dir) = bin_dir {
                let dir_str = validate_exe_path(&dir)?;
                if add_user_path(&dir_str)? {
                    actions.push(format!("Added {dir_str} to HKCU User PATH"));
                } else {
                    actions.push(format!("{dir_str} is already in HKCU User PATH"));
                }
                warnings.push(
                    "Restart open terminals for HKCU User PATH changes to take effect.".to_string(),
                );
            } else {
                warnings.push(
                    "Could not determine install directory to add to HKCU User PATH".to_string(),
                );
            }
        }

        Ok(IntegrationReport {
            actions,
            warnings,
            status: status(),
        })
    }

    pub fn remove() -> Result<IntegrationReport> {
        let (cli_path, gui_path) = discover_binaries();
        let mut actions = Vec::new();
        let warnings = Vec::new();

        reg_delete_default_if_matches(r"HKCU\Software\Classes\.zipr", PROGID, &mut actions)?;
        for ext in ARCHIVE_EXTENSIONS {
            reg_delete_value_if_exists(
                &format!(r"HKCU\Software\Classes\{ext}\OpenWithProgids"),
                PROGID,
                &mut actions,
            )?;
            reg_delete_tree_if_exists(
                &format!(r"HKCU\Software\Classes\SystemFileAssociations\{ext}\shell\zipR"),
                &mut actions,
            )?;
        }
        reg_delete_tree_if_exists(r"HKCU\Software\Classes\*\shell\zipR", &mut actions)?;
        reg_delete_tree_if_exists(r"HKCU\Software\Classes\Directory\shell\zipR", &mut actions)?;
        reg_delete_tree_if_exists(&format!(r"HKCU\Software\Classes\{PROGID}"), &mut actions)?;
        reg_delete_tree_if_exists(
            r"HKCU\Software\Classes\Applications\zipr-gui.exe",
            &mut actions,
        )?;
        reg_delete_tree_if_exists(r"HKCU\Software\zipR", &mut actions)?;
        reg_delete_value_if_exists(
            r"HKCU\Software\RegisteredApplications",
            "zipR",
            &mut actions,
        )?;

        let mut dirs_to_remove = Vec::new();
        if let Some(d) = default_install_dir() {
            dirs_to_remove.push(d);
        }
        for bin in [cli_path, gui_path].into_iter().flatten() {
            if let Some(parent) = bin.parent() {
                if let Some(name) = parent.file_name().and_then(|n| n.to_str()) {
                    if (name.eq_ignore_ascii_case("zipR") || name.eq_ignore_ascii_case("bin"))
                        && !dirs_to_remove.iter().any(|p| p == parent)
                    {
                        dirs_to_remove.push(parent.to_path_buf());
                    }
                }
            }
        }
        for dir in dirs_to_remove {
            if let Ok(dir_str) = validate_exe_path(&dir) {
                if remove_user_path(&dir_str)? {
                    actions.push(format!("Removed {dir_str} from HKCU User PATH"));
                }
            }
        }

        Ok(IntegrationReport {
            actions,
            warnings,
            status: status(),
        })
    }
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Inspects the current platform for installed zipR desktop/shell/PATH integration.
pub fn integration_status() -> IntegrationStatus {
    #[cfg(target_os = "linux")]
    {
        linux_impl::status()
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::status()
    }
    #[cfg(target_os = "windows")]
    {
        windows_impl::status()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let (cli_path, gui_path) = discover_binaries();
        let in_path = cli_path
            .as_deref()
            .and_then(Path::parent)
            .is_some_and(dir_in_env_path);
        IntegrationStatus {
            platform: std::env::consts::OS,
            context_menu: false,
            file_associations: false,
            desktop_entry: false,
            in_path,
            cli_path,
            gui_path,
            details: vec!["Automatic OS integration is not implemented on this platform.".into()],
        }
    }
}

/// Applies the requested zero-admin per-user OS integration steps.
pub fn apply_integration(opts: &IntegrationOptions) -> Result<IntegrationReport> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::apply(opts)
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::apply(opts)
    }
    #[cfg(target_os = "windows")]
    {
        windows_impl::apply(opts)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = opts;
        Ok(IntegrationReport {
            actions: Vec::new(),
            warnings: vec!["Automatic OS integration is not implemented on this platform.".into()],
            status: integration_status(),
        })
    }
}

/// Removes zipR's per-user OS integration artifacts cleanly and idempotently.
pub fn remove_integration() -> Result<IntegrationReport> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::remove()
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::remove()
    }
    #[cfg(target_os = "windows")]
    {
        windows_impl::remove()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(IntegrationReport {
            actions: Vec::new(),
            warnings: vec!["Automatic OS integration is not implemented on this platform.".into()],
            status: integration_status(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_and_extension_safety() {
        assert_eq!(ZIPR_APP_ID, "io.github.aryan007h.zipr");
        assert_eq!(ZIPR_VERSION, env!("CARGO_PKG_VERSION"));
        assert!(ZIPR_ICON_SVG.contains("#26398C"));
        assert!(ZIPR_ICON_SVG.contains("#E8B55A"));
        assert!(ZIPR_ICON_SVG.contains("#F05A37"));
        assert!(ZIPR_ICON_SVG.contains("xmlns=\"http://www.w3.org/2000/svg\""));

        assert!(ARCHIVE_EXTENSIONS.contains(&".zipr"));
        assert!(ARCHIVE_EXTENSIONS.contains(&".zip"));
        assert!(ARCHIVE_EXTENSIONS.contains(&".7z"));
        assert!(ARCHIVE_EXTENSIONS.contains(&".001"));
        for forbidden in [".exe", ".dll", ".elf", ".bin", ".dylib"] {
            assert!(
                !ARCHIVE_EXTENSIONS.contains(&forbidden),
                "must not register dangerous extension {forbidden}"
            );
        }

        assert!(ARCHIVE_MIME_TYPES.contains(&"application/x-zipr"));
        assert!(ARCHIVE_MIME_TYPES.contains(&"application/zip"));
        assert!(ARCHIVE_MIME_TYPES.contains(&"application/x-7z-compressed"));
        assert!(ARCHIVE_MIME_TYPES.contains(&"application/vnd.rar"));
    }

    #[test]
    fn options_and_status_serde_roundtrip() {
        let opts = IntegrationOptions::default();
        assert!(opts.context_menu);
        assert!(opts.file_associations);
        assert!(opts.add_to_path);
        assert!(opts.desktop_entry);

        let cfg = IntegrationConfig::default();
        assert!(!cfg.prompted);
        let cfg_json = serde_json::to_string(&cfg).unwrap();
        let cfg_back: IntegrationConfig = serde_json::from_str(&cfg_json).unwrap();
        assert_eq!(cfg_back, cfg);

        // Corrupt / partial JSON defaults cleanly.
        let partial: IntegrationConfig = serde_json::from_str("{}").unwrap();
        assert!(!partial.prompted);
        assert_eq!(partial.version, ZIPR_VERSION);

        let status = IntegrationStatus {
            platform: std::env::consts::OS,
            context_menu: true,
            file_associations: false,
            desktop_entry: true,
            in_path: true,
            cli_path: Some(PathBuf::from("/usr/local/bin/zipr")),
            gui_path: Some(PathBuf::from("/usr/local/bin/zipr-gui")),
            details: vec!["ok".into()],
        };
        let report = IntegrationReport {
            actions: vec!["installed".into()],
            warnings: vec![],
            status: status.clone(),
        };
        let json = serde_json::to_string(&report).unwrap();
        let decoded: IntegrationReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, report);
        assert_eq!(decoded.status.platform, status.platform);
    }

    #[test]
    fn validate_exe_path_rejects_controls() {
        assert!(validate_exe_path(Path::new("")).is_err());
        assert!(validate_exe_path(Path::new("/tmp/a\0b")).is_err());
        assert!(validate_exe_path(Path::new("/tmp/a\nb")).is_err());
        assert!(validate_exe_path(Path::new("/tmp/a\rb")).is_err());
        assert!(validate_exe_path(Path::new("/tmp/a\x1bb")).is_err());
        assert!(validate_exe_path(Path::new("/tmp/a\tb")).is_err());
        assert_eq!(
            validate_exe_path(Path::new("/home/alice/my apps/zipr")).unwrap(),
            "/home/alice/my apps/zipr"
        );
    }

    #[test]
    fn quoting_and_xml_escaping() {
        assert_eq!(
            xml_escape("a & b < c > \"d\" 'e'"),
            "a &amp; b &lt; c &gt; &quot;d&quot; &apos;e&apos;"
        );
        assert_eq!(sh_single_quote("/tmp/it's $1"), "'/tmp/it'\\''s $1'");
        assert_eq!(
            desktop_exec_quote("/tmp/a\\b\"c`$d%f"),
            "\"/tmp/a\\\\b\\\"c\\`\\$d%%f\""
        );
        assert_eq!(
            fish_single_quote("/tmp/a\\b'c"),
            "'/tmp/a\\\\b\\'c'"
        );
    }

    #[test]
    fn linux_generators_preserve_cli_order_and_escape_safely() {
        let gui = "/home/o'brien/my $apps/zipr-gui";
        let cli = "/home/o'brien/100% bin/zipr";

        let desktop = build_linux_desktop_entry(gui);
        assert!(desktop.contains("[Desktop Entry]"));
        assert!(desktop.contains("Categories=Utility;Archiving;Compression;"));
        assert!(desktop.contains("Exec=\"/home/o'brien/my \\$apps/zipr-gui\" %f"));
        assert!(desktop.contains("application/x-zipr;"));

        let mime = build_linux_mime_xml();
        assert!(mime.contains("type=\"application/x-zipr\""));
        assert!(mime.contains("<glob pattern=\"*.zipr\"/>"));

        let dolphin = build_dolphin_service_menu(cli, gui);
        assert!(dolphin.contains("X-KDE-Submenu=zipR"));
        assert!(dolphin.contains("OpenZipr;ExtractHere;ExtractSubfolder;VerifyIntegrity;CompressZip;CompressZipr;"));
        // Verify source-before-dest order on zipr a:
        assert!(dolphin.contains(r#"\"\$cli\" a \"\$src\" \"\${src}\"'.zip'"#));
        assert!(dolphin.contains(r#"\"\$cli\" a \"\$src\" \"\${src}\"'.zipr'"#));
        assert!(dolphin.contains("%%"));

        let nemo = build_nemo_action(
            "Extract Here (zipR)",
            "Extract archive",
            "/bin/sh -c \"echo\" zipr %F",
            Some(&[".zipr", ".7z"]),
            "notnone",
            "archive-extract",
        );
        assert!(nemo.contains("Extensions=zipr;7z;\n"));
        assert!(nemo.contains("Quote=double\n"));

        let nemo_any = build_nemo_action("Compress", "Pack", "cmd %F", None, "notnone", "zipr");
        assert!(nemo_any.contains("Extensions=any;\n"));

        let nautilus = build_nautilus_script("  /usr/bin/zipr t \"$f\"");
        assert!(nautilus.starts_with("#!/bin/sh\n"));
        assert!(nautilus.contains("while IFS= read -r f; do"));
        assert!(nautilus.contains("NAUTILUS_SCRIPT_SELECTED_FILE_PATHS"));
        assert!(!nautilus.contains("sh -c"));
    }

    #[test]
    fn macos_workflow_generators_use_argv_input_and_xml_escape() {
        let name = "zipR - Open & Extract <Here>";
        let plist = build_macos_workflow_plist(name);
        assert!(plist.contains("NSServices"));
        assert!(plist.contains("runWorkflowAsService"));
        assert!(plist.contains("zipR - Open &amp; Extract &lt;Here&gt;"));
        assert!(plist.contains("com.apple.finder"));

        let script = "cli='/opt/a&b/zipr'\nfor f in \"$@\"; do \"$cli\" a \"$f\" \"${f}.zipr\"; done";
        let wflow = build_macos_workflow_wflow(script);
        assert!(wflow.contains("<key>inputMethod</key>\n          <integer>1</integer>"));
        assert!(wflow.contains("com.apple.RunShellScript"));
        assert!(wflow.contains("/opt/a&amp;b/zipr"));
        assert!(wflow.contains("&quot;$@&quot;"));
    }

    #[test]
    fn path_block_upsert_and_strip_are_idempotent() {
        let initial = "export EDITOR=vim\n";
        let once = upsert_path_block(initial, "/home/alice/.local/bin");
        let twice = upsert_path_block(&once, "/home/alice/.local/bin");
        assert_eq!(once, twice);
        assert!(once.contains(PATH_BLOCK_START));
        assert!(once.contains(PATH_BLOCK_END));
        assert!(once.contains("'/home/alice/.local/bin'"));

        let stripped = strip_path_block(&once);
        assert_eq!(stripped, initial);

        let moved = upsert_path_block(&once, "/opt/zipr/bin");
        assert_eq!(moved.matches(PATH_BLOCK_START).count(), 1);
        assert!(moved.contains("'/opt/zipr/bin'"));
        assert!(!moved.contains("/home/alice/.local/bin"));

        // Unclosed marker must not destroy trailing user configuration.
        let broken = "export A=1\n# >>> zipR PATH >>>\nexport KEEP=2\n";
        assert_eq!(strip_path_block(broken), broken);

        // Fish config uses fish quoting and contains check.
        let fish = build_fish_path_config("/home/o'brien/bin");
        assert!(fish.contains("contains -- $_zipr_bin $PATH"));
        assert!(fish.contains("'/home/o\\'brien/bin'"));
    }

    #[test]
    fn windows_command_builders_quote_cleanly_and_keep_pack_order() {
        let cli = r"C:\Program Files\zipR\zipr.exe";
        let eh = build_windows_cmd_extract_here(cli);
        assert!(eh.contains(r#""C:\Program Files\zipR\zipr.exe" x "%~fI" -o "%~dpI.""#));
        let es = build_windows_cmd_extract_subfolder(cli);
        assert!(es.contains(r#"if /I "%~xJ"==".tar""#));
        assert!(es.contains(r#"-o "%~dpnJ.""#));
        assert!(es.contains(r#"-o "%~dpnI.""#));
        let v = build_windows_cmd_verify(cli);
        assert_eq!(
            v,
            r#"cmd.exe /c ""C:\Program Files\zipR\zipr.exe" t "%1" & pause""#
        );
        let cz = build_windows_cmd_compress(cli, ".zip");
        assert_eq!(
            cz,
            r#"cmd.exe /c ""C:\Program Files\zipR\zipr.exe" a "%1" "%1.zip" || pause""#
        );
        let czr = build_windows_cmd_compress(cli, ".zipr");
        assert_eq!(
            czr,
            r#"cmd.exe /c ""C:\Program Files\zipR\zipr.exe" a "%1" "%1.zipr" || pause""#
        );
    }

    #[test]
    fn atomic_write_roundtrip_creates_parent_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("nested").join("config.json");
        atomic_write_with_mode(&target, b"{\"ok\":true}\n", None).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"ok\":true}\n");
        atomic_write_with_mode(&target, b"{\"ok\":false}\n", None).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"ok\":false}\n");
    }

    #[test]
    fn strip_archive_stem_expr_contains_compound_and_guard() {
        let expr = strip_archive_stem_expr("f");
        assert!(expr.contains("*.tar.gz|*.tar.bz2|*.tar.xz|*.tar.zst"));
        assert!(expr.contains("_extracted"));
        assert!(expr.contains("${f##*/}"));
    }
}
