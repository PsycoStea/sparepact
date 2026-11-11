//! Writes a release's download page, `index.html` (docs/research/
//! download-page.md), from `packaging/download/index.html` and the files in
//! the release folder. Used by `scripts/release.sh`:
//!
//!   download_page <dir> <signing public key>
//!
//! Reads `<dir>/manifest.json` with the agent's own types; the installers
//! and `.deb`s are listed only when they're in `<dir>`, and the "check your
//! download" part only when `SHA256SUMS` is.

use std::{fmt::Write as _, fs, path::Path};

use anyhow::{Context, Result, bail};
use sparepact_agent::update::{Manifest, RELEASE_KEYS};

const TEMPLATE: &str = include_str!("../../../packaging/download/index.html");
const DOCKER_IMAGE: &str = "psycostea/sparepact-agent";
/// Where the files are served. Links are absolute because the coordinator also
/// serves this page at `/download` (no slash), where a relative link would
/// point at the site root; its CSP blocks `<base>`.
const AT: &str = "/download/";
/// Whether the page offers the Docker image. Off since 2026-10-20: the Docker Hub
/// repository is private, so `docker pull` fails for everyone but the owner.
/// Turn it back on when the image is public (or hosted somewhere people can pull from).
const SHOW_DOCKER: bool = false;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, key] = args.as_slice() else {
        bail!("usage: download_page <dir> <signing public key>");
    };
    if !RELEASE_KEYS.contains(&key.as_str()) {
        bail!("{key} isn't one of the release keys the agent trusts");
    }
    let dir = Path::new(dir);
    let m: Manifest = serde_json::from_slice(&fs::read(dir.join("manifest.json")).context("reading manifest.json")?)
        .context("parsing manifest.json")?;
    let page = render(&m, dir, key)?;
    fs::write(dir.join("index.html"), page)?;
    println!("wrote {}", dir.join("index.html").display());
    Ok(())
}

fn render(m: &Manifest, dir: &Path, key: &str) -> Result<String> {
    let v = &m.version;
    let have = |name: &str| dir.join(name).is_file();
    let size = |name: &str| fs::metadata(dir.join(name)).map(|md| mb(md.len())).unwrap_or_default();
    let plain = |platform: &str| m.files.get(platform).map(|f| f.name.clone());
    let mut s = String::new();

    // Windows
    let setup = format!("Sparepact-{v}-setup.exe");
    if have(&setup) {
        write!(
            s,
            r#"<section id="windows"><h2>Windows</h2>
<a class="button" href="{AT}{setup}">Download for Windows</a> <span class="muted">Windows 10 and 11, 64-bit · {}</span>
<ol><li>Open the installer. Windows says it protected your PC, because the installer isn't signed yet: click <b>More info</b>, then <b>Run anyway</b>.</li>
<li>Sparepact opens when it's done: enter your email and invite code.</li></ol>
<p class="muted">Later, open Sparepact from the Start menu.</p>"#,
            size(&setup)
        )?;
        if let Some(exe) = plain("x86_64-windows") {
            write!(s, r#"<details><summary>Without the installer</summary><p>The program on its own: <a href="{AT}{exe}">{exe}</a> ({}).</p></details>"#, size(&exe))?;
        }
        s.push_str("</section>\n");
    }

    // Mac
    let pkg = format!("Sparepact-{v}.pkg");
    if have(&pkg) {
        write!(
            s,
            r#"<section id="mac"><h2>Mac</h2>
<a class="button" href="{AT}{pkg}">Download for Mac</a> <span class="muted">Apple Silicon (M1 and later) · {}</span>
<ol><li>Open the downloaded file. macOS says it can't check the file is free of malware: click <b>Done</b> (not Move to Bin).</li>
<li>Open System Settings → Privacy &amp; Security, scroll down and click <b>Open Anyway</b>. You'll need an administrator password.</li>
<li>Sparepact opens when it's done: enter your email and invite code.</li></ol>
<p class="muted">Later, open Sparepact from Applications.</p>
</section>
"#,
            size(&pkg)
        )?;
    }

    // Linux
    let debs: Vec<(String, &str)> = [("amd64", "x86_64 (most PCs)"), ("arm64", "arm64 (Raspberry Pi 4/5, ARM servers)")]
        .into_iter()
        .map(|(arch, label)| (format!("sparepact-agent_{v}_{arch}.deb"), label))
        .filter(|(name, _)| have(name))
        .collect();
    if !debs.is_empty() || plain("x86_64-linux").is_some() {
        s.push_str(r#"<section id="linux"><h2>Linux</h2>"#);
        if !debs.is_empty() {
            s.push_str("<p>Debian, Ubuntu, Raspberry Pi OS and others based on them:</p>");
            // The window (`sparepact`) is built for 64-bit PCs only; installed
            // with the service in one apt run, the menu entry is there at once.
            let app = format!("sparepact_{v}_amd64.deb");
            for (name, label) in &debs {
                if name.ends_with("_amd64.deb") && have(&app) {
                    write!(
                        s,
                        r#"<p><b>{label}:</b> download both packages.</p>
<a class="button" href="{AT}{app}">Sparepact app (.deb)</a> <a class="button" href="{AT}{name}">Sparepact service (.deb)</a> <span class="muted">{} + {}</span>
<ol><li>Install them together: <code>sudo apt install ./{name} ./{app}</code></li>
<li>Open <b>Sparepact</b> from your apps menu and enter your email and invite code.</li></ol>
<p class="muted">Later, open Sparepact from your apps menu.</p>"#,
                        size(&app).replace(' ', "&nbsp;"),
                        size(name).replace(' ', "&nbsp;")
                    )?;
                } else {
                    write!(
                        s,
                        r#"<p><b>{label}:</b></p>
<a class="button" href="{AT}{name}">.deb for {label}</a> <span class="muted">{}</span>
<ol><li>Install it: <code>sudo apt install ./{name}</code></li>
<li>Open it in your browser with <code>sparepact-agent app</code> and enter your email and invite code.</li></ol>"#,
                        size(name)
                    )?;
                }
            }
        }
        let plains: Vec<String> = ["x86_64-linux", "aarch64-linux"].iter().filter_map(|p| plain(p)).collect();
        if !plains.is_empty() {
            s.push_str("<details><summary>Other distributions: the program on its own</summary><p>");
            for p in &plains {
                write!(s, r#"<a href="{AT}{p}">{p}</a> ({})<br>"#, size(p))?;
            }
            s.push_str("Needs glibc 2.31 or later. Start it with <code>sparepact-agent run</code> and keep it running (for example as a systemd user service), then open <code>sparepact-agent app</code> to set it up.</p></details>");
        }
        s.push_str("</section>\n");
    }

    // Docker. email_off stops Cloudflare's email obfuscation turning the example
    // address into "[email protected]": its decoder script is blocked by the page's CSP.
    if SHOW_DOCKER {
        write!(
            s,
            r#"<section id="docker"><h2>Docker</h2>
<p>For NAS boxes and servers (x86_64 and arm64), from Docker Hub:</p>
<pre>docker run -d --name sparepact --network host --restart unless-stopped \
  -v /your/disk/sparepact:/data {DOCKER_IMAGE}:{v}</pre>
<p>Set it up with your invite code:</p>
<!--email_off--><pre>docker exec -it sparepact sparepact-agent init --invite SPKT-… --email you@example.com</pre><!--/email_off-->
<p class="muted">Updates: <code>docker pull {DOCKER_IMAGE}:latest</code>, then recreate the container.</p>
</section>
"#
        )?;
    }

    // Checking a download
    if have("SHA256SUMS") && have("SHA256SUMS.minisig") {
        let others: Vec<&&str> = RELEASE_KEYS.iter().filter(|k| **k != key).collect();
        write!(
            s,
            r#"<section id="check"><h2>Check your download</h2>
<p><a href="{AT}SHA256SUMS">SHA256SUMS</a> lists every file of this release with its checksum, and is <a href="{AT}SHA256SUMS.minisig">signed</a> with Sparepact's release key. With <a href="https://jedisct1.github.io/minisign/">minisign</a> installed, in the folder you downloaded to:</p>
<pre>minisign -Vm SHA256SUMS -P {key}
sha256sum -c --ignore-missing SHA256SUMS</pre>
<p class="muted">On a Mac use <code>shasum -a 256 -c --ignore-missing SHA256SUMS</code>. Release signing key: <code>{key}</code>"#
        )?;
        if !others.is_empty() {
            let list = others.iter().map(|k| format!("<code>{k}</code>")).collect::<Vec<_>>().join(", ");
            write!(s, "; also trusted by the agent: {list}")?;
        }
        s.push_str(".</p></section>\n");
    }

    let published = time_string(m.published_at);
    Ok(TEMPLATE.replace("{{version}}", v).replace("{{published}}", &published).replace("{{sections}}", &s))
}

fn mb(b: u64) -> String {
    format!("{:.1} MB", b as f64 / 1_000_000.0)
}

/// `published_at` as a UTC date, e.g. "2026-10-18".
fn time_string(t: i64) -> String {
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = t.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}
