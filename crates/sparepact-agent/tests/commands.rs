//! The commands around sharing less space, run as the real program against a
//! coordinator made up here: one that knows the rule, one from before it
//! (404), and none at all.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    body::Bytes,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use serde_json::{Value, json};
use sparepact_agent::{autobackup::FolderConfig, locations::LocationConfig, setup, state::State};
use sparepact_backup::repo::source_tag;
use sparepact_core::MasterKey;
use sparepact_protocol::{
    AccountCreated,
    auth::{DeviceKey, HDR_DEVICE, HDR_NONCE, HDR_RESPONSE_SIGNATURE},
};

const CASE: &str = "5a5a5a5a5a5a5a5a";
const GB: u64 = 1_000_000_000;

struct Fake {
    key: DeviceKey,
    /// From before the rule: doesn't know its calls or fields.
    old: bool,
    preview: Value,
    account: Value,
    devices: Value,
    tag: String,
    /// The choice was made often enough: 409.
    enough: bool,
    /// Everything but GETs: "METHOD path", and the body.
    calls: Vec<(String, Value)>,
}

impl Fake {
    fn answer(&mut self, m: &str, path: &str, body: &[u8]) -> (u16, Value) {
        let body = serde_json::from_slice(body).unwrap_or(Value::Null);
        let leaving = json!({"leaving_since": 5, "pieces_left": 3, "bytes_left": 100});
        if m != "GET" {
            self.calls.push((format!("{m} {path}"), body));
        }
        let other = "0b".repeat(32);
        match (m, path) {
            ("GET", "/v0/account") => (200, self.account.clone()),
            ("GET", "/v0/devices") => (200, self.devices.clone()),
            ("GET", "/v0/snapshots") => (
                200,
                json!({"snapshots": [{"id": "01", "created": 1, "source_tag": self.tag, "header": {"block": "ab", "offset": 0, "len": 1, "hash": "cd"}}]}),
            ),
            ("POST", "/v0/share-preview") if !self.old => (200, self.preview.clone()),
            ("POST", p) if p.ends_with("/leave") => (200, leaving),
            ("DELETE", p) if p == format!("/v0/devices/{other}") => (204, Value::Null),
            ("POST", p) if self.enough && p.ends_with("/keep") => (409, json!({"error": "already chosen 3 times; share more space"})),
            ("POST", p) if !self.old && p == format!("/v0/shortfalls/{CASE}/keep") => (204, Value::Null),
            ("POST", p) if !self.old && p == format!("/v0/shortfalls/{CASE}/dispute") => {
                let c = &mut self.account["shortfalls"][0];
                (c["can_dispute"], c["not_before"]) = (false.into(), 4_000_400_000u64.into());
                (200, c.clone())
            }
            _ => (404, json!({"error": "no such call"})),
        }
    }
}

struct Env {
    tmp: tempfile::TempDir,
    fake: Arc<Mutex<Fake>>,
    me: String,
}

impl Env {
    /// A device that backs up "docs" and shares 5 and 3 GB on two drives.
    async fn new(old: bool) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let (dk, coord, key) = (DeviceKey::generate(), DeviceKey::generate(), MasterKey::generate());
        let me = dk.device_id();
        let docs = tmp.path().join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let docs = docs.canonicalize().unwrap();
        let dev = |id: &str, donates: bool| {
            json!({"device_id": id, "name": "pc", "platform": "linux", "can_backup": true, "can_donate": donates,
                "created_at": 1, "last_seen": 1, "uptime_pct": 99})
        };
        let mut account = json!({"account_id": "ac".repeat(16), "has_recovery_code": true, "pending": [],
            "standing": {"stars": 1, "earned": 1, "donating": true, "donating_since": 1, "uptime_pct": 99, "strikes": [],
                "strikes_clear_at": null, "warning": null, "frozen": false, "paused": [], "backup_device_limit": 3, "ratio": "2:1",
                "credit_enforced": true}});
        if !old {
            account["shortfalls"] = json!([{"id": CASE, "cause": "choice", "state": "open", "since": 1_700_000_000,
                "not_before": 4_000_000_000u64, "used_bytes": 5 * GB, "keep_bytes": 3 * GB, "can_dispute": true}]);
        }
        let fake = Arc::new(Mutex::new(Fake {
            old,
            preview: json!({"used_bytes": 5 * GB, "keep_now_bytes": 6 * GB, "keep_after_bytes": 2 * GB, "mode": "on", "cause": "choice", "days": 3}),
            account,
            devices: json!({"devices": [dev(&me, true), dev(&"0b".repeat(32), true)]}),
            tag: source_tag(&key, &docs.to_string_lossy()),
            calls: vec![],
            enough: false,
            key: coord,
        }));
        let f = fake.clone();
        let app = axum::Router::new().fallback(move |m: Method, u: Uri, h: HeaderMap, body: Bytes| {
            let f = f.clone();
            async move {
                let mut f = f.lock().unwrap();
                let (status, reply) = f.answer(m.as_str(), u.path(), &body);
                let reply = if reply.is_null() { vec![] } else { reply.to_string().into_bytes() };
                let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                let sig = f.key.sign_response(&get(HDR_DEVICE), &get(HDR_NONCE), m.as_str(), u.path(), status, &reply);
                (StatusCode::from_u16(status).unwrap(), [(HDR_RESPONSE_SIGNATURE, sig)], reply).into_response()
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let created = AccountCreated { account_id: "ac".repeat(16), device_id: me.clone() };
        let new = setup::NewDevice { name: "pc".into(), can_backup: true, donates: true, donate_bytes: 0 };
        let mut cfg = setup::config(&base, &created, &new.registration(), 0);
        cfg.coordinator_key = Some(fake.lock().unwrap().key.device_id());
        cfg.folders = vec![FolderConfig::new(docs.clone())];
        for (d, gb) in [("a", 5), ("b", 3)] {
            // Used before, as every version leaves it.
            std::fs::create_dir_all(tmp.path().join(d).join(".tmp")).unwrap();
            cfg.locations.push(LocationConfig::new(tmp.path().join(d), gb * GB));
        }
        let state = State::create(&tmp.path().join("state"), cfg, &dk, Some(&key)).unwrap();
        let mut st = sparepact_agent::autobackup::Statuses::default();
        let status = sparepact_agent::autobackup::FolderStatus { last_ok: Some(1), bytes: 5 * GB, ..Default::default() };
        st.folders.insert(sparepact_agent::autobackup::folder_key(&docs), status);
        st.save(&state).unwrap();
        Env { tmp, fake, me }
    }

    fn dir(&self) -> PathBuf {
        self.tmp.path().join("state")
    }

    fn path(&self, name: &str) -> String {
        self.tmp.path().join(name).display().to_string()
    }

    /// Runs the program: whether it succeeded, and all it said.
    async fn run(&self, args: &[&str]) -> (bool, String) {
        run(&self.dir(), args).await
    }

    fn shared(&self) -> Vec<u64> {
        State::load(&self.dir()).unwrap().config.locations.iter().map(|l| l.bytes / 1_000_000).collect()
    }

    /// The calls since the last look, without the questions; and those.
    fn calls(&self) -> (Vec<String>, Vec<Value>) {
        let all = std::mem::take(&mut self.fake.lock().unwrap().calls);
        let (asked, did): (Vec<_>, Vec<_>) = all.into_iter().partition(|(c, _)| c == "POST /v0/share-preview");
        (did.into_iter().map(|(c, _)| c).collect(), asked.into_iter().map(|(_, b)| b).collect())
    }

    /// Nobody answers from now on.
    fn unplug(&self) {
        let mut st = State::load(&self.dir()).unwrap();
        st.config.coordinator = "http://127.0.0.1:9".into();
        st.save_config().unwrap();
    }
}

async fn run(dir: &Path, args: &[&str]) -> (bool, String) {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sparepact-agent"));
    c.arg("--state").arg(dir).args(args).env("RUST_LOG", "error").stdin(std::process::Stdio::null());
    let o = tokio::task::spawn_blocking(move || c.output().unwrap()).await.unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

const GENERAL: &str = "part of your backup may be deleted after warnings";
const AGAIN: &str = "Nothing changed. To go ahead, run it again with --yes";

/// Each command that shares less: first it says what that means and changes
/// nothing; with `--yes` it goes ahead. A coordinator from before the rule
/// can't say what it means, and the user is told that much.
#[tokio::test(flavor = "multi_thread")]
async fn sharing_less_asks_first() {
    for old in [false, true] {
        let e = Env::new(old).await;
        let says = |out: &str| {
            assert!(out.contains(AGAIN) && out.contains("Error"), "{out}");
            if old {
                assert!(out.contains(GENERAL) && !out.contains("may be deleted)"), "{out}");
            } else {
                assert!(out.contains("You'll have 3 days to share more again") && out.contains("5.00 GB  (may be deleted)"), "{out}");
            }
        };
        let (a, b, other) = (e.path("a"), e.path("b"), "0b".repeat(32));

        // A smaller share on one drive: the question names the new total.
        let (ok, out) = e.run(&["location", "set", &a, "--gb", "2"]).await;
        assert!(!ok, "a script must not take it for done");
        says(&out);
        assert_eq!(e.shared(), [5000, 3000]);
        let (did, asked) = e.calls();
        assert!(did.is_empty());
        assert_eq!(asked, [json!({"device_id": e.me, "set_bytes": 5 * GB, "lost_bytes": 0})]);
        assert!(e.run(&["location", "set", &a, "--gb", "2", "--yes"]).await.0);
        assert_eq!(e.shared(), [2000, 3000]);
        // More isn't asked about.
        e.calls();
        assert!(e.run(&["location", "set", &a, "--gb", "2.5"]).await.0);
        assert_eq!((e.shared(), e.calls().1.len()), (vec![2500, 3000], 0));

        let (ok, out) = e.run(&["location", "remove", &b]).await;
        assert!(!ok, "a script must not take it for done");
        says(&out);
        assert_eq!(e.shared(), [2500, 3000]);
        assert!(e.run(&["location", "remove", &b, "--yes"]).await.0);
        assert_eq!(e.shared(), [2500]);

        e.calls();
        let (ok, out) = e.run(&["leave", "--no-wait"]).await;
        assert!(!ok, "a script must not take it for done");
        says(&out);
        let (did, asked) = e.calls();
        assert!(did.is_empty(), "{did:?}");
        assert_eq!(asked, [json!({"device_id": e.me, "lost_bytes": 0})], "no set_bytes: the device goes");
        let (ok, out) = e.run(&["leave", "--no-wait", "--yes"]).await;
        assert!(ok && out.contains("3 pieces"), "{out}");
        assert_eq!(e.calls().0, [format!("POST /v0/devices/{}/leave", e.me)]);
        // Only starting is asked about.
        assert!(!e.run(&["leave", "--status"]).await.1.contains(AGAIN));

        e.calls();
        let (ok, out) = e.run(&["remove-device", &other]).await;
        assert!(!ok, "a script must not take it for done");
        says(&out);
        let (did, asked) = e.calls();
        assert!(did.is_empty());
        assert_eq!(asked[0]["device_id"], other.as_str());
        let (ok, out) = e.run(&["remove-device", &other, "--yes"]).await;
        assert!(ok && out.contains("removed 0b0b0b0b"), "{out}");
        assert_eq!(e.calls().0, [format!("DELETE /v0/devices/{other}")]);
        // One that shares nothing takes no space with it.
        e.fake.lock().unwrap().devices["devices"][1]["can_donate"] = false.into();
        assert!(e.run(&["remove-device", &other]).await.0);
        let (did, asked) = e.calls();
        assert_eq!((did.len(), asked.len()), (1, 0));
    }
}

/// The backup still fits: no question.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_asked_when_the_backup_still_fits() {
    let e = Env::new(false).await;
    e.fake.lock().unwrap().preview["keep_after_bytes"] = (5 * GB).into();
    let (ok, out) = e.run(&["location", "set", &e.path("a"), "--gb", "4"]).await;
    assert!(ok && !out.contains(AGAIN), "{out}");
    assert_eq!((e.shared(), e.calls().1.len()), (vec![4000, 3000], 1));
}

/// Nobody answers: the user is told what may happen. A change on this device
/// can be made anyway; what needs the coordinator fails and says so.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_coordinator() {
    let e = Env::new(false).await;
    e.unplug();
    let a = e.path("a");
    let (ok, out) = e.run(&["location", "set", &a, "--gb", "2"]).await;
    assert!(!ok && out.contains(GENERAL) && out.contains(AGAIN), "{out}");
    assert_eq!(e.shared(), [5000, 3000]);
    assert!(e.run(&["location", "set", &a, "--gb", "2", "--yes"]).await.0);
    assert!(e.run(&["location", "remove", &a]).await.1.contains(AGAIN));
    assert_eq!(e.shared(), [2000, 3000]);
    assert!(e.run(&["location", "remove", &a, "--yes"]).await.0);
    assert_eq!(e.shared(), [3000]);

    let (ok, out) = e.run(&["leave", "--no-wait"]).await;
    assert!(!ok && out.contains(GENERAL) && out.contains(AGAIN), "{out}");
    let docs = e.path("docs");
    let other = "0b".repeat(32);
    let fails: [&[&str]; 6] = [
        &["leave", "--no-wait", "--yes"],
        &["remove-device", &other],
        &["remove-device", &other, "--yes"],
        &["shortfall"],
        &["shortfall", "keep", &docs],
        &["shortfall", "not-me"],
    ];
    for args in fails {
        let (ok, out) = e.run(args).await;
        assert!(!ok && !out.trim().is_empty(), "{args:?}: {out}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_shortfall_commands() {
    let e = Env::new(false).await;
    let (ok, out) = e.run(&["shortfall"]).await;
    assert!(ok && out.contains("Your backup no longer fits") && out.contains("not before 2096-10-02") && out.contains("shortfall not-me"), "{out}");

    // What to keep: the folder's tag goes, not its name.
    let docs = e.path("docs");
    let tag = e.fake.lock().unwrap().tag.clone();
    let (ok, out) = e.run(&["shortfall", "keep", &docs, &docs]).await;
    assert!(ok && out.contains("1 folder(s) go last"), "{out}");
    let sent = std::mem::take(&mut e.fake.lock().unwrap().calls);
    assert_eq!(sent, [(format!("POST /v0/shortfalls/{CASE}/keep"), json!({"tags": [tag]}))]);
    assert!(e.run(&["shortfall", "keep"]).await.1.contains("no preference any more"));
    let sent = std::mem::take(&mut e.fake.lock().unwrap().calls);
    assert_eq!(sent[0].1, json!({"tags": []}));
    // Refused: the server's reason, and not a success.
    e.fake.lock().unwrap().enough = true;
    let (ok, out) = e.run(&["shortfall", "keep", &docs]).await;
    assert!(!ok && out.contains("Not saved: already chosen 3 times; share more space") && !out.contains("go last"), "{out}");
    e.fake.lock().unwrap().enough = false;
    e.calls();
    // A mistyped path isn't saved as a choice.
    let (ok, out) = e.run(&["shortfall", "keep", &docs, &e.path("dcos")]).await;
    assert!(!ok && out.contains("has no backup"), "{out}");
    assert!(e.calls().0.is_empty());

    let (ok, out) = e.run(&["shortfall", "not-me"]).await;
    assert!(ok && out.contains("Nothing is deleted before 2096-10-0"), "{out}");
    assert_eq!(e.calls().0, [format!("POST /v0/shortfalls/{CASE}/dispute")]);
    let (ok, out) = e.run(&["shortfall", "not-me"]).await;
    assert!(!ok && out.contains("said already"), "once: {out}");
    assert!(e.calls().0.is_empty());

    // Only tried out: the user is told nothing, and nothing can be sent.
    e.fake.lock().unwrap().account["shortfalls"][0]["practice"] = true.into();
    for args in [&["shortfall"][..], &["shortfall", "keep", &docs], &["shortfall", "not-me"]] {
        let (ok, out) = e.run(args).await;
        assert!(ok && out.contains("nothing is open"), "{args:?}: {out}");
    }
    assert!(e.calls().0.is_empty());

    // A coordinator from before the rule.
    let e = Env::new(true).await;
    for args in [&["shortfall"][..], &["shortfall", "keep", &e.path("docs")], &["shortfall", "not-me"]] {
        assert!(e.run(args).await.1.contains("nothing is open"), "{args:?}");
    }
    assert!(e.calls().0.is_empty());
}

/// A drive whose marker isn't this device's: refused without `--yes`, after
/// a warning; with it, used from then on.
#[tokio::test(flavor = "multi_thread")]
async fn a_drive_is_accepted_by_command() {
    let e = Env::new(false).await;
    e.unplug();
    let a = e.path("a");
    let mut st = State::load(&e.dir()).unwrap();
    st.config.locations[0].marker = Some("ab".repeat(16));
    st.save_config().unwrap();
    assert!(e.run(&["location", "list"]).await.1.contains("OFFLINE"));
    let (ok, out) = e.run(&["location", "accept", &a]).await;
    assert!(!ok && out.contains("counts as lost") && out.contains(AGAIN), "{out}");
    assert!(sparepact_agent::locations::read_marker(Path::new(&a)).is_none());
    let (ok, out) = e.run(&["location", "accept", &a, "--yes"]).await;
    assert!(ok && out.contains("is used from now on"), "{out}");
    assert!(!e.run(&["location", "list"]).await.1.contains("OFFLINE"));
    let (ok, out) = e.run(&["location", "accept", &a, "--yes"]).await;
    assert!(!ok && out.contains("in use already"), "{out}");
}

/// Needs no coordinator: the folder is this device's.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_folder_is_resumed_by_command() {
    let e = Env::new(false).await;
    e.unplug();
    let paused = || State::load(&e.dir()).unwrap().config.folders[0].paused_by_rule;
    let docs = e.path("docs");
    let (ok, out) = e.run(&["folder", "resume", &docs]).await;
    assert!(!ok && out.contains("isn't paused"), "{out}");
    let mut st = State::load(&e.dir()).unwrap();
    st.config.folders[0].paused_by_rule = Some(5);
    st.save_config().unwrap();
    assert!(e.run(&["folder", "list"]).await.1.contains("folder resume"));
    let (ok, out) = e.run(&["folder", "resume", &e.path("a")]).await;
    assert!(!ok && out.contains("isn't backed up") && paused().is_some(), "{out}");
    let (ok, out) = e.run(&["folder", "resume", &docs]).await;
    assert!(ok && out.contains("is backed up again") && paused().is_none(), "{out}");
}
