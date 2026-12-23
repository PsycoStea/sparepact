//! Setting up when the coordinator's answer is lost (security audit run 4,
//! R4-F3; roadmap P12.3): the new kit always reaches the user, and trying
//! again finishes what had worked.

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Bytes,
    extract::State as AxState,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use sparepact_agent::{
    recovery::Kit,
    setup::{self, NewDevice},
    state::State,
};
use sparepact_core::MasterKey;
use sparepact_protocol::{
    CreateAccountRequest, LinkDeviceRequest, RecoverRequest, SetRecoveryCode,
    auth::{DeviceKey, HDR_DEVICE, HDR_NONCE, HDR_RESPONSE_SIGNATURE},
};

/// What becomes of the answer to a call that was carried out.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Answer {
    Good,
    /// The connection's other end says something else (a proxy's 502).
    Unsigned,
    /// Signed, but the coordinator failed after it had committed.
    Broken,
    /// Refused, and nothing was done.
    No,
    /// Nothing was done, and no answer either.
    Lost,
}

#[derive(Default)]
struct Db {
    /// Device ID to account.
    devices: HashMap<String, String>,
    /// The account's recovery code.
    code: Option<String>,
    calls: Vec<String>,
    /// The first try is still on its way: `/v0/account` doesn't know the
    /// device until another request was refused.
    late: bool,
}

struct Fake {
    key: DeviceKey,
    db: Mutex<Db>,
    answer: Mutex<Answer>,
}

async fn handle(AxState(f): AxState<Arc<Fake>>, method: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let (dev, nonce, path) = (get(HDR_DEVICE), get(HDR_NONCE), uri.path().to_string());
    let how = *f.answer.lock().unwrap();
    let mut db = f.db.lock().unwrap();
    db.calls.push(format!("{method} {path}"));
    let acct = "a".repeat(32);
    let changes = method == Method::POST;
    let (mut status, mut out) = if changes && matches!(how, Answer::No | Answer::Lost) {
        (403, r#"{"error":"not today"}"#.to_string())
    } else {
        let created = format!(r#"{{"account_id":"{acct}","device_id":"{dev}","removed":[]}}"#);
        let known = db.devices.contains_key(&dev);
        match path.as_str() {
            "/v0/health" => (200, format!(r#"{{"status":"ok","coordinator_key":"{}"}}"#, f.key.device_id())),
            "/v0/account" if known && !db.late => (200, format!(r#"{{"account_id":"{acct}","has_recovery_code":true,"pending":[]}}"#)),
            "/v0/account" => (401, r#"{"error":"unknown or removed device"}"#.into()),
            "/v0/recovery-code" => {
                db.code = Some(serde_json::from_slice::<SetRecoveryCode>(&body).unwrap().recovery_code);
                (200, r#"{"pending":null}"#.into())
            }
            _ if known && std::mem::take(&mut db.late) => (409, r#"{"error":"device is already registered"}"#.into()),
            _ if known => (409, r#"{"error":"device is already registered"}"#.into()),
            "/v0/accounts" => {
                db.code = serde_json::from_slice::<CreateAccountRequest>(&body).unwrap().recovery_code;
                db.devices.insert(dev.clone(), acct.clone());
                (200, created)
            }
            "/v0/devices/link" => {
                let _: LinkDeviceRequest = serde_json::from_slice(&body).unwrap();
                db.devices.insert(dev.clone(), acct.clone());
                (200, created)
            }
            "/v0/recover" => {
                let r: RecoverRequest = serde_json::from_slice(&body).unwrap();
                if db.code.as_deref() == Some(r.recovery_code.as_str()) {
                    db.code = Some(r.new_recovery_code);
                    db.devices.insert(dev.clone(), acct.clone());
                    (200, created)
                } else {
                    (403, r#"{"error":"this recovery kit is not valid for any account"}"#.into())
                }
            }
            p => panic!("{p}"),
        }
    };
    if changes && how == Answer::Broken {
        (status, out) = (500, r#"{"error":"internal error"}"#.into());
    }
    let sig = f.key.sign_response(&dev, &nonce, method.as_str(), &path, status, out.as_bytes());
    let code = StatusCode::from_u16(status).unwrap();
    if changes && matches!(how, Answer::Unsigned | Answer::Lost) {
        return (StatusCode::BAD_GATEWAY, "<h1>502</h1>").into_response();
    }
    (code, [(HDR_RESPONSE_SIGNATURE, sig)], out).into_response()
}

async fn fake() -> (Arc<Fake>, String) {
    let f = Arc::new(Fake { key: DeviceKey::generate(), db: Mutex::default(), answer: Mutex::new(Answer::Good) });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(handle).with_state(f.clone());
    tokio::spawn(async move { axum::serve(l, app).await });
    (f, base)
}

fn dev() -> NewDevice {
    NewDevice { name: "pc".into(), can_backup: true, donates: true, donate_bytes: 0 }
}

/// Runs `flow` against `base`, with `old` as the account's kit.
async fn run(flow: &str, dir: &Path, base: &str, old: &Kit) -> anyhow::Result<setup::SetupResult> {
    match flow {
        "create" => setup::create(dir, base, "a@example.org", None, &dev()).await,
        "join" => setup::join(dir, base, "123456", old.master.clone(), &dev()).await,
        _ => setup::recover(dir, base, &old.encode(), false, &dev()).await,
    }
}

fn leftovers(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).map(|d| d.map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.starts_with("setup.")).collect()).unwrap_or_default();
    v.sort();
    v
}

#[tokio::test]
async fn a_lost_answer_never_loses_the_kit_and_trying_again_finishes() {
    for flow in ["create", "join", "recover"] {
        for lost in [Answer::Unsigned, Answer::Broken] {
            let (f, base) = fake().await;
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("state");
            let old = Kit::new(Some(MasterKey::generate()));
            f.db.lock().unwrap().code = Some(old.code_hex());
            *f.answer.lock().unwrap() = lost;
            let e = run(flow, &dir, &base, &old).await.err().expect("no answer to go by");
            let u = setup::unsure(&e).unwrap_or_else(|| panic!("{flow} {lost:?}: {e:#}"));
            // It had worked: the kit shown is the one that counts.
            let shown = u.kit.as_ref().map(Kit::encode);
            assert_eq!(u.kit.as_ref().map(Kit::code_hex), (flow != "join").then(|| f.db.lock().unwrap().code.clone().unwrap()), "{flow}");
            assert!(!setup::is_set_up(&dir));
            assert_eq!(leftovers(&dir), ["setup.attempt"]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(dir.join("setup.attempt")).unwrap().permissions().mode() & 0o777, 0o600);
            }
            assert!(!format!("{e:?}").contains("SPR1"), "never in a log");

            *f.answer.lock().unwrap() = Answer::Good;
            let r = run(flow, &dir, &base, &old).await.unwrap_or_else(|e| panic!("{flow} {lost:?}: {e:#}"));
            assert_eq!(r.kit.as_ref().map(Kit::encode), shown, "{flow}: the same kit");
            assert_eq!(f.db.lock().unwrap().devices.len(), 1, "{flow}: the same device");
            let s = State::load(&dir).unwrap();
            assert_eq!(s.device_key().unwrap().device_id(), r.device_id);
            assert_eq!(s.config.coordinator_key, Some(f.key.device_id()));
            let master = s.master_key().unwrap();
            assert_eq!(master.as_bytes(), if flow == "create" { r.kit.unwrap().master.unwrap() } else { old.master.clone().unwrap() }.as_bytes());
            assert!(leftovers(&dir).is_empty());
        }
    }
}

/// The first try got nowhere: the second is sent, with the same kit.
#[tokio::test]
async fn a_request_that_never_arrived_is_sent_again() {
    for flow in ["create", "join", "recover"] {
        let (f, base) = fake().await;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        let old = Kit::new(Some(MasterKey::generate()));
        f.db.lock().unwrap().code = Some(old.code_hex());
        *f.answer.lock().unwrap() = Answer::Lost;
        let e = run(flow, &dir, &base, &old).await.err().unwrap();
        let shown = setup::unsure(&e).unwrap().kit.as_ref().map(Kit::encode);
        *f.answer.lock().unwrap() = Answer::Good;
        let r = run(flow, &dir, &base, &old).await.unwrap();
        assert_eq!(r.kit.map(|k| k.encode()), shown, "{flow}");
        assert!(setup::is_set_up(&dir) && leftovers(&dir).is_empty());
    }
}

/// The first request arrives after all, between the second try's question
/// and its request: refused as a device that exists, it's still finished.
#[tokio::test]
async fn a_first_request_that_lands_late_is_not_a_refusal() {
    for flow in ["create", "join", "recover"] {
        let (f, base) = fake().await;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        let old = Kit::new(Some(MasterKey::generate()));
        f.db.lock().unwrap().code = Some(old.code_hex());
        *f.answer.lock().unwrap() = Answer::Unsigned;
        let e = run(flow, &dir, &base, &old).await.err().unwrap();
        let shown = setup::unsure(&e).unwrap().kit.as_ref().map(Kit::encode);
        *f.answer.lock().unwrap() = Answer::Good;
        f.db.lock().unwrap().late = true;
        let r = run(flow, &dir, &base, &old).await.unwrap_or_else(|e| panic!("{flow}: {e:#}"));
        assert_eq!(r.kit.map(|k| k.encode()), shown, "{flow}");
        assert!(setup::is_set_up(&dir));
    }
}

/// A clear no: nothing is kept, no kit is shown, and there's nothing unsure.
#[tokio::test]
async fn a_refusal_leaves_nothing_behind() {
    for flow in ["create", "join", "recover"] {
        let (f, base) = fake().await;
        *f.answer.lock().unwrap() = Answer::No;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        let e = run(flow, &dir, &base, &Kit::new(Some(MasterKey::generate()))).await.err().unwrap();
        assert!(setup::unsure(&e).is_none(), "{flow}");
        assert_eq!(sparepact_agent::coord::plain(&e), "not today");
        assert!(leftovers(&dir).is_empty() && !setup::is_set_up(&dir));
    }
}

/// The coordinator's key comes first: one that can't show it is asked for
/// nothing that changes anything.
#[tokio::test]
async fn nothing_is_asked_before_the_coordinators_key_is_known() {
    let calls: Arc<Mutex<Vec<String>>> = Arc::default();
    let c = calls.clone();
    let app = Router::new().fallback(move |m: Method, u: Uri| {
        c.lock().unwrap().push(format!("{m} {u}"));
        async { (StatusCode::BAD_GATEWAY, "") }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await });
    for flow in ["create", "join", "recover"] {
        let tmp = tempfile::tempdir().unwrap();
        let e = run(flow, &tmp.path().join("s"), &base, &Kit::new(Some(MasterKey::generate()))).await.err().unwrap();
        assert!(setup::unsure(&e).is_none(), "{flow}: nothing was sent");
    }
    assert!(calls.lock().unwrap().iter().all(|c| c == "GET /v0/health"), "{:?}", calls.lock().unwrap());
    // And one that answers is asked in this order.
    let (f, base) = fake().await;
    let tmp = tempfile::tempdir().unwrap();
    run("create", &tmp.path().join("s"), &base, &Kit::new(None)).await.unwrap();
    assert_eq!(f.db.lock().unwrap().calls, ["GET /v0/health", "POST /v0/accounts"]);
}

/// Making a new kit on a device that's set up.
#[tokio::test]
async fn a_new_kit_is_shown_when_its_answer_is_lost() {
    let (f, base) = fake().await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    run("create", &dir, &base, &Kit::new(None)).await.unwrap();
    let state = State::load(&dir).unwrap();
    for lost in [Answer::Unsigned, Answer::Broken] {
        *f.answer.lock().unwrap() = lost;
        let e = setup::new_kit(&state).await.err().unwrap();
        let kit = setup::unsure(&e).unwrap().kit.as_ref().unwrap().code_hex();
        assert_eq!(f.db.lock().unwrap().code.as_deref(), Some(kit.as_str()));
    }
    *f.answer.lock().unwrap() = Answer::No;
    assert!(setup::unsure(&setup::new_kit(&state).await.err().unwrap()).is_none());
}
