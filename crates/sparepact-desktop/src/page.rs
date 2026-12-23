//! The agent's page, as this app calls it (the agent's `app/door.rs` has the
//! other end, and the same client for `sparepact-agent app`).
//!
//! Another user of this computer can listen on the agent's port once it has
//! stopped. So whatever answers there first proves it can read this user's
//! `app.secret`, and only then is sent the secret, on the same connection.
//! An agent too old to prove itself counts as not running.

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    time::Duration,
};

use sha2::{Digest, Sha256};

/// A connection to the agent, proven.
pub struct Agent {
    pub port: u16,
    secret: String,
    s: BufReader<TcpStream>,
}

/// The agent, if it's there: port from `app.json`, secret from `app.secret`.
pub fn agent(state: &Path) -> Option<Agent> {
    let j: serde_json::Value = serde_json::from_slice(&fs::read(state.join("app.json")).ok()?).ok()?;
    let port = u16::try_from(j.get("port")?.as_u64()?).ok().filter(|p| *p != 0)?;
    let secret = fs::read_to_string(state.join("app.secret")).ok()?.trim().to_string();
    prove(port, secret)
}

fn prove(port: u16, secret: String) -> Option<Agent> {
    let s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(1)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut n = [0u8; 32];
    getrandom::fill(&mut n).ok()?;
    let nonce = hex(&n);
    let mut a = Agent { port, secret, s: BufReader::new(s) };
    let (status, body) = a.call("GET", &format!("/proof?n={nonce}"), "")?;
    (status == 200 && body == proof(&a.secret, port, &nonce).as_bytes()).then_some(a)
}

impl Agent {
    /// A login token for this app's window, or for a browser: works once.
    pub fn login_token(&mut self, window: bool) -> Option<String> {
        let (status, body) = self.ask("POST", if window { "/login-token?for=window" } else { "/login-token" })?;
        String::from_utf8(body).ok().filter(|t| status == 200 && t.len() == 64)
    }

    /// One request with the secret.
    pub fn ask(&mut self, method: &str, path: &str) -> Option<(u16, Vec<u8>)> {
        let head = format!("Authorization: Bearer {}\r\n", self.secret);
        self.call(method, path, &head)
    }

    fn call(&mut self, method: &str, path: &str, head: &str) -> Option<(u16, Vec<u8>)> {
        // In one piece: `write!` to a socket sends every part by itself.
        let req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{head}Content-Length: 0\r\n\r\n", self.port);
        self.s.get_mut().write_all(req.as_bytes()).ok()?;
        answer(&mut self.s)
    }
}

/// One answer; the agent always says how long its body is.
fn answer(s: &mut impl BufRead) -> Option<(u16, Vec<u8>)> {
    let mut lines = s.by_ref().take(16 * 1024);
    let mut line = String::new();
    lines.read_line(&mut line).ok()?;
    let status = line.strip_prefix("HTTP/1.")?.split(' ').nth(1)?.trim().parse().ok()?;
    let mut len: Option<usize> = None;
    loop {
        line.clear();
        if lines.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if line.trim().is_empty() {
            break;
        }
        let (k, v) = line.split_once(':')?;
        if k.eq_ignore_ascii_case("content-length") {
            len = Some(v.trim().parse().ok()?);
        }
    }
    let mut body = vec![0; len.filter(|n| *n <= 1 << 20)?];
    s.read_exact(&mut body).ok()?;
    Some((status, body))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// As the agent's `door::proof`: HMAC-SHA256 with the secret (64 characters:
/// one block).
fn proof(secret: &str, port: u16, nonce: &str) -> String {
    let mut k = [0u8; 64];
    match secret.len() {
        0..=64 => k[..secret.len()].copy_from_slice(secret.as_bytes()),
        _ => k[..32].copy_from_slice(&Sha256::digest(secret)),
    }
    let msg = format!("sparepact app page 1\n{port}\n{nonce}");
    let inner = Sha256::new().chain_update(k.map(|b| b ^ 0x36)).chain_update(msg).finalize();
    hex(&Sha256::new().chain_update(k.map(|b| b ^ 0x5c)).chain_update(inner).finalize())
}

#[cfg(test)]
mod tests {
    use std::{net::TcpListener, sync::mpsc};

    use super::*;

    /// The agent has the same test.
    #[test]
    fn the_proof_is_the_one_the_agent_gives() {
        assert_eq!(proof(&"5".repeat(64), 7450, &"a".repeat(64)), "c22592d28a2f3bc7b2cabb14c49b76e93d857f535285cfa56804d6accbb377d5");
    }

    /// Whatever else listens there is asked for proof and told nothing.
    #[test]
    fn a_stranger_never_gets_the_secret() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut heard = vec![0; 4096];
            let n = s.read(&mut heard).unwrap();
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{}", "0".repeat(64)).unwrap();
            let more = s.read(&mut heard[n..]).unwrap();
            tx.send(String::from_utf8_lossy(&heard[..n + more]).into_owned()).unwrap();
        });
        assert!(prove(port, "s3cr3t".into()).is_none());
        let heard = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(heard.starts_with("GET /proof?n=") && !heard.contains("s3cr3t") && !heard.contains("Bearer"), "{heard}");
    }

    #[test]
    fn answers_are_read_by_their_length() {
        let two = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n";
        let mut r = &two[..];
        assert_eq!(answer(&mut r), Some((200, b"{}".to_vec())));
        assert_eq!(answer(&mut r), Some((202, vec![])));
        for bad in ["garbage", "SSH-2.0\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab", "HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2"] {
            assert_eq!(answer(&mut bad.as_bytes()), None, "{bad}");
        }
    }
}
