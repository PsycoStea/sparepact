//! Lab tool: raw iroh QUIC throughput between two machines, without the
//! agent around it (no disk, no limiter, no coordinator). Used to test why
//! long-distance piece transfers were slow (star-numbers.md, Campaign 5).
//!
//!   quic_bench server [--window-mb W]
//!       prints `<endpoint id> <addr,addr,...>` and serves until killed
//!   quic_bench client <id> <addrs> <mode> [--mb N] [--count K] [--up] [--window-mb W]
//!       mode = big       one connection, one stream of N MB
//!              fresh     K times: new connection, one N MB stream, close
//!              parallel  one connection, K streams of N MB at once
//!       --up: the client sends (like a backup); default: the server sends
//!       (like a restore). `<addrs>` are ip:port, comma-separated; a relay
//!       is not added, so a working transfer is direct.
//!
//! Data comes from memory, so the result is the network and QUIC only.

use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, TransportAddr,
    endpoint::{Connection, QuicTransportConfig, VarInt, presets},
};

const ALPN: &[u8] = b"sparepact/bench/0";
const CHUNK: usize = 64 * 1024;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

async fn endpoint(window_mb: Option<u64>) -> Result<Endpoint> {
    let mut b = Endpoint::builder(presets::N0).alpns(vec![ALPN.to_vec()]);
    if let Some(w) = window_mb {
        let w = w * 1024 * 1024;
        let cfg: QuicTransportConfig = QuicTransportConfig::builder()
            .stream_receive_window(VarInt::from_u64(w)?)
            .send_window(8 * w)
            .build();
        b = b.transport_config(cfg);
    }
    let ep = b.bind().await.map_err(|e| anyhow!("bind: {e:#}"))?;
    ep.online().await;
    Ok(ep)
}

/// Sends `n` bytes from memory.
async fn send_bytes(send: &mut iroh::endpoint::SendStream, n: u64) -> Result<()> {
    let buf = vec![0x5au8; CHUNK];
    let mut left = n;
    while left > 0 {
        let k = left.min(CHUNK as u64) as usize;
        send.write_all(&buf[..k]).await?;
        left -= k as u64;
    }
    send.finish()?;
    Ok(())
}

/// Reads to the end; returns the byte count.
async fn recv_bytes(recv: &mut iroh::endpoint::RecvStream) -> Result<u64> {
    let mut buf = vec![0u8; CHUNK];
    let mut got = 0u64;
    while let Some(n) = recv.read(&mut buf).await? {
        got += n as u64;
    }
    Ok(got)
}

async fn serve(conn: Connection) -> Result<()> {
    loop {
        let (mut send, mut recv) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(_) => return Ok(()),
        };
        tokio::spawn(async move {
            // Header: 1 byte direction (0 = server sends, 1 = client sends) + u64 length.
            let mut h = [0u8; 9];
            recv.read_exact(&mut h).await?;
            let n = u64::from_le_bytes(h[1..].try_into()?);
            if h[0] == 0 {
                send_bytes(&mut send, n).await?;
            } else {
                let got = recv_bytes(&mut recv).await?;
                send.write_all(&got.to_le_bytes()).await?;
                send.finish()?;
            }
            // Keep the stream until the peer has everything.
            let _ = send.stopped().await;
            Ok::<_, anyhow::Error>(())
        });
    }
}

/// One stream: returns the bytes moved.
async fn one_stream(conn: &Connection, n: u64, up: bool) -> Result<u64> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let mut h = [0u8; 9];
    h[0] = u8::from(up);
    h[1..].copy_from_slice(&n.to_le_bytes());
    send.write_all(&h).await?;
    if up {
        send_bytes(&mut send, n).await?;
        let mut ack = [0u8; 8];
        recv.read_exact(&mut ack).await?;
        let got = u64::from_le_bytes(ack);
        if got != n {
            bail!("server got {got} of {n}");
        }
        Ok(n)
    } else {
        send.finish()?;
        let got = recv_bytes(&mut recv).await?;
        if got != n {
            bail!("got {got} of {n}");
        }
        Ok(got)
    }
}

fn mbps(bytes: u64, secs: f64) -> f64 {
    bytes as f64 * 8.0 / secs / 1e6
}

/// Loss and the open paths when a transfer ends.
fn path_of(conn: &Connection) -> String {
    let st = conn.stats();
    let paths: String = format!("{:?}", conn.paths()).chars().take(160).collect();
    format!("lost_packets={} lost_MB={:.1} paths={paths}", st.lost_packets, st.lost_bytes as f64 / 1e6)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let window = arg(&args, "--window-mb").map(|v| v.parse()).transpose()?;
    match args.get(1).map(String::as_str) {
        Some("server") => {
            let ep = endpoint(window).await?;
            let addrs: Vec<String> = ep.addr().ip_addrs().map(|a| a.to_string()).collect();
            println!("{} {}", ep.id(), addrs.join(","));
            while let Some(incoming) = ep.accept().await {
                tokio::spawn(async move {
                    if let Ok(c) = incoming.accept()
                        && let Ok(conn) = c.await
                    {
                        let _ = serve(conn).await;
                    }
                });
            }
            Ok(())
        }
        Some("client") => {
            let id: PublicKey = args.get(2).context("server id")?.parse()?;
            let addrs: Vec<TransportAddr> = args
                .get(3)
                .context("server addrs")?
                .split(',')
                .map(|a| a.parse().map(TransportAddr::Ip))
                .collect::<Result<_, _>>()?;
            let mode = args.get(4).context("mode")?.as_str();
            let mb: u64 = arg(&args, "--mb").map_or(Ok(100), |v| v.parse())?;
            let count: usize = arg(&args, "--count").map_or(Ok(6), |v| v.parse())?;
            let up = args.iter().any(|a| a == "--up");
            let n = mb * 1024 * 1024;
            let ep = endpoint(window).await?;
            let addr = EndpointAddr::from_parts(id, addrs);
            let dir = if up { "up" } else { "down" };
            let t0 = Instant::now();
            match mode {
                "big" | "parallel" => {
                    let conn = ep.connect(addr, ALPN).await?;
                    let connect_s = t0.elapsed().as_secs_f64();
                    let t1 = Instant::now();
                    let k = if mode == "big" { 1 } else { count };
                    let futs = (0..k).map(|_| one_stream(&conn, n, up));
                    let moved: u64 = futures::future::try_join_all(futs).await?.into_iter().sum();
                    let xfer = t1.elapsed().as_secs_f64();
                    println!(
                        "{mode} {dir} streams={k} MB={} connect={connect_s:.2}s transfer={xfer:.2}s -> {:.1} Mbps (incl. connect {:.1}) {}",
                        moved / 1024 / 1024,
                        mbps(moved, xfer),
                        mbps(moved, xfer + connect_s),
                        path_of(&conn)
                    );
                    conn.close(0u32.into(), b"done");
                }
                "fresh" => {
                    let (mut moved, mut xfer, mut connect) = (0u64, 0f64, 0f64);
                    for _ in 0..count {
                        let tc = Instant::now();
                        let conn = ep.connect(addr.clone(), ALPN).await?;
                        connect += tc.elapsed().as_secs_f64();
                        let tx = Instant::now();
                        moved += one_stream(&conn, n, up).await?;
                        xfer += tx.elapsed().as_secs_f64();
                        conn.close(0u32.into(), b"done");
                    }
                    println!(
                        "fresh {dir} conns={count} MB={} connect={connect:.2}s transfer={xfer:.2}s -> {:.1} Mbps (incl. connect {:.1})",
                        moved / 1024 / 1024,
                        mbps(moved, xfer),
                        mbps(moved, xfer + connect)
                    );
                }
                m => bail!("unknown mode {m}"),
            }
            ep.close().await;
            Ok(())
        }
        _ => bail!("usage: quic_bench server | client <id> <addrs> <big|fresh|parallel> [--mb N] [--count K] [--up] [--window-mb W]"),
    }
}
