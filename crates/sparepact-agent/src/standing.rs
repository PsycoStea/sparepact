//! An account's standing (stars, strikes, warnings, pauses) in plain words,
//! for `status` and the service log (docs/research/stars-and-penalties.md §6).

use sparepact_protocol::Standing;

fn days(secs: i64) -> String {
    let d = secs.max(0) as f64 / 86_400.0;
    if d >= 1.0 { format!("{d:.0} days") } else { format!("{:.0} hours", secs.max(0) as f64 / 3600.0) }
}

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// One headline plus the things holding the account back, each a line.
pub fn describe(st: &Standing, this_device: &str, now: i64) -> Vec<String> {
    let stars = "★".repeat(usize::from(st.stars.clamp(1, 5)));
    let mut out = vec![if st.donating {
        format!(
            "{stars} (★{} earned, uptime {}%): up to {} backup devices, ratio {}",
            st.earned, st.uptime_pct, st.backup_device_limit, st.ratio
        )
    } else {
        format!("{stars} (not donating: donate space to earn stars)")
    }];
    if !st.strikes.is_empty() {
        let clear = st.strikes_clear_at.map_or(String::new(), |c| format!(", wearing off in {} if no new one", days(c - now)));
        out.push(format!("! {} strike(s) for lost data{clear}", st.strikes.len()));
        for s in &st.strikes {
            let who = if s.device_id == this_device { "this device".to_string() } else { format!("device {}", short(&s.device_id)) };
            out.push(format!("    {who}: {}", s.reason));
        }
    }
    if st.frozen {
        out.push("! new backups are paused until the strike wears off (restores and donating carry on)".into());
    }
    if let Some(w) = &st.warning {
        out.push(format!("! {}: drops to ★{} in {} unless it recovers", w.reason, w.drops_to, days(w.at - now)));
    }
    for p in &st.paused {
        let who = if p.device_id == this_device { "this device".to_string() } else { format!("device {}", short(&p.device_id)) };
        let until = p.until.map_or("until its checks are answered again".to_string(), |u| format!("for {}", days(u - now)));
        out.push(format!("! {who} gets no new pieces {until}: {}", p.reason));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparepact_protocol::{PausedDevice, Strike};

    #[test]
    fn plain_words_for_a_troubled_account() {
        let st = Standing {
            stars: 1,
            earned: 1,
            donating: true,
            uptime_pct: 80,
            strikes: vec![Strike { device_id: "aaaaaaaabbbb".into(), at: 0, reason: "lost data (2 of 6 extra checks missing)".into() }],
            strikes_clear_at: Some(30 * 86_400),
            frozen: true,
            paused: vec![PausedDevice { device_id: "me".into(), until: None, reason: "missed or late storage checks".into() }],
            backup_device_limit: 3,
            ratio: "2:1".into(),
            ..Default::default()
        };
        let lines = describe(&st, "me", 0);
        assert!(lines[0].starts_with("★ (★1 earned"));
        assert!(lines.iter().any(|l| l.contains("1 strike(s)") && l.contains("30 days")));
        assert!(lines.iter().any(|l| l.contains("device aaaaaaaa")));
        assert!(lines.iter().any(|l| l.contains("new backups are paused")));
        assert!(lines.iter().any(|l| l.starts_with("! this device gets no new pieces until")));
    }
}
