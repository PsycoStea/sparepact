//! Which snapshots of one folder on one computer count (roadmap P16.2,
//! P16.8), in one place for prune, the planner and backups.
//!
//! From agent 0.2.51 every snapshot carries a proof that this account's key
//! made it ([`SnapshotHeader::proof`](crate::SnapshotHeader::proof)). One
//! without a proof is either older than that, or made by an agent that rolled
//! itself back, or planted by a coordinator that was taken over. The last two
//! can't be told apart, so a snapshot without a proof that is newer than a
//! proven one is **doubtful**: it replaces nothing, nothing is built on it,
//! and it isn't thrown away for it either.
//!
//! The same goes for one whose header can't be read now, though an earlier
//! prune read it: it may be lost for good, and then an older one that can
//! still be read is the computer's last usable backup.

/// One snapshot, as far as its place in the history goes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Item {
    pub created: i64,
    /// A checkpoint of a backup that didn't finish.
    pub partial: bool,
    pub proven: bool,
    /// Its header couldn't be read in this run; the rest is remembered.
    pub lost: bool,
}

/// Which of a folder's snapshots, oldest first, are doubtful.
pub(crate) fn doubtful(proven: impl IntoIterator<Item = bool>) -> Vec<bool> {
    let mut seen = false;
    proven
        .into_iter()
        .map(|p| {
            seen |= p;
            seen && !p
        })
        .collect()
}

/// For each of a folder's snapshots, oldest first: since when it has been
/// replaced, or `None` while it hasn't.
///
/// The newest one that counts (not doubtful, and its header can be read) is
/// never replaced, nor is the newest complete one that counts: those after it
/// may be only checkpoints. One that doesn't count replaces nothing, and is
/// replaced only by a later complete backup that does: until then it may be
/// the only copy of what a rolled-back agent backed up, or readable again
/// tomorrow.
pub(crate) fn replaced(items: &[Item]) -> Vec<Option<i64>> {
    let doubt = doubtful(items.iter().map(|i| i.proven));
    let sure = |i: usize| !doubt[i] && !items[i].lost;
    let last_complete = (0..items.len()).rev().find(|&i| sure(i) && !items[i].partial);
    (0..items.len())
        .map(|i| {
            if Some(i) == last_complete {
                return None;
            }
            (i + 1..items.len()).find(|&j| sure(j) && (sure(i) || !items[j].partial)).map(|j| items[j].created)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "P" proven, "u" without a proof; lowercase p/`.` a checkpoint; "L"
    /// and "l" proven, but the header can't be read now. Times are 0, 1, 2...
    fn of(s: &str) -> Vec<Option<i64>> {
        let items: Vec<Item> = s
            .chars()
            .enumerate()
            .map(|(i, c)| Item {
                created: i as i64,
                partial: matches!(c, 'p' | '.' | 'l'),
                proven: matches!(c, 'P' | 'p' | 'L' | 'l'),
                lost: matches!(c, 'L' | 'l'),
            })
            .collect();
        replaced(&items)
    }

    #[test]
    fn what_replaces_what() {
        assert_eq!(of("PPP"), [Some(1), Some(2), None]);
        assert_eq!(of("uuu"), [Some(1), Some(2), None], "all from before proofs: as always");
        assert_eq!(of("uuP"), [Some(1), Some(2), None]);
        assert_eq!(of("Ppp"), [None, Some(2), None], "the complete one and the newest checkpoint");
        assert_eq!(of("up"), [None, None]);
        // Doubtful ones replace nothing, and stay.
        assert_eq!(of("Pu"), [None, None]);
        assert_eq!(of("PPuu"), [Some(1), None, None, None]);
        // Until a proven backup completes: then all go in their time.
        assert_eq!(of("PuuP"), [Some(3), Some(3), Some(3), None]);
        assert_eq!(of("Puup"), [None, None, None, None], "a checkpoint isn't enough");
        assert_eq!(of("Pu.pP"), [Some(3), Some(4), Some(4), Some(4), None]);
        // One that can't be read replaces nothing either.
        assert_eq!(of("PL"), [None, None]);
        assert_eq!(of("PPL"), [Some(1), None, None]);
        assert_eq!(of("PLl"), [None, None, None]);
        assert_eq!(of("LP"), [Some(1), None], "replaced by one that can");
        assert_eq!(of("PLP"), [Some(2), Some(2), None]);
        assert_eq!(of("PLp"), [None, None, None], "a checkpoint isn't enough: it may be readable again");
        assert_eq!(of("Llu"), [None, None, None], "what it proves still counts");
        assert_eq!(of("P"), [None]);
        assert_eq!(of(""), []);
    }
}
