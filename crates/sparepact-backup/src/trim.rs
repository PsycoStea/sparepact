//! Which backups go when an account shares less space than they need
//! (docs/research/storage-rules.md, roadmap P15.6).
//!
//! The plan is a fixed list of snapshots, worked out before anyone approves
//! it: old versions first (oldest first), then whole folders, the largest
//! first and the ones the user wants to keep last. It stops at the first
//! point where what stays fits. What stays is counted from the blocks the
//! remaining snapshots really need, not from folder sizes: folders share
//! blocks, so deleting a big one can free little.
//!
//! **A folder is a path on one computer** (roadmap P16.8): each computer's
//! newest and newest complete backup go only with its whole folder. When
//! anything can't be read, or a snapshot doesn't say which computer made
//! it, the answer is no plan rather than a guess.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use sparepact_core::MasterKey;

use crate::{
    history::{Item, doubtful, replaced},
    prune::mark_with,
    repack::{TREE_CACHE_BLOCKS, TREE_CACHE_BYTES},
    repo::{Repo, SnapshotIndex, SnapshotRef},
    store::BlockStore,
    tree::{SnapshotHeader, TreeReader},
};

/// One path on one computer, with its snapshots.
#[derive(Clone, Debug)]
pub struct Folder {
    pub source: String,
    /// The computer that made the backups; `None`: an old agent didn't say.
    pub device: Option<String>,
    pub tag: String,
    /// These don't say which computer made them: each may be some
    /// computer's only backup, so none of them is planned.
    pub unsure: bool,
    /// The folder's size at its newest complete backup.
    pub bytes: u64,
    /// Its snapshots, oldest first (places in [`Survey::snapshots`]).
    pub snapshots: Vec<usize>,
}

/// Every backup of the account as it is now.
pub struct Survey {
    pub snapshots: Vec<(SnapshotRef, SnapshotHeader)>,
    pub folders: Vec<Folder>,
    /// Snapshot -> its folder.
    folder_of: Vec<usize>,
    /// Not replaced: the newest, or newest complete, of its folder, and any
    /// whose proof is missing though older ones have one (see
    /// [`history`](crate::history)).
    protected: HashSet<usize>,
    /// Block -> what it counts for (10 pieces).
    stored: HashMap<String, u64>,
}

/// What to delete, in this order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cut {
    pub versions: Vec<String>,
    /// Folders ([`Survey::folders`]) that go entirely, each with its
    /// snapshots that aren't in `versions`, oldest first.
    pub folders: Vec<(usize, Vec<String>)>,
    /// What the backups still take after it.
    pub after: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// The backups fit as they are; at most the normal cleanup is needed.
    Fits,
    Cut(Cut),
    /// It would take this folder, which can't be planned.
    Stuck(usize),
}

/// Why a list of snapshots mustn't be deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It lists the newest backup of a folder that is to stay.
    NotPlanned,
    /// A folder that would go has a newer backup than the list.
    NewerBackup,
}

impl Survey {
    /// Reads every snapshot's header; one that can't be read is an error.
    pub fn read<S: BlockStore, I: SnapshotIndex>(repo: &Repo<S, I>, key: &MasterKey) -> Result<Self> {
        let mut reader = TreeReader::new(repo.store(), key);
        let mut snapshots = Vec::new();
        for r in repo.snapshots()? {
            let h = Repo::<S, I>::header_from(&mut reader, &r).with_context(|| format!("reading snapshot {}", r.id))?;
            snapshots.push((r, h));
        }
        let stored = repo
            .store()
            .list_blocks()?
            .into_iter()
            .map(|b| Ok((hex::encode(b.id), b.piece_len.context("the coordinator doesn't list block sizes")? * 10)))
            .collect::<Result<_>>()?;
        Ok(Self::of(snapshots, stored))
    }

    fn of(snapshots: Vec<(SnapshotRef, SnapshotHeader)>, stored: HashMap<String, u64>) -> Self {
        let mut folders: Vec<Folder> = Vec::new();
        let mut at: HashMap<(&str, Option<&str>), usize> = HashMap::new();
        let mut folder_of = Vec::with_capacity(snapshots.len());
        for (i, (r, h)) in snapshots.iter().enumerate() {
            let f = *at.entry((&r.source_tag, h.device.as_deref())).or_insert_with(|| {
                folders.push(Folder {
                    source: h.source.clone(),
                    device: h.device.clone(),
                    tag: r.source_tag.clone(),
                    unsure: h.device.is_none(),
                    bytes: 0,
                    snapshots: Vec::new(),
                });
                folders.len() - 1
            });
            folders[f].snapshots.push(i);
            folder_of.push(f);
        }
        let mut protected = HashSet::new();
        for f in &mut folders {
            let items: Vec<Item> = f
                .snapshots
                .iter()
                .map(|&i| &snapshots[i])
                .map(|(r, h)| Item { created: r.created, partial: h.partial, proven: h.proof.is_some(), lost: false })
                .collect();
            let doubt = doubtful(items.iter().map(|i| i.proven));
            // Its size as of the newest complete backup that counts.
            let counts = |n: &usize| !doubt[*n];
            let complete = (0..items.len()).rev().filter(counts).find(|&n| !items[n].partial);
            let newest = (0..items.len()).rev().find(counts).expect("the oldest one always counts");
            f.bytes = snapshots[f.snapshots[complete.unwrap_or(newest)]].1.bytes;
            protected.extend(f.snapshots.iter().zip(replaced(&items)).filter(|(_, since)| since.is_none()).map(|(&i, _)| i));
        }
        Self { snapshots, folders, folder_of, protected, stored }
    }

    /// What the account's stored blocks count for, used or not.
    pub fn used(&self) -> u64 {
        self.stored.values().sum()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.snapshots.iter().any(|(r, _)| r.id == id)
    }

    pub fn folder(&self, snapshot: &str) -> Option<&Folder> {
        let i = self.snapshots.iter().position(|(r, _)| r.id == snapshot)?;
        Some(&self.folders[self.folder_of[i]])
    }

    /// What has to go so that what stays is at most `limit` (`everything`:
    /// all of it, however little it is). `keep_last`: folder tags that go
    /// after all others. `cant`: folders whose turn stops the plan.
    pub fn plan<S: BlockStore, I: SnapshotIndex>(
        &self,
        repo: &Repo<S, I>,
        key: &MasterKey,
        limit: u64,
        everything: bool,
        keep_last: &HashSet<String>,
        cant: &dyn Fn(&Folder) -> bool,
    ) -> Result<Plan> {
        // The whole order first: each step is one version or one folder.
        let versions: Vec<usize> = (0..self.snapshots.len())
            .filter(|i| !self.protected.contains(i) && !self.folders[self.folder_of[*i]].unsure)
            .collect();
        let old: HashSet<usize> = versions.iter().copied().collect();
        let mut order: Vec<usize> = (0..self.folders.len()).collect();
        order.sort_by(|&a, &b| {
            let of = |i: usize| {
                let f = &self.folders[i];
                (keep_last.contains(&f.tag), std::cmp::Reverse(f.bytes), &f.source, &f.device)
            };
            of(a).cmp(&of(b))
        });
        let stuck = order.iter().position(|&f| self.folders[f].unsure || cant(&self.folders[f]));
        let (goes, stays) = order.split_at(stuck.unwrap_or(order.len()));
        let left = |f: usize| self.folders[f].snapshots.iter().copied().filter(|i| !old.contains(i)).collect::<Vec<_>>();
        let steps: Vec<Vec<usize>> = versions.iter().map(|&v| vec![v]).chain(goes.iter().map(|&f| left(f))).collect();

        // Then from the end back: what stays after all of it, and what each
        // step, put back, adds. One walk covers every point.
        let mut live = Live::new(self, repo, key);
        for &f in stays {
            for i in left(f) {
                live.add(i)?;
            }
        }
        let fits = |bytes: u64| !everything && bytes <= limit;
        let mut after = live.bytes;
        if stuck.is_some() && !fits(after) {
            return Ok(Plan::Stuck(stays[0]));
        }
        let mut n = steps.len();
        while n > 0 {
            for &i in &steps[n - 1] {
                live.add(i)?;
            }
            if !fits(live.bytes) {
                break;
            }
            after = live.bytes;
            n -= 1;
        }
        if n == 0 {
            return Ok(Plan::Fits);
        }
        let id = |i: &usize| self.snapshots[*i].0.id.clone();
        let v = n.min(versions.len());
        Ok(Plan::Cut(Cut {
            versions: versions[..v].iter().map(id).collect(),
            folders: goes[..n - v].iter().map(|&f| (f, left(f).iter().map(id).collect())).collect(),
            after,
        }))
    }

    /// What the backups would take without the snapshots in `gone`.
    pub fn without<S: BlockStore, I: SnapshotIndex>(
        &self,
        repo: &Repo<S, I>,
        key: &MasterKey,
        gone: &HashSet<String>,
    ) -> Result<u64> {
        let mut live = Live::new(self, repo, key);
        for i in (0..self.snapshots.len()).filter(|&i| !gone.contains(&self.snapshots[i].0.id)) {
            live.add(i)?;
        }
        Ok(live.bytes)
    }

    /// Whether `list` may still be deleted as things are now. `whole` names
    /// one snapshot of each folder that goes entirely, its newest when the
    /// list was made. Snapshots that are gone already don't matter. An older
    /// one of a whole folder that isn't listed doesn't either: another
    /// computer may have been given it. `also`: folders (tag and computer) of
    /// other computers that go entirely by the same plan: the versions of
    /// theirs that are listed may go, whether or not they did their part yet.
    pub fn check(&self, list: &HashSet<String>, whole: &[String], also: &HashSet<(String, Option<String>)>) -> Result<(), Refusal> {
        let place: HashMap<&str, usize> = self.snapshots.iter().enumerate().map(|(i, (r, _))| (r.id.as_str(), i)).collect();
        let mut going: HashSet<usize> = HashSet::new();
        for w in whole {
            let Some(&i) = place.get(w.as_str()) else { continue };
            let f = self.folder_of[i];
            if self.folders[f].snapshots.iter().any(|&s| s > i && !list.contains(&self.snapshots[s].0.id)) {
                return Err(Refusal::NewerBackup);
            }
            going.insert(f);
        }
        going.extend((0..self.folders.len()).filter(|&f| also.contains(&(self.folders[f].tag.clone(), self.folders[f].device.clone()))));
        let kept = |i: usize| self.protected.contains(&i) || self.folders[self.folder_of[i]].unsure;
        let bad = list.iter().filter_map(|id| place.get(id.as_str())).any(|&i| !going.contains(&self.folder_of[i]) && kept(i));
        if bad { Err(Refusal::NotPlanned) } else { Ok(()) }
    }
}

/// The blocks a growing set of snapshots needs, and what they count for.
struct Live<'a> {
    survey: &'a Survey,
    reader: TreeReader<'a>,
    blocks: HashSet<String>,
    visited: HashSet<String>,
    bytes: u64,
}

impl<'a> Live<'a> {
    fn new<S: BlockStore, I: SnapshotIndex>(survey: &'a Survey, repo: &'a Repo<S, I>, key: &'a MasterKey) -> Self {
        let reader = TreeReader::new(repo.store(), key).with_cache(TREE_CACHE_BLOCKS).with_cache_budget(TREE_CACHE_BYTES);
        Self { survey, reader, blocks: HashSet::new(), visited: HashSet::new(), bytes: 0 }
    }

    fn add(&mut self, i: usize) -> Result<()> {
        let (r, h) = &self.survey.snapshots[i];
        let Self { survey, reader, blocks, visited, bytes } = self;
        let mut unknown = None;
        let mut mark = |b: &str| {
            if blocks.insert(b.to_string()) {
                match survey.stored.get(b) {
                    Some(n) => *bytes += n,
                    None => unknown = Some(b.to_string()),
                }
            }
        };
        mark(&r.header.block);
        mark_with(reader, &h.root, visited, &mut mark).with_context(|| format!("reading snapshot {}", r.id))?;
        match unknown {
            Some(b) => anyhow::bail!("snapshot {} needs block {b}, which isn't stored", r.id),
            None => Ok(()),
        }
    }
}
