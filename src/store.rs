// SPDX-License-Identifier: LGPL-2.1-or-later
//! Which user's finger each template id in the application belongs to. The
//! application only knows ids; this is the whole of the ownership record.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub struct Entry {
    pub user: String,
    pub finger: String,
    pub id: u32,
}

pub struct Store {
    path: PathBuf,
    entries: Vec<Entry>,
}

impl Store {
    /// One `user finger id` per line. A missing file is an empty store.
    pub fn load(path: PathBuf) -> Store {
        let entries = fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                Some(Entry {
                    user: fields.next()?.to_owned(),
                    finger: fields.next()?.to_owned(),
                    id: fields.next()?.parse().ok()?,
                })
            })
            .collect();
        Store { path, entries }
    }

    pub fn save(&self) -> io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        for e in &self.entries {
            writeln!(file, "{} {} {}", e.user, e.finger, e.id)?;
        }
        file.sync_all()?;
        fs::rename(tmp, &self.path)
    }

    pub fn fingers<'a>(&'a self, user: &'a str) -> impl Iterator<Item = &'a Entry> {
        self.entries.iter().filter(move |e| e.user == user)
    }

    pub fn id(&self, user: &str, finger: &str) -> Option<u32> {
        self.fingers(user)
            .find(|e| e.finger == finger)
            .map(|e| e.id)
    }

    pub fn set(&mut self, user: &str, finger: &str, id: u32) {
        self.remove(user, Some(finger));
        self.entries.push(Entry {
            user: user.to_owned(),
            finger: finger.to_owned(),
            id,
        });
    }

    /// Removes one finger, or all of them, and returns the ids that went.
    pub fn remove(&mut self, user: &str, finger: Option<&str>) -> Vec<u32> {
        let mut removed = Vec::new();
        self.entries.retain(|e| {
            let hit = e.user == user && finger.is_none_or(|f| e.finger == f);
            if hit {
                removed.push(e.id);
            }
            !hit
        });
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_replace() {
        let dir = std::env::temp_dir().join(format!("tee-fprintd-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prints");

        let mut store = Store::load(path.clone());
        store.set("alice", "right-index-finger", 1);
        store.set("alice", "left-thumb", 2);
        store.set("bob", "right-index-finger", 3);
        store.set("alice", "right-index-finger", 4);
        store.save().unwrap();

        let mut store = Store::load(path);
        assert_eq!(store.id("alice", "right-index-finger"), Some(4));
        assert_eq!(store.fingers("alice").count(), 2);
        assert_eq!(store.remove("alice", None), vec![2, 4]);
        assert_eq!(store.id("bob", "right-index-finger"), Some(3));
        fs::remove_dir_all(dir).unwrap();
    }
}
