//! The last few answers to `Request::Stats`: adding up millions of files again is wasted while nothing
//! in the index has changed.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use zenfind_core::index::{LiveIndex, MmapIndex};
use zenfind_core::search::{DirStats, compute_stats_with_delta};

const MAX_ANSWERS: usize = 8;

/// What a client may ask for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatsQuestion {
    pub root_dir: String,
    pub include_hidden: bool,
    pub skip_ignored: bool,
    pub top_n: usize,
}

struct Answer {
    /// Keeps the address from being used again, but neither the index file nor its mapping.
    base: Weak<MmapIndex>,
    /// Goes up with every change on top of `base`.
    live_events: u64,
    question: StatsQuestion,
    stats: DirStats,
}

/// Oldest answer first.
#[derive(Default)]
pub(crate) struct StatsCache(Mutex<VecDeque<Answer>>);

impl StatsCache {
    pub(crate) fn answer(
        &self,
        live: &LiveIndex,
        question: StatsQuestion,
    ) -> Result<DirStats, String> {
        let t0 = Instant::now();
        let (base, delta) = live.snapshot_state();
        let live_events = delta.live_events_total;
        let is_current = |a: &Answer| {
            a.live_events == live_events && std::ptr::eq(a.base.as_ptr(), Arc::as_ptr(&base))
        };
        if let Ok(answers) = self.0.lock()
            && let Some(a) = answers
                .iter()
                .find(|a| a.question == question && is_current(a))
        {
            let mut stats = a.stats.clone();
            drop(answers);
            stats.elapsed_us = t0.elapsed().as_micros() as u64;
            return Ok(stats);
        }
        let stats = compute_stats_with_delta(
            &base,
            &delta,
            &question.root_dir,
            question.include_hidden,
            question.skip_ignored,
            question.top_n,
        )?;
        if let Ok(mut answers) = self.0.lock() {
            answers.retain(|a| a.question != question && is_current(a));
            if answers.len() >= MAX_ANSWERS {
                answers.pop_front();
            }
            answers.push_back(Answer {
                base: Arc::downgrade(&base),
                live_events,
                question,
                stats: stats.clone(),
            });
        }
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zenfind_core::index::build_and_write_index;
    use zenfind_core::scanner::scan_roots;

    #[test]
    fn answers_are_reused_until_the_index_changes() {
        let d = zenfind_core::TestScratchDir::new("zenfindd-test", "stats_cache");
        let root = d.join("root");
        for i in 0..10 {
            fs::create_dir_all(root.join(format!("s{i}"))).unwrap();
            fs::write(root.join(format!("s{i}/a.txt")), "abc").unwrap();
        }
        let build = |name: &str| {
            let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
            build_and_write_index(scanned, &d.join(name)).unwrap()
        };
        let live = LiveIndex::new(build("a.zfn"));
        let root_dir = live.snapshot_base().roots[0].path.clone();
        let ask = |root_dir: &str| StatsQuestion {
            root_dir: root_dir.into(),
            include_hidden: true,
            skip_ignored: false,
            top_n: 5,
        };
        let cache = StatsCache::default();
        let kept = || cache.0.lock().unwrap().len();
        let files = |dir: &str| cache.answer(&live, ask(dir)).unwrap().total_files;

        assert_eq!((files(&root_dir), kept()), (10, 1));
        // Told apart from a second look at the index by a number only the cache can know.
        cache.0.lock().unwrap()[0].stats.total_files = 77;
        assert_eq!((files(&root_dir), kept()), (77, 1));
        let mut other = ask(&root_dir);
        other.top_n = 6;
        assert_eq!(cache.answer(&live, other).unwrap().total_files, 10);
        assert!(cache.answer(&live, ask("/not/there")).is_err());
        assert_eq!(kept(), 2);

        // One more file: everything known before is out of date.
        let late = root.join("s0/late.txt");
        fs::write(&late, "x").unwrap();
        live.upsert_path(&late);
        assert_eq!((files(&root_dir), kept()), (11, 1));
        cache.0.lock().unwrap()[0].stats.total_files = 77;

        // So it is after a rebuild, although nothing happened since.
        live.begin_rebuild();
        live.finish_rebuild(build("b.zfn"));
        assert_eq!((files(&root_dir), kept()), (11, 1));

        for i in 0..10 {
            assert_eq!(
                files(&format!("{root_dir}/s{i}")),
                if i == 0 { 2 } else { 1 }
            );
        }
        assert_eq!(kept(), MAX_ANSWERS);
    }
}
