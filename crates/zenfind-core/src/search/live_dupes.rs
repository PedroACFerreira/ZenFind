//! Incremental live-overlay duplicate state (`LiveDupeCell` for `dupe:` and `LiveColDupeCell` for `sizedupe:`/`dmdupe:`).

use rayon::prelude::*;

use crate::format::{COL_BLOCK_SHIFT, COL_BLOCK_SIZE};
use crate::index::{CaseFoldAliases, DeltaOverlay, LiveEntry, MmapIndex};
use crate::name_tables::ColDupeTables;
use crate::search::rank::{
    DupeColumn, MtimeColumn, SizeColumn, cand_live_idx, cand_make_live, cmp_bytes_ci,
    for_each_live_name_group,
};

/// No name, or no slot.
const NIL: u32 = u32::MAX;

/// A filename (all spellings of it, unless case matters) that live changes touched.
#[derive(Clone)]
pub(super) struct TouchedName {
    /// Entries in the index file, and how many of those are deleted.
    in_base: u32,
    deleted: u32,
    /// Live entries, chained through `LiveNameDupes::links` from `first_slot` on.
    live: u32,
    first_slot: u32,
    /// A spelling with base entries: the only one when `in_base == 1`. `NIL` for a name that is not in the
    /// index file; such a one is found by its hash instead.
    spelling: u32,
    in_index: bool,
    hash: u64,
    next_same_hash: u32,
    /// Its key in `LiveNameDupes::order`.
    key: Option<NameKey>,
    /// Waits to be counted again.
    changed: bool,
}

impl TouchedName {
    fn now(&self) -> u32 {
        self.in_base.saturating_sub(self.deleted) + self.live
    }

    /// How many more entries `dupe:` lists because of this name than the index file alone has it list.
    fn total_change(&self) -> i64 {
        let counted = |n: u32| if n >= 2 { n as i64 } else { 0 };
        counted(self.now()) - counted(self.in_base)
    }

    /// Whether entries are duplicates that are not so in the index file: live ones, and the base entry
    /// they are duplicates of when that was the only one.
    pub(super) fn has_fresh(&self) -> bool {
        self.live > 0 && self.now() >= 2
    }
}

/// Orders names as `NameAsc` does, whatever their case.
#[derive(Clone)]
pub(super) struct NameKey {
    /// The first 8 bytes in lowercase, which settle most comparisons.
    prefix: u64,
    /// The name is the end of this path, from `name_at` on.
    path: std::sync::Arc<str>,
    name_at: u32,
    /// Index into `LiveNameDupes::names`.
    pub(super) id: u32,
}

impl NameKey {
    fn new(le: &LiveEntry, id: u32) -> Self {
        let name = le.name().as_bytes();
        let mut prefix = [0u8; 8];
        let n = name.len().min(8);
        prefix[..n].copy_from_slice(&name[..n]);
        prefix.make_ascii_lowercase();
        Self {
            prefix: u64::from_be_bytes(prefix),
            path: std::sync::Arc::clone(&le.full_path),
            name_at: (le.full_path.len() - name.len()) as u32,
            id,
        }
    }

    fn name(&self) -> &[u8] {
        &self.path.as_bytes()[self.name_at as usize..]
    }

    pub(super) fn same_name(&self, other: &Self) -> bool {
        self.prefix == other.prefix && cmp_bytes_ci(self.name(), other.name()).is_eq()
    }
}

impl Ord for NameKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.prefix
            .cmp(&other.prefix)
            .then_with(|| cmp_bytes_ci(self.name(), other.name()))
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for NameKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for NameKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for NameKey {}

/// Place of one `DeltaOverlay::added` slot among the live entries of its name.
#[derive(Clone, Copy)]
struct SlotLink {
    name: u32,
    prev: u32,
    next: u32,
}

/// How the live changes alter what `dupe:` lists: every filename they touched, counted. Each change is
/// folded in with a few lookups, so the number of changes before it does not matter.
#[derive(Clone)]
pub(crate) struct LiveNameDupes {
    /// The index these changes are to: where it is in memory, and its checksum.
    base: (usize, u64),
    pub(super) names: Vec<TouchedName>,
    free_names: Vec<u32>,
    links: Vec<SlotLink>,
    by_nid: rustc_hash::FxHashMap<u32, u32>,
    /// The first of the names not in the index file with this hash.
    by_hash: rustc_hash::FxHashMap<u64, u32>,
    pub(super) total_change: i64,
    /// The names with fresh duplicates, once a search sorted by name asked for them.
    pub(super) order: Option<std::collections::BTreeSet<NameKey>>,
    changed: Vec<u32>,
}

impl LiveNameDupes {
    fn key_of(base: &MmapIndex) -> (usize, u64) {
        (std::ptr::from_ref(base) as usize, base.header().checksum)
    }

    fn new(base: &MmapIndex) -> Self {
        Self {
            base: Self::key_of(base),
            names: Vec::new(),
            free_names: Vec::new(),
            links: Vec::new(),
            by_nid: Default::default(),
            by_hash: Default::default(),
            total_change: 0,
            order: None,
            changed: Vec::new(),
        }
    }

    /// Whether base entries named `canon` that are duplicates in the index file still are.
    pub(super) fn still_repeats(&self, canon: u32) -> bool {
        self.by_nid
            .get(&canon)
            .is_none_or(|&id| self.names[id as usize].now() >= 2)
    }

    /// Add the fresh duplicates named `id` to `out`, but at most the first `cap` of them.
    pub(super) fn push_fresh(
        &self,
        id: u32,
        base: &MmapIndex,
        delta: &DeltaOverlay,
        cap: usize,
        out: &mut Vec<u32>,
    ) {
        let name = &self.names[id as usize];
        let mut own: Vec<u32> = Vec::new();
        if name.in_base == 1 {
            base.expand_name_id_first_alive(name.spelling, delta, 1, &mut own);
        }
        let mut slot = name.first_slot;
        while slot != NIL {
            own.push(cand_make_live(slot as usize));
            slot = self.links[slot as usize].next;
        }
        if own.len() > cap {
            // They have the same name, so their ids decide.
            own.select_nth_unstable(cap - 1);
            own.truncate(cap);
        }
        out.append(&mut own);
    }

    fn touch(&mut self, id: u32) -> &mut TouchedName {
        let name = &mut self.names[id as usize];
        if !name.changed {
            name.changed = true;
            self.total_change -= name.total_change();
            self.changed.push(id);
        }
        name
    }

    fn add_name(&mut self, name: TouchedName) -> u32 {
        match self.free_names.pop() {
            Some(id) => {
                self.names[id as usize] = name;
                id
            }
            None => {
                self.names.push(name);
                self.names.len() as u32 - 1
            }
        }
    }

    /// The name with canonical `name_id` `canon`.
    fn index_name(
        &mut self,
        base: &MmapIndex,
        aliases: Option<&CaseFoldAliases>,
        canon: u32,
    ) -> u32 {
        if let Some(&id) = self.by_nid.get(&canon) {
            return id;
        }
        let (mut in_base, mut spelling) = (0, NIL);
        for nid in [canon]
            .into_iter()
            .chain(aliases.into_iter().flat_map(|a| a.aliases_of(canon)))
        {
            let n = base.name_base_count(nid);
            if n > 0 {
                in_base += n;
                spelling = nid;
            }
        }
        let id = self.add_name(TouchedName {
            in_base,
            deleted: 0,
            live: 0,
            first_slot: NIL,
            spelling,
            in_index: true,
            hash: 0,
            next_same_hash: NIL,
            key: None,
            changed: false,
        });
        self.by_nid.insert(canon, id);
        id
    }

    /// `name`, which the index file does not have.
    fn live_only_name(&mut self, live: &[LiveEntry], name: &[u8], match_case: bool) -> u32 {
        let hash = crate::simd::hash_name(name, match_case);
        let head = self.by_hash.get(&hash).copied().unwrap_or(NIL);
        let mut id = head;
        while id != NIL {
            let known = &self.names[id as usize];
            // One without entries is about to go.
            if known.live > 0 {
                let other = live[known.first_slot as usize].name().as_bytes();
                if other == name || (!match_case && other.eq_ignore_ascii_case(name)) {
                    return id;
                }
            }
            id = known.next_same_hash;
        }
        let id = self.add_name(TouchedName {
            in_base: 0,
            deleted: 0,
            live: 0,
            first_slot: NIL,
            spelling: NIL,
            in_index: false,
            hash,
            next_same_hash: head,
            key: None,
            changed: false,
        });
        self.by_hash.insert(hash, id);
        id
    }

    fn forget_live_only_name(&mut self, id: u32) {
        let TouchedName {
            hash,
            next_same_hash: next,
            ..
        } = self.names[id as usize];
        let head = self.by_hash.get(&hash).copied().unwrap_or(NIL);
        if head != id {
            let mut at = head;
            while at != NIL {
                let name = &mut self.names[at as usize];
                if name.next_same_hash == id {
                    name.next_same_hash = next;
                    break;
                }
                at = name.next_same_hash;
            }
        } else if next == NIL {
            self.by_hash.remove(&hash);
        } else {
            self.by_hash.insert(hash, next);
        }
        self.free_names.push(id);
    }

    fn unlink(&mut self, slot: u32) {
        let gone = SlotLink {
            name: NIL,
            prev: NIL,
            next: NIL,
        };
        let SlotLink { name, prev, next } = std::mem::replace(&mut self.links[slot as usize], gone);
        if name == NIL {
            return;
        }
        if next != NIL {
            self.links[next as usize].prev = prev;
        }
        let owner = self.touch(name);
        owner.live -= 1;
        if prev == NIL {
            owner.first_slot = next;
        } else {
            self.links[prev as usize].next = next;
        }
    }

    fn link(&mut self, slot: u32, name: u32) {
        let owner = self.touch(name);
        let next = std::mem::replace(&mut owner.first_slot, slot);
        owner.live += 1;
        if next != NIL {
            self.links[next as usize].prev = slot;
        }
        self.links[slot as usize] = SlotLink {
            name,
            prev: NIL,
            next,
        };
    }

    /// Take in that `slots` came, went or hold something else now, and that base entries were deleted.
    fn fold(
        &mut self,
        base: &MmapIndex,
        delta: &DeltaOverlay,
        aliases: Option<&CaseFoldAliases>,
        mut slots: Vec<u32>,
        deleted: impl FnOnce(&mut dyn FnMut(u32)),
    ) {
        let live = &delta.added[..];
        let match_case = aliases.is_none();
        let unlinked = SlotLink {
            name: NIL,
            prev: NIL,
            next: NIL,
        };
        self.links
            .resize(live.len().max(self.links.len()), unlinked);
        slots.sort_unstable();
        slots.dedup();
        for &slot in &slots {
            self.unlink(slot);
        }
        slots.retain(|&slot| live.get(slot as usize).is_some_and(|le| le.alive));
        for slot in &mut slots {
            *slot = cand_make_live(*slot as usize);
        }
        for_each_live_name_group(base, live, &slots, aliases, match_case, |canon, same| {
            let name = match canon {
                Some(canon) => self.index_name(base, aliases, canon),
                None => {
                    let name = live[cand_live_idx(same[0])].name().as_bytes();
                    self.live_only_name(live, name, match_case)
                }
            };
            for &c in same {
                self.link(cand_live_idx(c) as u32, name);
            }
        });
        let entries = base.entries();
        deleted(&mut |id| {
            if let Some(rec) = entries.get(id as usize) {
                let canon = aliases.map_or(rec.name_id, |a| a.canonical_of(rec.name_id));
                let name = self.index_name(base, aliases, canon);
                self.touch(name).deleted += 1;
            }
        });

        for id in std::mem::take(&mut self.changed) {
            let name = &mut self.names[id as usize];
            name.changed = false;
            self.total_change += name.total_change();
            if let Some(order) = &mut self.order {
                if !name.has_fresh() {
                    if let Some(key) = name.key.take() {
                        order.remove(&key);
                    }
                } else if name.key.is_none() {
                    let key = NameKey::new(&live[name.first_slot as usize], id);
                    name.key = Some(key.clone());
                    order.insert(key);
                }
            }
            if name.live == 0 && !name.in_index {
                self.forget_live_only_name(id);
            }
        }
    }

    fn build_order(&mut self, live: &[LiveEntry]) {
        let mut keys: Vec<NameKey> = Vec::new();
        for (id, name) in self.names.iter_mut().enumerate() {
            if name.has_fresh() {
                let key = NameKey::new(&live[name.first_slot as usize], id as u32);
                name.key = Some(key.clone());
                keys.push(key);
            }
        }
        keys.par_sort_unstable();
        self.order = Some(keys.into_iter().collect());
    }
}

/// [`LiveNameDupes`] as of the last `dupe:`, and what changed since. Holds nothing until the first one.
#[derive(Default)]
pub(crate) struct LiveDupeCell(std::sync::Mutex<LiveDupeLog>);

#[derive(Clone, Default)]
struct LiveDupeLog {
    known: Option<std::sync::Arc<LiveNameDupes>>,
    slots: Vec<u32>,
    /// `[start, end)` of base entries deleted since. Never the same entry twice.
    deleted: Vec<(u32, u32)>,
}

impl Clone for LiveDupeCell {
    fn clone(&self) -> Self {
        Self(std::sync::Mutex::new(self.lock().clone()))
    }
}

impl LiveDupeCell {
    /// With more changes than this since the last `dupe:`, start over at the next one.
    const MAX_LOG: usize = 65_536;

    fn lock(&self) -> std::sync::MutexGuard<'_, LiveDupeLog> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn log(&mut self) -> &mut LiveDupeLog {
        self.0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn is_watching(&mut self) -> bool {
        self.log().known.is_some()
    }

    #[inline]
    pub fn note_slot(&mut self, slot: u32, all_slots: usize) {
        let log = self.log();
        if log.known.is_some() && log.slots.last() != Some(&slot) {
            if log.slots.len() >= all_slots.max(Self::MAX_LOG) {
                *log = Default::default();
            } else {
                log.slots.push(slot);
            }
        }
    }

    #[inline]
    pub fn note_deleted(&mut self, lo: u32, hi: u32) {
        let log = self.log();
        if log.known.is_none() {
            return;
        }
        if let Some(last) = log.deleted.last_mut()
            && last.1 == lo
        {
            last.1 = hi;
        } else if log.deleted.len() >= Self::MAX_LOG {
            *log = Default::default();
        } else {
            log.deleted.push((lo, hi));
        }
    }

    /// The account as of `delta`, which this cell must belong to. `in_order` if its `order` is needed.
    pub(super) fn up_to_date(
        &self,
        base: &MmapIndex,
        delta: &DeltaOverlay,
        aliases: Option<&CaseFoldAliases>,
        in_order: bool,
    ) -> std::sync::Arc<LiveNameDupes> {
        // Taken out, not locked, while the parallel work below runs: that may pick up another search. One
        // on the same snapshot finds nothing here and counts for itself.
        let LiveDupeLog {
            known,
            slots,
            deleted,
        } = {
            let mut guard = self.lock();
            if guard.slots.is_empty()
                && guard.deleted.is_empty()
                && let Some(k) = guard.known.as_ref().filter(|k| {
                    k.base == LiveNameDupes::key_of(base) && (!in_order || k.order.is_some())
                })
            {
                return std::sync::Arc::clone(k);
            }
            std::mem::take(&mut *guard)
        };
        let known = known.filter(|k| k.base == LiveNameDupes::key_of(base));
        let mut dupes = match known {
            Some(mut known) => {
                if !slots.is_empty() || !deleted.is_empty() {
                    std::sync::Arc::make_mut(&mut known).fold(base, delta, aliases, slots, |f| {
                        deleted.into_iter().flat_map(|(lo, hi)| lo..hi).for_each(f)
                    });
                }
                known
            }
            None => {
                let mut all = LiveNameDupes::new(base);
                let slots = (0..delta.added.len() as u32).collect();
                all.fold(base, delta, aliases, slots, |f| {
                    delta.for_each_deleted_base_id(base.entry_count() as u32, f)
                });
                std::sync::Arc::new(all)
            }
        };
        if in_order && dupes.order.is_none() {
            std::sync::Arc::make_mut(&mut dupes).build_order(&delta.added);
        }
        self.lock().known = Some(std::sync::Arc::clone(&dupes));
        dupes
    }
}

#[inline(always)]
pub(super) fn col_val_of_base(base: &MmapIndex, is_mtime: bool, id: u32) -> u64 {
    if is_mtime {
        base.mtime_u32_of(id) as u64
    } else {
        base.size_of(id)
    }
}

#[inline(always)]
fn col_val_of_live(is_mtime: bool, le: &LiveEntry) -> u64 {
    if is_mtime {
        MtimeColumn.of_live(le)
    } else {
        SizeColumn.of_live(le)
    }
}

#[derive(Clone, Default)]
struct TouchedColVal {
    deleted: u32,
    sample_del_id: u32,
    probed_base: Option<(u32, u32)>,
    live_slots: Vec<u32>,
}

#[derive(Clone)]
pub(super) struct LiveColDupes {
    base: (usize, u64),
    slot_vals: Vec<u64>,
    by_val: rustc_hash::FxHashMap<u64, TouchedColVal>,
    pub(super) total_change: i64,
    pub(super) demoted_vals: rustc_hash::FxHashSet<u64>,
    pub(super) promoted_base: rustc_hash::FxHashSet<u32>,
    pub(super) promoted_base_list: Vec<u32>,
    pub(super) live_dups: Vec<u32>,
    live_dup_bits: Vec<u64>,
}

impl LiveColDupes {
    fn key_of(base: &MmapIndex) -> (usize, u64) {
        (base as *const _ as usize, base.header().checksum)
    }

    fn new(base: &MmapIndex) -> Self {
        Self {
            base: Self::key_of(base),
            slot_vals: Vec::new(),
            by_val: Default::default(),
            total_change: 0,
            demoted_vals: Default::default(),
            promoted_base: Default::default(),
            promoted_base_list: Vec::new(),
            live_dups: Vec::new(),
            live_dup_bits: Vec::new(),
        }
    }

    #[inline(always)]
    pub(super) fn is_live_slot_dup(&self, slot: usize) -> bool {
        self.live_dup_bits
            .get(slot >> 6)
            .is_some_and(|&w| ((w >> (slot & 63)) & 1) != 0)
    }

    fn probe_missing_vals<C: DupeColumn>(
        &mut self,
        base: &MmapIndex,
        col_tables: &ColDupeTables,
        column: C,
        is_mtime: bool,
    ) {
        use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
        let mut need: rustc_hash::FxHashMap<u64, (AtomicU32, AtomicU32)> = Default::default();
        let (mut min_u32, mut max_u32, mut has_large) = (u32::MAX, 0u32, false);
        for (&val, tv) in &mut self.by_val {
            if tv.probed_base.is_some() {
                continue;
            }
            if tv.live_slots.is_empty() {
                if tv.deleted == 0 {
                    continue;
                }
                if tv.deleted == 1
                    || col_tables.is_pair(tv.sample_del_id)
                    || !col_tables.is_dupe(tv.sample_del_id)
                {
                    continue;
                }
            }
            if is_mtime && val > u32::MAX as u64 {
                tv.probed_base = Some((0, u32::MAX));
                continue;
            }
            if val >= u32::MAX as u64 {
                has_large = true;
                max_u32 = u32::MAX;
            } else {
                let v32 = val as u32;
                min_u32 = min_u32.min(v32);
                max_u32 = max_u32.max(v32);
            }
            need.insert(val, (AtomicU32::new(0), AtomicU32::new(u32::MAX)));
        }
        if need.is_empty() {
            return;
        }
        let ec = base.entry_count();
        let blocks = column.blocks(base);
        const BLOCKS_PER_TASK: usize = 512;
        (0..blocks.len().div_ceil(BLOCKS_PER_TASK))
            .into_par_iter()
            .for_each(|task| {
                let b_lo = task * BLOCKS_PER_TASK;
                let b_hi = (b_lo + BLOCKS_PER_TASK).min(blocks.len());
                let mut buf = [0u32; COL_BLOCK_SIZE];
                for (bi, blk) in (b_lo..b_hi).zip(&blocks[b_lo..b_hi]) {
                    if blk.max_val == 0 {
                        continue;
                    }
                    let u32_overlap = blk.min_val <= max_u32 && blk.max_val >= min_u32;
                    let large_overlap = has_large && blk.max_val == u32::MAX;
                    if !u32_overlap && !large_overlap {
                        continue;
                    }
                    let first = (bi << COL_BLOCK_SHIFT) as u32;
                    let count = (ec - first as usize).min(COL_BLOCK_SIZE);
                    if blk.min_val == blk.max_val {
                        buf[..count].fill(blk.min_val);
                    } else {
                        column.unpack(base, bi, &mut buf);
                    }
                    for (lane, &stored) in buf[..count].iter().enumerate() {
                        if stored == 0 {
                            continue;
                        }
                        let id = first + lane as u32;
                        let val = column.exact(base, id, stored);
                        if let Some((cnt, sing)) = need.get(&val) {
                            cnt.fetch_add(1, Relaxed);
                            if !col_tables.is_dupe(id) {
                                sing.store(id, Relaxed);
                            }
                        }
                    }
                }
            });
        for (val, (cnt, sing)) in need {
            if let Some(tv) = self.by_val.get_mut(&val) {
                tv.probed_base = Some((cnt.into_inner(), sing.into_inner()));
            }
        }
    }

    fn fold(
        &mut self,
        base: &MmapIndex,
        delta: &DeltaOverlay,
        col_tables: &ColDupeTables,
        is_mtime: bool,
        mut slots: Vec<u32>,
        deleted: impl FnOnce(&mut dyn FnMut(u32)),
    ) {
        let live = &delta.added[..];
        if live.len() > self.slot_vals.len() {
            self.slot_vals.resize(live.len(), 0);
        }
        slots.sort_unstable();
        slots.dedup();
        for &slot in &slots {
            let Some(old_val) = self.slot_vals.get_mut(slot as usize) else {
                continue;
            };
            let prev = std::mem::replace(old_val, 0);
            if prev != 0
                && let Some(tv) = self.by_val.get_mut(&prev)
                && let Some(pos) = tv.live_slots.iter().position(|&s| s == slot)
            {
                tv.live_slots.swap_remove(pos);
            }
            if let Some(le) = live.get(slot as usize).filter(|le| le.alive) {
                let v = col_val_of_live(is_mtime, le);
                if v != 0 {
                    self.slot_vals[slot as usize] = v;
                    let tv = self.by_val.entry(v).or_insert_with(|| TouchedColVal {
                        sample_del_id: u32::MAX,
                        ..Default::default()
                    });
                    tv.live_slots.push(slot);
                }
            }
        }

        deleted(&mut |del_id| {
            let v = col_val_of_base(base, is_mtime, del_id);
            if v != 0 {
                let tv = self.by_val.entry(v).or_insert_with(|| TouchedColVal {
                    sample_del_id: del_id,
                    ..Default::default()
                });
                tv.deleted += 1;
                tv.sample_del_id = del_id;
            }
        });

        self.by_val
            .retain(|_, tv| tv.deleted > 0 || !tv.live_slots.is_empty());
        if is_mtime {
            self.probe_missing_vals(base, col_tables, MtimeColumn, true);
        } else {
            self.probe_missing_vals(base, col_tables, SizeColumn, false);
        }

        self.total_change = 0;
        self.demoted_vals.clear();
        self.promoted_base.clear();
        self.promoted_base_list.clear();
        self.live_dups.clear();
        self.live_dup_bits.clear();
        self.live_dup_bits.resize(live.len().div_ceil(64), 0);

        let counted = |n: u32| if n >= 2 { n as i64 } else { 0 };
        for (&val, tv) in &self.by_val {
            if let Some((b, sing)) = tv.probed_base {
                let c = b.saturating_sub(tv.deleted) + tv.live_slots.len() as u32;
                self.total_change += counted(c) - counted(b);
                if b >= 2 && c < 2 {
                    self.demoted_vals.insert(val);
                }
                if b == 1 && tv.deleted == 0 && c >= 2 && sing != u32::MAX {
                    self.promoted_base.insert(sing);
                    self.promoted_base_list.push(sing);
                }
                if c >= 2 {
                    for &slot in &tv.live_slots {
                        let u = slot as usize;
                        self.live_dups.push(cand_make_live(u));
                        self.live_dup_bits[u >> 6] |= 1u64 << (u & 63);
                    }
                }
            } else if tv.deleted > 0 && tv.sample_del_id != u32::MAX {
                if !col_tables.is_dupe(tv.sample_del_id) {
                    // B == 1 -> C == 0: 0 change.
                } else if col_tables.is_pair(tv.sample_del_id) {
                    // B == 2 -> C <= 1: -2 change; surviving partner (if deleted == 1) is demoted.
                    self.total_change -= 2;
                    if tv.deleted == 1 {
                        self.demoted_vals.insert(val);
                    }
                } else {
                    // B >= 3, deleted == 1, live == 0 -> C == B - 1 >= 2: -1 change.
                    self.total_change -= 1;
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct LiveColDupeCell(std::sync::Mutex<LiveColDupeLog>);

#[derive(Clone, Default)]
struct LiveColDupeLog {
    known: Option<std::sync::Arc<LiveColDupes>>,
    slots: Vec<u32>,
    deleted: Vec<(u32, u32)>,
}

impl Clone for LiveColDupeCell {
    fn clone(&self) -> Self {
        Self(std::sync::Mutex::new(self.lock().clone()))
    }
}

impl LiveColDupeCell {
    const MAX_LOG: usize = 65_536;

    fn lock(&self) -> std::sync::MutexGuard<'_, LiveColDupeLog> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn log(&mut self) -> &mut LiveColDupeLog {
        self.0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn is_watching(&mut self) -> bool {
        self.log().known.is_some()
    }

    #[inline]
    pub fn note_slot(&mut self, slot: u32, all_slots: usize) {
        let log = self.log();
        if log.known.is_some() && log.slots.last() != Some(&slot) {
            if log.slots.len() >= all_slots.max(Self::MAX_LOG) {
                *log = Default::default();
            } else {
                log.slots.push(slot);
            }
        }
    }

    #[inline]
    pub fn note_deleted(&mut self, lo: u32, hi: u32) {
        let log = self.log();
        if log.known.is_none() {
            return;
        }
        if let Some(last) = log.deleted.last_mut()
            && last.1 == lo
        {
            last.1 = hi;
        } else if log.deleted.len() >= Self::MAX_LOG {
            *log = Default::default();
        } else {
            log.deleted.push((lo, hi));
        }
    }

    pub(super) fn up_to_date(
        &self,
        base: &MmapIndex,
        delta: &DeltaOverlay,
        col_tables: &ColDupeTables,
        is_mtime: bool,
    ) -> std::sync::Arc<LiveColDupes> {
        let LiveColDupeLog {
            known,
            slots,
            deleted,
        } = {
            let mut guard = self.lock();
            if guard.slots.is_empty()
                && guard.deleted.is_empty()
                && let Some(k) = guard
                    .known
                    .as_ref()
                    .filter(|k| k.base == LiveColDupes::key_of(base))
            {
                return std::sync::Arc::clone(k);
            }
            std::mem::take(&mut *guard)
        };
        let known = known.filter(|k| k.base == LiveColDupes::key_of(base));
        let dupes = match known {
            Some(mut known) => {
                if !slots.is_empty() || !deleted.is_empty() {
                    std::sync::Arc::make_mut(&mut known).fold(
                        base,
                        delta,
                        col_tables,
                        is_mtime,
                        slots,
                        |f| deleted.into_iter().flat_map(|(lo, hi)| lo..hi).for_each(f),
                    );
                }
                known
            }
            None => {
                let mut all = LiveColDupes::new(base);
                let slots = (0..delta.added.len() as u32).collect();
                all.fold(base, delta, col_tables, is_mtime, slots, |f| {
                    delta.for_each_deleted_base_id(base.entry_count() as u32, f)
                });
                std::sync::Arc::new(all)
            }
        };
        self.lock().known = Some(std::sync::Arc::clone(&dupes));
        dupes
    }
}
