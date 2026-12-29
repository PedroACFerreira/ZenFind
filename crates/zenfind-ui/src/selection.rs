//! Path-stable multi-selection model with fixed Shift-anchor, moving cursor, cached byte totals,
//! and lazy selected-paths snapshotting (zero `String` cloning or hashing during navigation!).

use std::collections::{BTreeSet, HashSet};
use zenfind_core::search::SearchHit;

#[derive(Default)]
pub struct SelectionState {
    pub selected: BTreeSet<usize>,
    /// Fixed starting index for Shift-range selection.
    pub anchor_idx: Option<usize>,
    /// Moving keyboard cursor / primary preview target.
    pub cursor_idx: Option<usize>,
    /// Cached sum of selected regular-file sizes.
    pub selected_file_bytes: u64,
    pub selected_file_count: usize,
    /// Lazily populated right before `on_new_hits` replaces `hits` on a `same_query` refresh.
    saved_paths: HashSet<String>,
    saved_cursor_path: Option<String>,
    saved_anchor_path: Option<String>,
    saved_cursor_idx: Option<usize>,
    paths_dirty: bool,
    intentionally_empty: bool,
}

impl SelectionState {
    pub fn primary(&self, hits_len: usize) -> Option<usize> {
        self.cursor_idx
            .filter(|i| self.selected.contains(i) && *i < hits_len)
            .or_else(|| {
                self.anchor_idx
                    .filter(|i| self.selected.contains(i) && *i < hits_len)
            })
            .or_else(|| {
                self.selected
                    .iter()
                    .next()
                    .copied()
                    .filter(|&i| i < hits_len)
            })
    }

    pub fn clear(&mut self, hits: &[SearchHit]) {
        self.selected.clear();
        self.anchor_idx = None;
        self.cursor_idx = None;
        self.sync_counts(hits);
    }

    fn clear_saved(&mut self) {
        self.saved_paths.clear();
        self.saved_cursor_path = None;
        self.saved_anchor_path = None;
        self.saved_cursor_idx = None;
        self.paths_dirty = false;
    }

    pub fn select_single(&mut self, idx: usize, hits: &[SearchHit]) {
        self.selected.clear();
        if idx < hits.len() {
            self.selected.insert(idx);
            self.anchor_idx = Some(idx);
            self.cursor_idx = Some(idx);
        } else {
            self.anchor_idx = None;
            self.cursor_idx = None;
        }
        self.sync_counts(hits);
    }

    pub fn select_all(&mut self, hits: &[SearchHit]) {
        self.selected = (0..hits.len()).collect();
        let first = (!hits.is_empty()).then_some(0);
        self.anchor_idx = self.anchor_idx.filter(|&i| i < hits.len()).or(first);
        self.cursor_idx = self.cursor_idx.filter(|&i| i < hits.len()).or(first);
        self.sync_counts(hits);
    }

    pub fn select_indices(&mut self, indices: impl IntoIterator<Item = usize>, hits: &[SearchHit]) {
        self.selected = indices.into_iter().filter(|&i| i < hits.len()).collect();
        let first = self.selected.iter().next().copied();
        self.anchor_idx = first;
        self.cursor_idx = first;
        self.sync_counts(hits);
    }

    /// Move cursor by keyboard (`Up`/`Down`/`PageUp`/`PageDown`/`Home`/`End`), keeping `anchor_idx`
    /// fixed when `extend_shift` is true.
    pub fn move_to(&mut self, target: usize, extend_shift: bool, hits: &[SearchHit]) {
        if hits.is_empty() {
            self.clear(hits);
            return;
        }
        let target = target.min(hits.len() - 1);
        if extend_shift {
            let anchor = self
                .anchor_idx
                .or(self.cursor_idx)
                .unwrap_or(target)
                .min(hits.len() - 1);
            self.anchor_idx = Some(anchor);
            self.cursor_idx = Some(target);
            self.selected = (anchor.min(target)..=anchor.max(target)).collect();
            self.sync_counts(hits);
        } else {
            self.select_single(target, hits);
        }
    }

    pub fn handle_row_click(&mut self, idx: usize, ctrl: bool, shift: bool, hits: &[SearchHit]) {
        if idx >= hits.len() {
            return;
        }
        if shift {
            self.move_to(idx, true, hits);
        } else if ctrl {
            if !self.selected.remove(&idx) {
                self.selected.insert(idx);
                self.anchor_idx = Some(idx);
                self.cursor_idx = Some(idx);
            } else if self.selected.is_empty() {
                self.anchor_idx = None;
                self.cursor_idx = None;
            } else if self.cursor_idx == Some(idx) {
                self.cursor_idx = self.selected.iter().next_back().copied();
            }
            self.sync_counts(hits);
        } else {
            self.select_single(idx, hits);
        }
    }

    /// Ensure right-clicking an unselected row selects it first so the context menu and row
    /// highlight always refer to the exact same item. Right-clicking inside a multi-selection keeps
    /// it and makes the clicked row the primary one.
    pub fn ensure_context_selected(&mut self, idx: usize, hits: &[SearchHit]) {
        if idx >= hits.len() {
            return;
        }
        if self.selected.contains(&idx) {
            self.cursor_idx = Some(idx);
        } else {
            self.select_single(idx, hits);
        }
    }

    /// Lazily snapshot currently selected paths right before `old_hits` is replaced or pruned.
    pub fn snapshot_paths(&mut self, old_hits: &[SearchHit]) {
        if old_hits.is_empty() {
            self.intentionally_empty = false;
            return;
        }
        if self.selected.is_empty() {
            self.intentionally_empty = true;
            self.clear_saved();
            return;
        }
        self.intentionally_empty = false;
        if !self.paths_dirty {
            return;
        }
        self.saved_paths.clear();
        self.saved_paths.reserve(self.selected.len());
        for &idx in &self.selected {
            if let Some(h) = old_hits.get(idx) {
                self.saved_paths.insert(h.path.clone());
            }
        }
        // Where the row after the cursor lands if every selected row disappears.
        self.saved_cursor_idx = self
            .cursor_idx
            .map(|cursor| cursor - self.selected.range(..cursor).count());
        self.saved_cursor_path = self
            .cursor_idx
            .and_then(|i| old_hits.get(i))
            .map(|h| h.path.clone());
        self.saved_anchor_path = self
            .anchor_idx
            .and_then(|i| old_hits.get(i))
            .map(|h| h.path.clone());
        self.paths_dirty = false;
    }

    /// Reconcile selection when new hits arrive:
    /// - If `same_query` is true (background refresh or Trash prune), restore selection by path,
    ///   or leave selection empty if it was intentionally empty on a non-empty hit list.
    /// - Otherwise, select row 0 cleanly.
    pub fn on_new_hits(&mut self, hits: &[SearchHit], same_query: bool) {
        if hits.is_empty() {
            self.clear(hits);
            self.paths_dirty = false;
            self.intentionally_empty = false;
            if !same_query {
                self.clear_saved();
            }
            return;
        }
        if same_query {
            if self.intentionally_empty {
                self.clear(hits);
                self.paths_dirty = false;
                return;
            }
            if !self.saved_paths.is_empty() {
                let mut restored = BTreeSet::new();
                let (mut new_cursor, mut new_anchor) = (None, None);
                for (i, h) in hits.iter().enumerate() {
                    if self.saved_paths.contains(&h.path) {
                        restored.insert(i);
                    }
                    if self.saved_cursor_path.as_deref() == Some(h.path.as_str()) {
                        new_cursor = Some(i);
                    }
                    if self.saved_anchor_path.as_deref() == Some(h.path.as_str()) {
                        new_anchor = Some(i);
                    }
                }
                if !restored.is_empty() {
                    self.selected = restored;
                    self.cursor_idx = new_cursor.or_else(|| self.selected.iter().next().copied());
                    self.anchor_idx = new_anchor.or(self.cursor_idx);
                    self.sync_counts(hits);
                    return;
                }
                if let Some(near) = self.saved_cursor_idx {
                    self.select_single(near.min(hits.len() - 1), hits);
                    return;
                }
            }
        }
        self.intentionally_empty = false;
        self.clear_saved();
        self.select_single(0, hits);
    }

    pub fn selected_paths_vec(&self, hits: &[SearchHit]) -> Vec<String> {
        self.selected
            .iter()
            .filter_map(|&k| hits.get(k).map(|h| h.path.clone()))
            .collect()
    }

    fn sync_counts(&mut self, hits: &[SearchHit]) {
        let (mut bytes, mut files) = (0u64, 0usize);
        for &idx in &self.selected {
            if let Some(h) = hits.get(idx)
                && !h.is_dir
            {
                bytes = bytes.saturating_add(h.size);
                files += 1;
            }
        }
        self.selected_file_bytes = bytes;
        self.selected_file_count = files;
        self.paths_dirty = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(path: &str) -> SearchHit {
        SearchHit {
            path: path.into(),
            name: path.rsplit('/').next().unwrap_or(path).into(),
            parent: "/w".into(),
            size: 100,
            mtime_sec: 1,
            is_dir: false,
            is_symlink: false,
            match_start: None,
            match_end: None,
        }
    }

    #[test]
    fn same_query_refresh_preserves_intentionally_empty_selection() {
        let hits = vec![hit("/w/a.txt"), hit("/w/b.txt")];
        let mut sel = SelectionState::default();
        sel.on_new_hits(&hits, false);
        assert!(sel.selected.contains(&0));

        // User Ctrl-clicks row 0 to deselect everything.
        sel.handle_row_click(0, true, false, &hits);
        assert!(sel.selected.is_empty());
        assert_eq!(sel.anchor_idx, None);
        assert_eq!(sel.cursor_idx, None);

        // Background refresh (`same_query = true`) must NOT auto-reselect row 0.
        sel.snapshot_paths(&hits);
        sel.on_new_hits(&hits, true);
        assert!(sel.selected.is_empty());

        // New query (`same_query = false`) selects row 0 normally.
        sel.on_new_hits(&hits, false);
        assert!(sel.selected.contains(&0));
    }

    #[test]
    fn trashing_a_range_selects_the_row_right_after_it() {
        let hits: Vec<_> = (0..8).map(|i| hit(&format!("/w/{i}"))).collect();
        let mut sel = SelectionState::default();
        sel.select_single(2, &hits);
        sel.move_to(4, true, &hits);
        sel.snapshot_paths(&hits);
        let left = [&hits[..2], &hits[5..]].concat();
        sel.on_new_hits(&left, true);
        assert_eq!(sel.selected_paths_vec(&left), ["/w/5"]);

        // The last rows: the row above is next.
        sel.select_indices([3, 4], &left);
        sel.snapshot_paths(&left);
        sel.on_new_hits(&left[..3], true);
        assert_eq!(sel.selected_paths_vec(&left[..3]), ["/w/5"]);
    }
}
