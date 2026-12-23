//! Path-stable multi-selection model with fixed Shift-anchor, moving cursor, and cached byte totals.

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
    /// Remembered paths so background refreshes preserve your place.
    saved_paths: HashSet<String>,
    saved_cursor_path: Option<String>,
    saved_anchor_path: Option<String>,
    saved_cursor_idx: Option<usize>,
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
        self.sync_cache(hits);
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
        self.sync_cache(hits);
    }

    pub fn select_all(&mut self, hits: &[SearchHit]) {
        self.selected = (0..hits.len()).collect();
        if !hits.is_empty() {
            if self.anchor_idx.is_none() {
                self.anchor_idx = Some(0);
            }
            if self.cursor_idx.is_none() {
                self.cursor_idx = Some(0);
            }
        }
        self.sync_cache(hits);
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
        } else {
            self.selected.clear();
            self.selected.insert(target);
            self.anchor_idx = Some(target);
            self.cursor_idx = Some(target);
        }
        self.sync_cache(hits);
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
            } else if self.cursor_idx == Some(idx) {
                self.cursor_idx = self.selected.iter().next_back().copied();
            }
            self.sync_cache(hits);
        } else {
            self.select_single(idx, hits);
        }
    }

    /// Ensure right-clicking an unselected row selects it first so the context menu and row
    /// highlight always refer to the exact same item.
    pub fn ensure_context_selected(&mut self, idx: usize, hits: &[SearchHit]) {
        if idx < hits.len() && !self.selected.contains(&idx) {
            self.select_single(idx, hits);
        }
    }

    /// Reconcile selection when new hits arrive:
    /// - If `same_query` is true (background refresh or paged append), restore selection by path.
    /// - Otherwise, select row 0 cleanly.
    pub fn on_new_hits(&mut self, hits: &[SearchHit], same_query: bool) {
        if hits.is_empty() {
            self.selected.clear();
            self.anchor_idx = None;
            self.cursor_idx = None;
            self.selected_file_bytes = 0;
            self.selected_file_count = 0;
            return;
        }
        if same_query && !self.saved_paths.is_empty() {
            let mut restored = BTreeSet::new();
            let mut new_cursor = None;
            let mut new_anchor = None;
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
                self.sync_cache(hits);
                return;
            }
            if let Some(near) = self.saved_cursor_idx {
                self.select_single(near.min(hits.len() - 1), hits);
                return;
            }
        }
        self.select_single(0, hits);
    }

    pub fn selected_paths_vec(&self, hits: &[SearchHit]) -> Vec<String> {
        self.selected
            .iter()
            .filter_map(|&k| hits.get(k).map(|h| h.path.clone()))
            .collect()
    }

    fn sync_cache(&mut self, hits: &[SearchHit]) {
        let mut bytes = 0u64;
        let mut files = 0usize;
        self.saved_paths.clear();
        for &idx in &self.selected {
            if let Some(h) = hits.get(idx) {
                self.saved_paths.insert(h.path.clone());
                if !h.is_dir {
                    bytes = bytes.saturating_add(h.size);
                    files += 1;
                }
            }
        }
        self.saved_cursor_idx = self.cursor_idx;
        self.saved_cursor_path = self
            .cursor_idx
            .and_then(|i| hits.get(i))
            .map(|h| h.path.clone());
        self.saved_anchor_path = self
            .anchor_idx
            .and_then(|i| hits.get(i))
            .map(|h| h.path.clone());
        self.selected_file_bytes = bytes;
        self.selected_file_count = files;
    }
}
