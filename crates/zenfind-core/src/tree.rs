//! Instant zero-disk-I/O cached `tree` rendered from `MmapIndex` DFS preorder + `DeltaOverlay`.

use rustc_hash::FxHashSet;

use crate::index::{DeltaOverlay, LiveEntry, LiveIndex, MmapIndex, cmp_sibling};
use crate::search::{empty_delta, is_ignored_dir_name};

#[allow(clippy::too_many_arguments)]
pub fn render_cached_tree(
    base: &MmapIndex,
    root_dir: &str,
    max_depth: usize,
    include_hidden: bool,
    skip_ignored: bool,
    dirs_only: bool,
    show_sizes: bool,
    max_entries: usize,
) -> Result<(String, usize, usize, bool), String> {
    render_tree_with_delta(
        base,
        empty_delta(),
        root_dir,
        max_depth,
        include_hidden,
        skip_ignored,
        dirs_only,
        show_sizes,
        max_entries,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_live_tree(
    live: &LiveIndex,
    root_dir: &str,
    max_depth: usize,
    include_hidden: bool,
    skip_ignored: bool,
    dirs_only: bool,
    show_sizes: bool,
    max_entries: usize,
) -> Result<(String, usize, usize, bool), String> {
    let (base, delta) = live.snapshot_state();
    render_tree_with_delta(
        &base,
        &delta,
        root_dir,
        max_depth,
        include_hidden,
        skip_ignored,
        dirs_only,
        show_sizes,
        max_entries,
    )
}

enum TreeChild<'a> {
    Base(u32, &'a [u8], bool, u64),
    Live(&'a LiveEntry),
    VirtualDir(&'a [u8]),
}

impl TreeChild<'_> {
    #[inline]
    fn is_dir(&self) -> bool {
        match self {
            Self::Base(_, _, d, _) => *d,
            Self::Live(le) => le.is_dir,
            Self::VirtualDir(_) => true,
        }
    }
    #[inline]
    fn name_bytes(&self) -> &[u8] {
        match self {
            Self::Base(_, nb, _, _) => nb,
            Self::Live(le) => le.name().as_bytes(),
            Self::VirtualDir(nb) => nb,
        }
    }
    #[inline]
    fn size(&self) -> u64 {
        match self {
            Self::Base(_, _, _, s) => *s,
            Self::Live(le) => le.size,
            Self::VirtualDir(_) => 0,
        }
    }
}

struct TreeCtx<'a> {
    base: &'a MmapIndex,
    delta: &'a DeltaOverlay,
    max_depth: usize,
    include_hidden: bool,
    skip_ignored: bool,
    dirs_only: bool,
    show_sizes: bool,
    max_entries: usize,
    dirs: usize,
    files: usize,
    truncated: bool,
    out: String,
}

impl<'a> TreeCtx<'a> {
    #[inline]
    fn keep(&self, is_dir: bool, is_hidden: bool, name: &[u8]) -> bool {
        (self.include_hidden || !is_hidden)
            && (!self.dirs_only || is_dir)
            && (!self.skip_ignored || !is_dir || !is_ignored_dir_name(name))
    }

    fn walk(
        &mut self,
        parent_id: Option<u32>,
        parent_path: &mut String,
        prefix: &mut String,
        depth: usize,
    ) {
        if depth > self.max_depth || self.truncated {
            return;
        }
        let entries = self.base.entries();
        let n = entries.len() as u32;
        let mut children: Vec<TreeChild<'a>> = Vec::new();
        let mut seen_live_names: FxHashSet<&[u8]> = FxHashSet::default();

        if self.delta.alive_count > 0 {
            for le in self.delta.live_children(parent_path) {
                let nb = le.name().as_bytes();
                if self.keep(le.is_dir, le.is_hidden, nb) {
                    seen_live_names.insert(nb);
                    children.push(TreeChild::Live(le));
                }
            }
        }

        if let Some(pid) = parent_id {
            let end = self.base.subtree_end_of(pid).min(n);
            // When `dirs_only` is active, jump past the contiguous file run in O(1)!
            let mut child = if self.dirs_only {
                self.base.first_subdir_child(pid, end)
            } else {
                pid + 1
            };
            while child < end {
                let rec = &entries[child as usize];
                let name = self.base.name_bytes(child);
                let deleted = if rec.is_dir() {
                    self.delta.is_subtree_deleted(child)
                } else {
                    self.delta.is_base_deleted(child)
                };
                if !deleted
                    && !seen_live_names.contains(name)
                    && self.keep(rec.is_dir(), rec.is_hidden(), name)
                {
                    let sz = if self.show_sizes && !rec.is_dir() {
                        self.base.size_of(child)
                    } else {
                        0
                    };
                    children.push(TreeChild::Base(child, name, rec.is_dir(), sz));
                }
                let next = self.base.subtree_end_of(child).min(n);
                if next <= child {
                    break;
                }
                child = next;
            }
        }

        // Also show separately indexed mount roots under `parent_path` (e.g. `zf tree /` -> `/home/`,
        // and `zf tree /run/media` -> `alice/` -> `Data/`, `Archive/`, `Backup/`).
        let mut added_mount = false;
        for r in &self.base.roots {
            if r.path == "/"
                || r.path == parent_path.as_str()
                || self.delta.is_subtree_deleted(r.entry_id)
            {
                continue;
            }
            let rel_opt = if parent_path == "/" {
                r.path.strip_prefix('/')
            } else {
                r.path
                    .strip_prefix(parent_path.as_str())
                    .and_then(|rest| rest.strip_prefix('/'))
            };
            let Some(rel) = rel_opt.filter(|s| !s.is_empty()) else {
                continue;
            };
            if let Some((first_seg, _)) = rel.split_once('/') {
                let nb = first_seg.as_bytes();
                let is_hid = nb.starts_with(b".") && nb.len() > 1;
                let already =
                    seen_live_names.contains(nb) || children.iter().any(|c| c.name_bytes() == nb);
                if !already && self.keep(true, is_hid, nb) {
                    seen_live_names.insert(nb);
                    children.push(TreeChild::VirtualDir(nb));
                    added_mount = true;
                }
            } else {
                let nb = rel.as_bytes();
                let is_hid = nb.starts_with(b".") && nb.len() > 1;
                let already =
                    seen_live_names.contains(nb) || children.iter().any(|c| c.name_bytes() == nb);
                if !already && self.keep(true, is_hid, nb) {
                    seen_live_names.insert(nb);
                    children.push(TreeChild::Base(r.entry_id, nb, true, 0));
                    added_mount = true;
                }
            }
        }

        let total = children.len();
        // Base entries are stored direct-files-first then direct-subdirs; flip/sort so dirs precede files.
        // Stable on purpose: merge sort reuses those two sorted runs (4-8x faster on huge flat folders).
        if !seen_live_names.is_empty() || added_mount || !self.dirs_only {
            let order = |a: &TreeChild<'_>, b: &TreeChild<'_>| {
                b.is_dir()
                    .cmp(&a.is_dir())
                    .then_with(|| cmp_sibling(a.name_bytes(), b.name_bytes()))
            };
            // Only what still fits gets shown, and the one after it tells that there is more.
            let limit = self.max_entries.saturating_sub(self.dirs + self.files);
            if total > limit.saturating_add(1) {
                children.select_nth_unstable_by(limit, order);
                children.truncate(limit + 1);
            }
            children.sort_by(order);
        }

        for (idx, item) in children.into_iter().enumerate() {
            if self.dirs + self.files >= self.max_entries {
                self.truncated = true;
                return;
            }
            let is_last = idx + 1 == total;
            let name_cow = String::from_utf8_lossy(item.name_bytes());
            self.out.push_str(prefix);
            self.out.push_str(if is_last { "└── " } else { "├── " });
            self.out.push_str(&name_cow);
            if item.is_dir() {
                self.out.push('/');
                self.dirs += 1;
            } else {
                if self.show_sizes {
                    self.out.push_str("  (");
                    self.out.push_str(&crate::format_bytes(item.size()));
                    self.out.push(')');
                }
                self.files += 1;
            }
            self.out.push('\n');
            if item.is_dir() && depth < self.max_depth {
                let (saved_prefix, saved_path) = (prefix.len(), parent_path.len());
                prefix.push_str(if is_last { "    " } else { "│   " });
                if parent_path != "/" {
                    parent_path.push('/');
                }
                parent_path.push_str(&name_cow);
                let next_pid = match item {
                    TreeChild::Base(cid, _, _, _) => Some(cid),
                    TreeChild::Live(le) => le.base_dir_id(),
                    TreeChild::VirtualDir(_) => None,
                };
                self.walk(next_pid, parent_path, prefix, depth + 1);
                parent_path.truncate(saved_path);
                prefix.truncate(saved_prefix);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tree_with_delta(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    root_dir: &str,
    max_depth: usize,
    include_hidden: bool,
    skip_ignored: bool,
    dirs_only: bool,
    show_sizes: bool,
    max_entries: usize,
) -> Result<(String, usize, usize, bool), String> {
    let norm = MmapIndex::normalize_dir_path(root_dir)
        .ok_or_else(|| format!("directory not in index: {root_dir}"))?;

    // Resolve base dir (rejecting truly deleted subtrees) OR fall back to a live-created dir / virtual root parent!
    let base_dir_id = base
        .resolve_dir_id_bytes(norm.as_bytes())
        .filter(|&id| !delta.is_subtree_deleted(id));
    let live_dir_exists = delta
        .path_to_added
        .get(norm.as_str())
        .and_then(|&idx| delta.added.get(idx as usize))
        .is_some_and(|le| le.alive && le.is_dir);
    let has_child_root = base.roots.iter().any(|r| {
        !delta.is_subtree_deleted(r.entry_id) && crate::paths::str_is_strictly_under(&r.path, &norm)
    });
    if base_dir_id.is_none() && !live_dir_exists && !has_child_root {
        return Err(format!("directory not in index: {root_dir}"));
    }

    let mut out = String::with_capacity(4096);
    let root_path = if let Some(id) = base_dir_id {
        let mut s = String::new();
        base.reconstruct_path(id, &mut s);
        s
    } else {
        norm
    };
    out.push_str(&root_path);
    out.push('\n');

    let mut path_buf = if root_path == "/" {
        "/".to_string()
    } else {
        root_path.trim_end_matches('/').to_string()
    };
    let mut prefix_buf = String::with_capacity(64);
    let mut ctx = TreeCtx {
        base,
        delta,
        max_depth,
        include_hidden,
        skip_ignored,
        dirs_only,
        show_sizes,
        max_entries,
        dirs: 0,
        files: 0,
        truncated: false,
        out,
    };
    ctx.walk(base_dir_id, &mut path_buf, &mut prefix_buf, 1);
    Ok((ctx.out, ctx.dirs, ctx.files, ctx.truncated))
}
