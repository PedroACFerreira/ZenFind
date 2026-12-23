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
    let base_dir_id = match base.resolve_dir_id(&norm) {
        Some(id) if !delta.is_subtree_deleted(id) => Some(id),
        _ => None,
    };
    let live_dir_exists = delta
        .path_to_added
        .get(norm.as_str())
        .and_then(|&idx| delta.added.get(idx as usize))
        .is_some_and(|le| le.alive && le.is_dir);
    let has_child_root = base.roots.iter().any(|r| {
        !delta.is_subtree_deleted(r.entry_id)
            && if norm == "/" {
                r.path != "/"
            } else {
                r.path
                    .strip_prefix(&norm)
                    .is_some_and(|rest| rest.starts_with('/'))
            }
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

    let mut dirs = 0usize;
    let mut files = 0usize;
    let mut truncated = false;

    enum TreeChild<'a> {
        Base(u32, &'a [u8], bool, u64),
        Live(&'a LiveEntry),
    }

    impl<'a> TreeChild<'a> {
        fn is_dir(&self) -> bool {
            match self {
                Self::Base(_, _, d, _) => *d,
                Self::Live(le) => le.is_dir,
            }
        }
        fn name_bytes(&self) -> &[u8] {
            match self {
                Self::Base(_, nb, _, _) => nb,
                Self::Live(le) => le.name().as_bytes(),
            }
        }
        fn size(&self) -> u64 {
            match self {
                Self::Base(_, _, _, s) => *s,
                Self::Live(le) => le.size,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk<'a>(
        base: &'a MmapIndex,
        delta: &'a DeltaOverlay,
        parent_id: Option<u32>,
        parent_path: &mut String,
        prefix: &mut String,
        depth: usize,
        max_depth: usize,
        include_hidden: bool,
        skip_ignored: bool,
        dirs_only: bool,
        show_sizes: bool,
        max_entries: usize,
        dirs: &mut usize,
        files: &mut usize,
        truncated: &mut bool,
        out: &mut String,
    ) {
        if depth > max_depth || *truncated {
            return;
        }
        let entries = base.entries();
        let n = entries.len() as u32;
        let mut children: Vec<TreeChild<'a>> = Vec::new();
        let mut seen_live_names: FxHashSet<&[u8]> = FxHashSet::default();

        if delta.alive_count > 0 {
            for le in delta.live_children(parent_path) {
                let nb = le.name().as_bytes();
                let keep = (include_hidden || !le.is_hidden)
                    && (!dirs_only || le.is_dir)
                    && (!skip_ignored || !le.is_dir || !is_ignored_dir_name(nb));
                if keep {
                    seen_live_names.insert(nb);
                    children.push(TreeChild::Live(le));
                }
            }
        }

        if let Some(pid) = parent_id {
            let end = base.subtree_end_of(pid).min(n);
            // When `dirs_only` is active, jump past the contiguous file run in O(1)!
            let mut child = if dirs_only {
                base.first_subdir_child(pid, end)
            } else {
                pid + 1
            };
            while child < end {
                let rec = &entries[child as usize];
                let name = base.name_bytes(child);
                let deleted = if rec.is_dir() {
                    delta.is_subtree_deleted(child)
                } else {
                    delta.is_base_deleted(child)
                };
                let keep = !deleted
                    && !seen_live_names.contains(name)
                    && (include_hidden || !rec.is_hidden())
                    && (!dirs_only || rec.is_dir())
                    && (!skip_ignored || !rec.is_dir() || !is_ignored_dir_name(name));
                if keep {
                    let sz = if show_sizes && !rec.is_dir() {
                        base.size_of(child)
                    } else {
                        0
                    };
                    children.push(TreeChild::Base(child, name, rec.is_dir(), sz));
                }
                let next = base.subtree_end_of(child).min(n);
                if next <= child {
                    break;
                }
                child = next;
            }
        }

        // Also show separately indexed mount roots directly under `parent_path` (e.g. `zf tree /` shows `/home/`).
        let mut added_mount = false;
        for r in &base.roots {
            if r.path == "/"
                || r.path == parent_path.as_str()
                || delta.is_subtree_deleted(r.entry_id)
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
            if let Some(rel) = rel_opt
                && !rel.is_empty()
                && !rel.contains('/')
            {
                let nb = rel.as_bytes();
                let is_hid = nb.starts_with(b".") && nb.len() > 1;
                if !seen_live_names.contains(nb)
                    && (include_hidden || !is_hid)
                    && (!skip_ignored || !is_ignored_dir_name(nb))
                {
                    seen_live_names.insert(nb);
                    children.push(TreeChild::Base(r.entry_id, nb, true, 0));
                    added_mount = true;
                }
            }
        }

        // Base entries are stored direct-files-first then direct-subdirs; flip/sort so dirs precede files.
        if !seen_live_names.is_empty() || added_mount || !dirs_only {
            children.sort_unstable_by(|a, b| {
                b.is_dir()
                    .cmp(&a.is_dir())
                    .then_with(|| cmp_sibling(a.name_bytes(), b.name_bytes()))
            });
        }

        let total = children.len();
        for (idx, item) in children.into_iter().enumerate() {
            if *dirs + *files >= max_entries {
                *truncated = true;
                return;
            }
            let is_last = idx + 1 == total;
            let branch_str = if is_last { "└── " } else { "├── " };
            let name_cow = String::from_utf8_lossy(item.name_bytes());
            out.push_str(prefix);
            out.push_str(branch_str);
            out.push_str(&name_cow);
            if item.is_dir() {
                out.push('/');
                *dirs += 1;
            } else {
                if show_sizes {
                    out.push_str("  (");
                    out.push_str(&crate::format_bytes(item.size()));
                    out.push(')');
                }
                *files += 1;
            }
            out.push('\n');
            if item.is_dir() && depth < max_depth {
                let saved_prefix = prefix.len();
                prefix.push_str(if is_last { "    " } else { "│   " });
                let saved_path = parent_path.len();
                if parent_path != "/" {
                    parent_path.push('/');
                }
                parent_path.push_str(&name_cow);
                let next_pid = match item {
                    TreeChild::Base(cid, _, _, _) => Some(cid),
                    TreeChild::Live(le) => le.base_dir_id(),
                };
                walk(
                    base,
                    delta,
                    next_pid,
                    parent_path,
                    prefix,
                    depth + 1,
                    max_depth,
                    include_hidden,
                    skip_ignored,
                    dirs_only,
                    show_sizes,
                    max_entries,
                    dirs,
                    files,
                    truncated,
                    out,
                );
                parent_path.truncate(saved_path);
                prefix.truncate(saved_prefix);
            }
        }
    }

    let mut path_buf = if root_path == "/" {
        "/".to_string()
    } else {
        root_path.trim_end_matches('/').to_string()
    };
    let mut prefix_buf = String::with_capacity(64);
    walk(
        base,
        delta,
        base_dir_id,
        &mut path_buf,
        &mut prefix_buf,
        1,
        max_depth,
        include_hidden,
        skip_ignored,
        dirs_only,
        show_sizes,
        max_entries,
        &mut dirs,
        &mut files,
        &mut truncated,
        &mut out,
    );
    Ok((out, dirs, files, truncated))
}
