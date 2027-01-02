//! Unit tests for `zf-shim` target resolution, `walked_under` binary search, symbolic `-perm`, `find -H`, and `fd -I`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use crate::fd_engine::{FdMode, TYPE_DIR, TYPE_FILE, TYPE_SYMLINK, parse_fd_flags};
use crate::fd_rules::{FdIgnoreOpts, FdRules};
use zenfind_core::paths::canonicalize;

use super::fd::{ignore_file_has_active_rules, parse_fd_args, should_prune_hidden_dirs};
use super::find::{
    FindExpr, PermOp, StatPred, is_alike_in_bsd_find, parse_find_args, parse_newermt_ns,
    parse_perm_spec, parse_printf_fmt, value_inside,
};
use super::is_self_binary;
use super::listing::{
    ALL_TYPES, is_in_sorted_slash_dirs, resolve_target, type_mask_query, walk_workers_wanted,
    walked_under,
};
use super::plocate::{parse_plocate_args, posix_to_rust_regex};

fn os_words(s: &str) -> Vec<OsString> {
    s.split_whitespace().map(OsString::from).collect()
}

#[test]
fn walking_adds_threads_only_for_folders_nobody_is_free_to_read() {
    for (queued, idle, workers, want) in [
        (0, 1, 1, 0),
        (1, 1, 1, 0),
        (2, 1, 1, 1),
        (5, 1, 1, 4),
        (500, 1, 1, 7),
        (500, 0, 6, 2),
        (500, 3, 8, 0),
        (3, 4, 5, 0),
    ] {
        let got = walk_workers_wanted(queued, idle, workers);
        assert_eq!(got, want, "{queued} {idle} {workers}");
    }
}

#[test]
fn folders_resolve_to_the_paths_the_index_has_and_find_h_follows_root_symlinks() {
    let dir = zenfind_core::TestScratchDir::new("zf-shim", "target");
    fs::create_dir_all(dir.join("top/sub")).unwrap();
    fs::write(dir.join("top/file.txt"), b"x").unwrap();
    let top = canonicalize(&dir.join("top")).unwrap();
    let canon = |raw: &str| resolve_target(raw, &top, false).map(|t| t.canon);
    let want = top.to_str().unwrap().to_string();
    assert!(!want.contains('\\'), "{want}");
    let sub = format!("{want}/sub");
    for raw in ["sub", "./sub", "sub/", "sub/../sub", &sub] {
        assert_eq!(canon(raw).as_ref(), Ok(&sub), "{raw}");
    }
    for raw in [".", "./", "sub/..", &want] {
        assert_eq!(canon(raw).as_ref(), Ok(&want), "{raw}");
    }
    assert_eq!(canon("none"), Err("missing_root"));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("sub", top.join("sym_sub")).unwrap();
        std::os::unix::fs::symlink("file.txt", top.join("sym_file")).unwrap();
        std::os::unix::fs::symlink("missing", top.join("sym_broken")).unwrap();
        // Default `-P` (`follow_root = false`) rejects symlinked directory roots:
        assert_eq!(
            resolve_target("sym_sub", &top, false).err(),
            Some("non_dir_root")
        );
        assert_eq!(
            resolve_target("sym_sub/", &top, false).err(),
            Some("symlink_in_root")
        );
        // `-H` (`follow_root = true`) resolves symlink-to-dir while keeping `raw` prefix:
        let followed = resolve_target("sym_sub", &top, true).unwrap();
        assert_eq!(followed.canon, sub);
        assert_eq!(followed.raw, "sym_sub");
        assert_eq!(followed.prefix, b"sym_sub/");
        // `-H` still delegates symlink-to-file and broken symlinks:
        assert_eq!(
            resolve_target("sym_file", &top, true).err(),
            Some("non_dir_root")
        );
        assert_eq!(
            resolve_target("sym_broken", &top, true).err(),
            Some("missing_root")
        );
    }
    #[cfg(windows)]
    for raw in [sub.replace('/', "\\"), sub.to_ascii_uppercase()] {
        // Wine leaves the case as typed.
        assert!(canon(&raw).unwrap().eq_ignore_ascii_case(&sub), "{raw}");
    }
}

#[test]
fn symbolic_and_slash_zero_perm_specs_match_posix_and_gnu_find() {
    for z in ["/0", "/00", "/000", "/0000", "/u-rwx", "/a="] {
        let (expr, warn) = parse_perm_spec(z).expect(z);
        assert!(matches!(expr, FindExpr::True), "{z}");
        assert!(warn, "{z}");
    }
    let masks_of = |spec: &str| match parse_perm_spec(spec) {
        Some((
            FindExpr::Stat(StatPred::Perm {
                op,
                mask_file,
                mask_dir,
            }),
            warn,
        )) => {
            assert!(!warn, "{spec}");
            (op, mask_file, mask_dir)
        }
        other => panic!("unexpected parse for {spec}: {other:?}"),
    };
    let mask_of = |spec: &str| {
        let (op, mf, md) = masks_of(spec);
        assert_eq!(mf, md, "{spec}");
        (op, mf)
    };
    assert_eq!(mask_of("0755"), (PermOp::Exact, 0o755));
    assert_eq!(mask_of("-0644"), (PermOp::All, 0o644));
    assert_eq!(mask_of("/0111"), (PermOp::Any, 0o111));
    assert_eq!(mask_of("-0"), (PermOp::All, 0));
    assert_eq!(mask_of("u=rwx,go=rx"), (PermOp::Exact, 0o755));
    assert_eq!(mask_of("a=rx,u+w"), (PermOp::Exact, 0o755));
    assert_eq!(mask_of("a=rwx,go-w"), (PermOp::Exact, 0o755));
    assert_eq!(mask_of("-a+r"), (PermOp::All, 0o444));
    assert_eq!(mask_of("/u+x,g+x"), (PermOp::Any, 0o110));
    assert_eq!(mask_of("/+x"), (PermOp::Any, 0o111));
    assert_eq!(mask_of("-+x"), (PermOp::All, 0o111));
    assert_eq!(mask_of("+x"), (PermOp::Exact, 0o111));
    assert_eq!(mask_of("=rw"), (PermOp::Exact, 0o666));
    assert_eq!(mask_of("u=rw,+x"), (PermOp::Exact, 0o711));
    assert_eq!(mask_of("u+s,g+s,o+t"), (PermOp::Exact, 0o7000));
    assert_eq!(mask_of("a+rwxst,u=r"), (PermOp::Exact, 0o3477));
    assert_eq!(mask_of("a+rwxst,o=r"), (PermOp::Exact, 0o6774));
    assert_eq!(masks_of("u+X"), (PermOp::Exact, 0, 0o100));
    assert_eq!(masks_of("-a+rX"), (PermOp::All, 0o444, 0o555));
    assert_eq!(masks_of("/u+X"), (PermOp::Any, 0, 0o100));
    assert_eq!(mask_of("-u=x,go+X"), (PermOp::All, 0o111));
    assert_eq!(mask_of("u=rw,g=u"), (PermOp::Exact, 0o660));
    assert_eq!(mask_of("-u=r,g=u,o=g"), (PermOp::All, 0o444));
    // Legacy `+0111` and malformed clauses delegate cleanly:
    for bad in [
        "", "-", "/", "+0111", "u=gu", "u", "u+x,", ",u+x", "-x", "0888", "077777",
    ] {
        assert!(parse_perm_spec(bad).is_none(), "expected None for {bad:?}");
    }
    #[cfg(target_os = "linux")]
    assert!(super::find::read_proc_self_umask().is_some());
}

#[test]
fn walked_under_slices_sorted_entries_in_log_n_and_fd_no_ignore_prunes_hidden_dirs() {
    let mut walked = vec![
        (b"/ws/alpha-extra/z.rs".to_vec(), TYPE_FILE),
        (b"/ws/alpha".to_vec(), TYPE_DIR),
        (b"/ws/alpha/a.rs".to_vec(), TYPE_FILE),
        (b"/ws/alpha/sub/b.rs".to_vec(), TYPE_FILE),
        (b"/ws/beta/c.rs".to_vec(), TYPE_FILE),
    ];
    walked.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let alpha: Vec<_> = walked_under(&walked, b"/ws/alpha/")
        .map(|(r, k)| (std::str::from_utf8(r).unwrap(), k))
        .collect();
    assert_eq!(alpha, [("a.rs", TYPE_FILE), ("sub/b.rs", TYPE_FILE)]);
    assert_eq!(walked_under(&walked, b"/ws/missing/").count(), 0);

    let dir = zenfind_core::TestScratchDir::new("zf-shim", "fd-no-ignore");
    fs::create_dir_all(dir.join("repo/.git/objects")).unwrap();
    let cwd = canonicalize(&dir.join("repo")).unwrap();
    let rules_no_ign = [FdRules::new(
        cwd.to_str().unwrap(),
        &cwd,
        &[],
        FdIgnoreOpts::standard(false, false),
    )
    .unwrap()];
    let mut raw_i = os_words("-I .");
    raw_i.push(OsString::from(cwd.to_str().unwrap()));
    let plan_i = parse_fd_args(&raw_i, 0).unwrap();
    assert!(
        should_prune_hidden_dirs(&plan_i, &rules_no_ign),
        "`fd -I` without `-H` must still prune hidden directories"
    );
    let mut raw_ih = os_words("-IH .");
    raw_ih.push(OsString::from(cwd.to_str().unwrap()));
    let plan_ih = parse_fd_args(&raw_ih, 0).unwrap();
    let rules_ih = [FdRules::new(
        cwd.to_str().unwrap(),
        &cwd,
        &[],
        FdIgnoreOpts::standard(false, true),
    )
    .unwrap()];
    assert!(!should_prune_hidden_dirs(&plan_ih, &rules_ih));
}

#[test]
fn only_what_bsd_find_does_alike_is_answered_for_it() {
    for (args, alike) in [
        (". -name *.rs -type f", true),
        ("src tests ( -iname a -o -not -path */b/* ) -print0", true),
        (". -maxdepth 2 -name target -prune -o -newer x -print", true),
        ("-name *.rs", false),
        ("src/ -name *.rs", false),
        (". -size +1M", false),
        (". -mtime -1", false),
        (". -type f,d", false),
        (". -name", false),
        ("-L . -name x", false),
        ("-P . -name x", true),
        ("a//b -name x", false),
    ] {
        assert_eq!(is_alike_in_bsd_find(&os_words(args)), alike, "{args}");
    }
}

#[test]
fn find_parser_supports_boolean_ast_and_rejects_side_effect_actions() {
    let ok = parse_find_args(
        &os_words(
            "-H . -maxdepth 4 ( -name *.rs -o -name *.toml ) ! -type d -not -path */target/*",
        ),
        0,
    )
    .unwrap();
    assert_eq!(ok.max_depth, Some(4));
    assert_eq!(ok.type_mask, ALL_TYPES & !TYPE_DIR);
    assert_eq!(type_mask_query(ok.type_mask), "!folder: ");
    assert_eq!(
        type_mask_query(TYPE_FILE | TYPE_DIR),
        "<regular: | folder:> "
    );
    let inside = |name: &str| value_inside(&ok.expr, format!("/{name}/").as_bytes(), true);
    assert_eq!((inside("target"), inside("vendor")), (Some(false), None));

    let md0 = parse_find_args(&os_words(". -maxdepth 0 -type d"), 0).unwrap();
    assert_eq!(md0.max_depth, Some(0));

    if let Ok(meta) = fs::metadata("/usr/bin/find") {
        assert!(!is_self_binary(Path::new("/usr/bin/find"), &meta));
    }
    if let Ok(exe) = env::current_exe()
        && let Ok(meta) = fs::metadata(&exe)
    {
        assert!(is_self_binary(&exe, &meta));
    }

    assert_eq!(
        parse_find_args(&os_words(". -name *.tmp -delete"), 0).err(),
        Some("exec_flag")
    );
    assert_eq!(
        parse_find_args(&os_words(". -name *.rs -ls"), 0).err(),
        Some("unsupported_predicate:-ls")
    );
    assert_eq!(
        parse_find_args(&os_words(". -bogus_user_secret_123"), 0).err(),
        Some("unsupported_predicate:other")
    );
    let multi_or = parse_find_args(&os_words(". -name a -o -name b -print0"), 0).unwrap();
    assert!(multi_or.print0());
    assert_eq!(
        parse_find_args(&os_words(". -name a -print -o -name b -print0"), 0).err(),
        Some("mid_action")
    );
    assert_eq!(
        parse_newermt_ns("2023-11-14T22:13:20Z", 0),
        Some(1_700_000_000_000_000_000)
    );
    assert_eq!(
        parse_newermt_ns("2023-11-14T17:13:20-05:00", 0),
        Some(1_700_000_000_000_000_000)
    );
    assert_eq!(
        parse_newermt_ns("now", 1_700_000_000_123_456_789),
        Some(1_700_000_000_123_456_789)
    );
    assert_eq!(
        parse_newermt_ns("2 hours ago", 1_700_007_200_000_000_000),
        Some(1_700_000_000_000_000_000)
    );
    assert_eq!(
        parse_find_args(&os_words(". -type f,f"), 0).err(),
        Some("duplicate_type")
    );
    let lname_plan = parse_find_args(&os_words(". -lname foo*"), 0).unwrap();
    assert_eq!(lname_plan.type_mask, TYPE_SYMLINK);
    assert!(lname_plan.expr.expr_always_needs_stat(lname_plan.type_mask));
    let empty_plan = parse_find_args(&os_words(". -empty"), 0).unwrap();
    assert_eq!(empty_plan.type_mask, TYPE_FILE | TYPE_DIR);
    assert!(empty_plan.expr.expr_always_needs_stat(empty_plan.type_mask));
    let size_plan = parse_find_args(&os_words(". -type f -size +0"), 0).unwrap();
    assert!(size_plan.expr.expr_always_needs_stat(size_plan.type_mask));
    let named_size = parse_find_args(&os_words(". -name *.rs -size +0"), 0).unwrap();
    assert!(!named_size.expr.expr_always_needs_stat(named_size.type_mask));
    let noleaf_ok =
        parse_find_args(&os_words(". -noleaf -nowarn -maxdepth 2 -name *.rs"), 0).unwrap();
    assert_eq!(noleaf_ok.max_depth, Some(2));
    assert_eq!(
        parse_fd_flags(&os_words("-X echo"), FdMode::StrictShim).err(),
        Some("unsupported_short:-X")
    );
    assert_eq!(
        parse_fd_flags(&os_words("-x echo"), FdMode::StrictShim).err(),
        Some("unsupported_short:-x")
    );
    assert_eq!(
        parse_fd_flags(&os_words("-l"), FdMode::StrictShim).err(),
        Some("unsupported_short:-l")
    );
    assert_eq!(
        parse_fd_flags(&os_words("--exec echo"), FdMode::StrictShim).err(),
        Some("unsupported_long:--exec")
    );
    assert_eq!(
        parse_fd_flags(&os_words("--list-details"), FdMode::StrictShim).err(),
        Some("unsupported_long:--list-details")
    );
    assert!(parse_fd_flags(
        &os_words("-S +10b -S -1MiB --changed-within 1d --changed-before @1900000000 --no-hidden --ignore --one-file-system -L --no-follow"),
        FdMode::StrictShim,
    ).is_ok());
    assert_eq!(
        parse_fd_flags(&os_words("--no-follow -L"), FdMode::StrictShim).err(),
        Some("unsupported_short:-L")
    );
    assert_eq!(
        parse_fd_flags(&os_words("-S 10"), FdMode::StrictShim).err(),
        Some("bad_size")
    );
    assert_eq!(
        parse_fd_flags(&os_words("--secret_user_flag_xyz"), FdMode::StrictShim).err(),
        Some("unsupported_long:other")
    );
    assert_eq!(
        parse_fd_flags(&os_words("-Z"), FdMode::StrictShim).err(),
        Some("unsupported_short:other")
    );
}

#[test]
fn plocate_parser_covers_common_agent_flags() {
    let p = parse_plocate_args(&os_words("-il 50 -b Cargo.toml")).unwrap();
    assert!(p.ignore_case && p.basename_only);
    assert_eq!(
        (p.limit, &p.patterns[..]),
        (Some(50), &["Cargo.toml".to_string()][..])
    );
    for pat in ["ws/[!a]foo", "ws/[^a]foo"] {
        assert_eq!(posix_to_rust_regex(pat, true).as_deref(), Some(pat));
    }
    assert!(posix_to_rust_regex("(?i)readme", false).is_none());
    assert!(posix_to_rust_regex("ab+?c", false).is_none());
    assert!(posix_to_rust_regex("ab{2}?c", false).is_none());
    for bre_chained in ["ab\\+\\?c", "ab*\\?c", "ab\\?\\?c", "ab\\{2\\}\\?c"] {
        assert!(
            posix_to_rust_regex(bre_chained, true).is_none(),
            "{bre_chained}"
        );
    }
    let twenty_globs: Vec<String> = (0..20).map(|i| format!("*.ext{i}")).collect();
    assert!(!super::any_of(&twenty_globs).is_empty());
    let too_many_globs: Vec<String> = (0..33).map(|i| format!("*.ext{i}")).collect();
    assert!(super::any_of(&too_many_globs).is_empty());

    let mut left_out = vec![b"/repo/foo-bar/".to_vec(), b"/repo/foo/".to_vec()];
    left_out.sort_unstable();
    for p in [
        "/repo/foo",
        "/repo/foo/child.rs",
        "/repo/foo-bar",
        "/repo/foo-bar/x",
    ] {
        assert!(is_in_sorted_slash_dirs(&left_out, p.as_bytes()));
    }
    for p in ["/repo/foo-baz", "/repo/fo"] {
        assert!(!is_in_sorted_slash_dirs(&left_out, p.as_bytes()));
    }

    let mut deep: Vec<OsString> = vec![OsString::from(".")];
    deep.extend((0..300).map(|_| OsString::from("(")));
    deep.push(OsString::from("-true"));
    deep.extend((0..300).map(|_| OsString::from(")")));
    assert!(parse_find_args(&deep, 0).is_err());

    let shallow = parse_find_args(&os_words(". -maxdepth 1 -type f"), 0).unwrap();
    assert_eq!(shallow.max_depth, Some(1));
    let pf_quit = parse_find_args(
        &os_words("./// -printf %T+|%A@|%C@|%k|%b|%u|%U|%g|%G|%M|%TY-%Tm-%TdT%TH:%TM:%TS|%TF|%TR|%TT|%08s|%.4m|%06d|%-12P|%l\\r\\n -quit"),
        0,
    )
    .unwrap();
    assert!(pf_quit.quit_first);
    assert!(parse_printf_fmt("%#8m").is_err());

    // Newly supported zero-handoff flags in find, fd, and plocate:
    let follow_plan = parse_find_args(&os_words("-L -O2 . -maxdepth 3 -name *.[0-9]"), 0).unwrap();
    assert!(follow_plan.follow_all_links);
    assert_eq!(
        parse_find_args(&os_words("--version"), 0).err(),
        Some("help_or_version")
    );
    assert!(
        parse_find_args(
            &os_words(
                ". -regextype posix-extended -regex .*/(src|tests)/.*\\.rs -nouser -o -nogroup"
            ),
            0,
        )
        .is_ok()
    );
    assert!(parse_find_args(&os_words(". -type f,l,p,s,b,c"), 0).is_ok());

    let fd_ext = parse_fd_flags(
        &os_words(
            "-t f -t e -t x --prune --and foo --strip-cwd-prefix=never --hyperlink=never -d 0 --no-ignore-parent --no-ignore-vcs --no-require-git",
        ),
        FdMode::StrictShim,
    )
    .unwrap();
    assert!(fd_ext.prune && fd_ext.want_empty && fd_ext.want_executable);
    assert!(!fd_ext.ignore_parent && !fd_ext.ignore_vcs && !fd_ext.require_git);
    assert_eq!(fd_ext.strip_cwd_prefix, Some(false));
    assert_eq!(fd_ext.max_depth, Some(0));

    let wave2_find = parse_find_args(
        &os_words(". -nowarn -depth -ignore_readdir_race -daystart -mtime 0 -perm -a+rX -quit"),
        1_700_000_000_000_000_000,
    )
    .unwrap();
    assert!(wave2_find.depth_first && wave2_find.quit_first);
    assert_eq!(
        parse_find_args(&os_words("-version"), 0).err(),
        Some("help_or_version")
    );
    assert_eq!(
        parse_find_args(&os_words(". -help"), 0).err(),
        Some("help_or_version")
    );

    let ploc_glob = parse_plocate_args(&os_words("-b my-file-[0-9].rs")).unwrap();
    assert_eq!(ploc_glob.patterns, vec!["my-file-[0-9].rs"]);
    assert!(posix_to_rust_regex("^[[:alpha:]_][[:alnum:]_]*\\.rs$", false).is_some());

    let ploc_r2 = parse_plocate_args(&os_words("-AN --all --literal -r [._-]toml$")).unwrap();
    assert!(ploc_r2.literal_names && ploc_r2.regex_mode == Some(true));
    assert_eq!(
        posix_to_rust_regex("[._-]toml$", true).as_deref(),
        Some("[._-]toml$")
    );
    assert_eq!(
        posix_to_rust_regex("[=+-]toml$", false).as_deref(),
        Some("[=+-]toml$")
    );
    assert_eq!(
        posix_to_rust_regex("[[.C.]]argo\\.toml", true).as_deref(),
        Some("[C]argo\\.toml")
    );
    assert_eq!(
        posix_to_rust_regex("foo^bar", true).as_deref(),
        Some("foo\\^bar")
    );
    assert_eq!(
        posix_to_rust_regex("foo$bar", true).as_deref(),
        Some("foo\\$bar")
    );
    assert_eq!(
        posix_to_rust_regex("*Cargo\\.toml", true).as_deref(),
        Some("\\*Cargo\\.toml")
    );
    assert!(posix_to_rust_regex("[[=a=]]", true).is_none());

    assert!(parse_printf_fmt("%H|%p|%f|%y|%Y\\n").is_ok());
    assert!(
        parse_find_args(
            &os_words(". ( -name *.rs -printf RS:%f\\n ) -o ( -name *.toml -printf TOML:%f\\n )"),
            0,
        )
        .is_ok()
    );

    // Relative and keyword `-newermt` formats (matching GNU find / gnulib parse-datetime):
    let ref_ns: i128 = 1_774_958_400_000_000_000; // 2026-03-31 12:00:00 UTC
    assert_eq!(parse_newermt_ns("today", ref_ns), Some(ref_ns));
    assert_eq!(
        parse_newermt_ns("-1 hour", ref_ns),
        Some(ref_ns - 3_600_000_000_000)
    );
    assert_eq!(
        parse_newermt_ns("+30 minutes", ref_ns),
        Some(ref_ns + 1_800_000_000_000)
    );
    assert_eq!(
        parse_newermt_ns("-1hour", ref_ns),
        Some(ref_ns - 3_600_000_000_000)
    );
    assert_eq!(
        parse_newermt_ns("last hour", ref_ns),
        Some(ref_ns - 3_600_000_000_000)
    );
    #[cfg(unix)]
    {
        assert!(parse_newermt_ns("yesterday", ref_ns).is_some());
        assert!(parse_newermt_ns("tomorrow", ref_ns).is_some());
        assert!(parse_newermt_ns("1 month ago", ref_ns).is_some());
        assert!(parse_newermt_ns("-1 year", ref_ns).is_some());
        assert_eq!(
            parse_newermt_ns("last week", ref_ns),
            parse_newermt_ns("-7 days", ref_ns)
        );
    }
    // Single-letter unit abbreviations (`-1h`, `2h ago`, `-1d`) are rejected by GNU find's
    // parse-datetime and must keep delegating so GNU find emits its diagnostic error:
    assert_eq!(parse_newermt_ns("-1h", ref_ns), None);
    assert_eq!(parse_newermt_ns("2h ago", ref_ns), None);
    assert_eq!(parse_newermt_ns("-1d", ref_ns), None);

    // Empty or comment-only global/ancestor ignore files do not disable fd acceleration:
    let tmp = env::temp_dir().join(format!("zf_test_ig_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let comment_only = tmp.join("ignore_comments");
    fs::write(
        &comment_only,
        "# Global ignore template\n   \n\r\n# another comment\n",
    )
    .unwrap();
    assert!(!ignore_file_has_active_rules(&comment_only));
    let active_rule = tmp.join("ignore_active");
    fs::write(&active_rule, "# Header\n*.bak\n").unwrap();
    assert!(ignore_file_has_active_rules(&active_rule));
    let _ = fs::remove_dir_all(&tmp);

    // Unbalanced `)(` in `find -regex` must NOT accidentally pair with `\A(?:...)\z`.
    assert!(parse_find_args(&os_words(". -regextype posix-extended -regex .*/)(foo"), 0,).is_err());
    assert!(
        parse_find_args(&os_words(". -regextype posix-basic -regex .*/\\)\\(foo"), 0,).is_err()
    );
    assert!(
        parse_find_args(
            &os_words(". -regextype posix-extended -regex .*/(foo|bar)\\.rs"),
            0,
        )
        .is_ok()
    );
    assert!(parse_find_args(&os_words(". -regextype awk -regex .*/a{2}"), 0).is_err());
}
