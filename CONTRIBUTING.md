# Contributing to ZenFind (`zf` / `zfd`)

Thank you for your interest in contributing to ZenFind.

## Core Invariants

1. **Zero Silent False Negatives:** Every index acceleration (trigrams, extension postings, regex required-literal extraction, slash-path interval pruning, zone maps, and DFS subtree skipping) must be mathematically sound — never silently dropping matches compared to a full walk.
2. **Low RAM & Measured Wins Only:** Changes to indexing, search, or daemon memory should include paired before/after timings and peak RSS (`hyperfine` and `/proc/<pid>/status` `RssAnon`/`RssFile`), plus a regression test in `crates/zenfind-core`.
3. **Fail-Closed Security Boundaries:** Socket permissions, `SO_PEERCRED` peer checks, `--system` daemon isolation, `O_NOFOLLOW` index writes, and `ZFNIDX03` mmap header/bounds validation must never be weakened.

## Local Pre-PR Checklist

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --no-deps --workspace
cargo build --release --workspace
```

## Use of AI Tools

Using AI coding assistants to explore, implement, and test changes is welcome, as long as a human stays accountable for the result (see [AI_POLICY.md](AI_POLICY.md)):

1. **You own what you submit.** You are responsible for every line of code, test, and benchmark in your pull request. Never submit code you have not run or numbers you have not measured.
2. **Write in your own words.** Issues, pull request descriptions, and review replies should be written and understood by you.
3. **Back claims with something reproducible.** Bug fixes need a regression test, and performance claims need reproducible `hyperfine` or `zf --bench` numbers.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in ZenFind shall be dual-licensed under the [MIT License](LICENSE-MIT) and the [Apache License, Version 2.0](LICENSE-APACHE), without additional terms or conditions.
