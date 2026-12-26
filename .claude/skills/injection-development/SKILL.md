---
name: injection-development
description: Develop or integrate zig-injection — allocation-free pure-Zig SQLi and XSS detector behaviorally compatible with libinjection 4, with a stable C ABI (include/zig_injection.h). Use when editing src/sqli.zig, src/xss.zig, src/sqli_data.zig, src/xss_data.zig, src/c_api.zig, or validating folding/SQLi corpora for zig-waf.
---

# zig-injection development

`zig-injection` (exported module `injection`, Zig `0.17.0-dev.1441+d5181a9c9` in
`build.zig.zon`) is an allocation-free SQL injection and XSS detector targeting
behavioral compatibility with `libinjection 4`, consumed by `zig-waf` via the
Pantry registry.

## 1. Source map

- Public API & C ABI: [`src/root.zig`](../../../src/root.zig), [`src/c_api.zig`](../../../src/c_api.zig), [`include/zig_injection.h`](../../../include/zig_injection.h)
- SQLi tokenizer & folding engine: [`src/sqli.zig`](../../../src/sqli.zig), [`src/sqli_data.zig`](../../../src/sqli_data.zig)
- XSS detector: [`src/xss.zig`](../../../src/xss.zig), [`src/xss_data.zig`](../../../src/xss_data.zig)
- Corpus validators: [`src/corpus_validate.zig`](../../../src/corpus_validate.zig), [`src/folding_corpus.zig`](../../../src/folding_corpus.zig), [`src/sqli_corpus.zig`](../../../src/sqli_corpus.zig)

## 2. Invariants

1. **Zero heap allocation on the hot path:** Inspection runs strictly on
   caller-supplied buffers and fixed stack state — never introduce dynamic
   allocations into `sqli` or `xss` detection paths.
2. **libinjection 4 behavioral parity:** Every change to tokenization, folding,
   or fingerprint lookup must pass the full SQLi/folding validation corpora.
   Preserve `THIRD_PARTY_NOTICES.md` attribution.
3. **Stable C ABI:** Keep `src/c_api.zig` and `include/zig_injection.h`
   synchronized; downstream C callers and `zig-waf` depend on exact signatures.

## 3. Commands

```bash
zig build check
zig build test --summary all
zig build test -Doptimize=ReleaseSafe
```

## 4. Commit conventions

- Push small conventional commits directly to `origin/main` as the human author,
  with no `Co-Authored-By` trailers.
