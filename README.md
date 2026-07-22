# zig-injection

`zig-injection` is a native Zig SQL injection and XSS detector targeting
behavioral compatibility with libinjection 4. It is designed for bounded,
allocation-free request inspection and exposes both idiomatic Zig and stable C
interfaces.

The project is under active development. Compatibility is measured against a
pinned upstream corpus; it is not inferred from API similarity.

## Requirements

- Zig 0.17-dev, resolved through [Pantry](https://github.com/oven-sh/pantry)
- No Git submodules

```sh
pantry install
zig build test
```

## Roadmap

Implementation and compatibility work is tracked by the
[INJECT roadmap](https://github.com/zig-utils/zig-injection/issues/1).

## License

MIT. Upstream test fixtures retain their original notices and licenses.

