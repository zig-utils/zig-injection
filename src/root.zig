//! Allocation-free SQL injection and XSS detection for Zig.
//!
//! The public API is intentionally small while the upstream libinjection 4
//! differential corpus is being established. Compatibility claims are only
//! made for behavior covered by executable differential tests.

pub const version = "0.0.0-dev";

test {
    _ = version;
}
