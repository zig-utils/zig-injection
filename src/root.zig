//! Allocation-free SQL injection and XSS detection for Zig.
//!
//! The public API is intentionally small while the upstream libinjection 4
//! differential corpus is being established. Compatibility claims are only
//! made for behavior covered by executable differential tests.

pub const version = "0.0.0-dev";
pub const sql = @import("sql.zig");
pub const sqli = @import("sqli.zig");

test {
    _ = version;
    _ = sql;
    _ = sqli;
}
