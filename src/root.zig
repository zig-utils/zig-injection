//! Allocation-free SQL injection and XSS detection for Zig.
//!
//! `sqli` provides bounded, deterministic SQL injection detection; `xss` is a
//! faithful port of the libinjection HTML5 XSS detector. Both read no memory
//! beyond their input and never allocate.

pub const version = "0.0.0-dev";
pub const sql = @import("sql.zig");
pub const sqli = @import("sqli.zig");
pub const xss = @import("xss.zig");

test {
    _ = version;
    _ = sql;
    _ = sqli;
    _ = xss;
}
