//! Allocation-free SQL injection and XSS detection for Zig.
//!
//! Both `sqli` and `xss` are faithful ports of the libinjection detectors: they
//! read no memory beyond their input and never allocate.

pub const version = "0.0.0-dev";
pub const sqli = @import("sqli.zig");
pub const xss = @import("xss.zig");

test {
    _ = version;
    _ = sqli;
    _ = xss;
    _ = @import("corpus_validate.zig");
}
