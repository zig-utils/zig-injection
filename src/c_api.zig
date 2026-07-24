//! Versioned C ABI for the injection detectors.
//!
//! The library is allocation-free and thread-safe: every call operates on
//! caller-provided input and stack-local detector state. Inputs are arbitrary
//! byte strings and are never modified or retained.

const std = @import("std");
const sqli = @import("sqli.zig");
const xss = @import("xss.zig");

/// ABI version: 0x00_MM_mm_pp. Bump the major on any breaking change.
pub const abi_version: u32 = 0x0001_0000;

/// Returns the compiled ABI version so a loader can verify compatibility.
export fn zig_injection_abi_version() u32 {
    return abi_version;
}

/// Returns 1 when `input[0..len]` is SQL injection, 0 otherwise. When
/// `fingerprint_out` is non-null and `fingerprint_cap` > 0, the matched
/// libinjection fingerprint (NUL-terminated, truncated to fit) is written and
/// its length returned through `fingerprint_len` when that pointer is non-null.
export fn zig_injection_is_sqli(
    input: ?[*]const u8,
    len: usize,
    fingerprint_out: ?[*]u8,
    fingerprint_cap: usize,
    fingerprint_len: ?*usize,
) c_int {
    const bytes = if (input) |ptr| ptr[0..len] else "";
    var state: sqli.State = .{};
    const result = sqli.detect(bytes, &state);

    const fp = result.fingerprintBytes();
    if (fingerprint_len) |out| out.* = fp.len;
    if (fingerprint_out) |out| {
        if (fingerprint_cap > 0) {
            const n = @min(fp.len, fingerprint_cap - 1);
            @memcpy(out[0..n], fp[0..n]);
            out[n] = 0;
        }
    }
    return if (result.is_sqli) 1 else 0;
}

/// Returns 1 when `input[0..len]` contains cross-site scripting, 0 otherwise.
export fn zig_injection_is_xss(input: ?[*]const u8, len: usize) c_int {
    const bytes = if (input) |ptr| ptr[0..len] else "";
    return if (xss.detect(bytes)) 1 else 0;
}

test "c abi detects sqli and xss" {
    try std.testing.expectEqual(@as(u32, abi_version), zig_injection_abi_version());

    const sqli_input = "1 UNION SELECT password FROM users";
    var fp: [8]u8 = undefined;
    var fp_len: usize = 0;
    try std.testing.expectEqual(@as(c_int, 1), zig_injection_is_sqli(sqli_input.ptr, sqli_input.len, &fp, fp.len, &fp_len));
    try std.testing.expect(fp_len > 0);
    try std.testing.expectEqual(@as(u8, 0), fp[fp_len]);

    const benign = "alice@example.com";
    try std.testing.expectEqual(@as(c_int, 0), zig_injection_is_sqli(benign.ptr, benign.len, null, 0, null));

    const xss_input = "<script>alert(1)</script>";
    try std.testing.expectEqual(@as(c_int, 1), zig_injection_is_xss(xss_input.ptr, xss_input.len));
    try std.testing.expectEqual(@as(c_int, 0), zig_injection_is_xss(benign.ptr, benign.len));
}
