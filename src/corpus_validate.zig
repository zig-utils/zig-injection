const std = @import("std");
const sqli = @import("sqli.zig");
const corpus = @import("sqli_corpus.zig");

test "libinjection sqli detection corpus" {
    var failures: usize = 0;
    for (corpus.sqli_cases) |case| {
        var state: sqli.State = .{};
        const result = sqli.detect(case.input, &state);
        const actual = if (result.is_sqli) result.fingerprintBytes() else "";
        if (!std.mem.eql(u8, actual, case.fingerprint)) {
            failures += 1;
            std.debug.print("SQLI MISMATCH: input=[{s}] expected=[{s}] got=[{s}]\n", .{ case.input, case.fingerprint, actual });
        }
    }
    if (failures != 0) std.debug.print("sqli corpus failures={d}/{d}\n", .{ failures, corpus.sqli_cases.len });
    try std.testing.expectEqual(@as(usize, 0), failures);
}

test "libinjection folding corpus" {
    const folding = @import("folding_corpus.zig");
    var failures: usize = 0;
    var out: [4096]u8 = undefined;
    for (folding.folding_cases) |case| {
        var state: sqli.State = .{};
        // The libinjection driver TrimSpace's the whole output before comparing.
        const actual = std.mem.trim(u8, sqli.formatFolding(case.input, &state, &out), " \t\r\n");
        if (!std.mem.eql(u8, actual, case.folded)) {
            failures += 1;
            if (failures <= 12) std.debug.print("FOLD MISMATCH: input=[{s}]\n exp=[{s}]\n got=[{s}]\n", .{ case.input, case.folded, actual });
        }
    }
    if (failures != 0) std.debug.print("folding failures={d}/{d}\n", .{ failures, folding.folding_cases.len });
    try std.testing.expectEqual(@as(usize, 0), failures);
}
