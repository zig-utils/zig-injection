//! Idiomatic allocation-free SQL injection detection API.
//!
//! The detector emits a libinjection-shaped five-token fingerprint while its
//! pinned differential corpus is developed. Fingerprints and decisions are
//! deterministic and bounded, but should not yet be treated as a claim of full
//! libinjection 4 compatibility.

const std = @import("std");
const sql = @import("sql.zig");

pub const fingerprint_capacity = 5;

pub const Reason = enum(u8) {
    none,
    union_select,
    boolean_tautology,
    stacked_statement,
    time_delay,
    token_limit,
};

pub const Result = struct {
    is_sqli: bool,
    fingerprint: [fingerprint_capacity]u8,
    fingerprint_len: u8,
    reason: Reason,
    confidence: u8,
    truncated: bool,

    pub fn fingerprintBytes(self: *const Result) []const u8 {
        return self.fingerprint[0..self.fingerprint_len];
    }
};

pub const State = struct {
    sql: sql.State = .{},

    pub fn reset(self: *State) void {
        self.sql.reset();
    }
};

const Class = enum(u8) {
    bare_word = 'n',
    number = '1',
    string = 's',
    variable = 'v',
    operator = 'o',
    logic = '&',
    keyword = 'k',
    union_keyword = 'U',
    function = 'f',
    comment = 'c',
    left_parenthesis = '(',
    right_parenthesis = ')',
    comma = ',',
    semicolon = ';',
    punctuation = 'p',
    invalid = 'x',
};

/// Inspect untrusted input using reusable caller-owned state.
///
/// The function performs no allocations and never reads beyond `input`. If the
/// lexical capacity is reached, `truncated` is set and policy can choose whether
/// to reject, retry with another detector, or record an inconclusive result.
pub fn detect(input: []const u8, state: *State) Result {
    sql.tokenize(input, &state.sql);
    var result = evaluate(input, &state.sql);

    // libinjection evaluates multiple quote contexts. Start with the security-
    // critical unmatched leading quote case while retaining original offsets.
    if (input.len > 1 and (input[0] == '\'' or input[0] == '"') and state.sql.has_unterminated) {
        var alternate: sql.State = .{};
        sql.tokenizeFrom(input, 1, &alternate);
        const alternate_result = evaluate(input, &alternate);
        if (alternate_result.confidence > result.confidence) {
            state.sql = alternate;
            result = alternate_result;
        }
    }
    return result;
}

fn evaluate(input: []const u8, state: *const sql.State) Result {
    var result: Result = .{
        .is_sqli = false,
        .fingerprint = @splat(0),
        .fingerprint_len = 0,
        .reason = .none,
        .confidence = 0,
        .truncated = state.truncated,
    };
    fingerprint(input, state, &result);

    if (state.truncated) {
        result.reason = .token_limit;
        result.confidence = 20;
    }
    if (containsUnionSelect(input, state)) return decision(result, .union_select, 98);
    if (containsBooleanTautology(input, state)) return decision(result, .boolean_tautology, 95);
    if (containsStackedStatement(input, state)) return decision(result, .stacked_statement, 96);
    if (containsTimeDelay(input, state)) return decision(result, .time_delay, 92);
    return result;
}

fn decision(result: Result, reason: Reason, confidence: u8) Result {
    var decided = result;
    decided.is_sqli = true;
    decided.reason = reason;
    decided.confidence = confidence;
    return decided;
}

fn fingerprint(input: []const u8, state: *const sql.State, result: *Result) void {
    var previous: ?Class = null;
    for (state.items(), 0..) |_, index| {
        const class = classify(input, state, index);
        if (foldsWith(previous, class)) continue;
        previous = class;
        if (result.fingerprint_len == fingerprint_capacity) break;
        result.fingerprint[result.fingerprint_len] = @backingInt(class);
        result.fingerprint_len += 1;
    }
}

fn foldsWith(previous: ?Class, current: Class) bool {
    const prior = previous orelse return false;
    return (prior == .comment and current == .comment) or
        (prior == .operator and current == .operator) or
        (prior == .semicolon and current == .semicolon);
}

fn classify(input: []const u8, state: *const sql.State, index: usize) Class {
    const token = state.items()[index];
    return switch (token.kind) {
        .number => .number,
        .string => .string,
        .quoted_identifier => .bare_word,
        .variable => .variable,
        .comment => .comment,
        .invalid => .invalid,
        .operator => if (isLogicWord(token.bytes(input))) .logic else .operator,
        .punctuation => classifyPunctuation(token.bytes(input)[0]),
        .bare_word => classifyWord(input, state, index),
    };
}

fn classifyPunctuation(byte: u8) Class {
    return switch (byte) {
        '(' => .left_parenthesis,
        ')' => .right_parenthesis,
        ',' => .comma,
        ';' => .semicolon,
        else => .punctuation,
    };
}

fn classifyWord(input: []const u8, state: *const sql.State, index: usize) Class {
    const word = state.items()[index].bytes(input);
    if (equal(word, "union")) return .union_keyword;
    if (isLogicWord(word)) return .logic;
    if (isKeyword(word)) return .keyword;
    if (isFunction(word) and nextSignificantIsLeftParen(input, state, index + 1)) return .function;
    return .bare_word;
}

fn containsUnionSelect(input: []const u8, state: *const sql.State) bool {
    var saw_union = false;
    var distance: u8 = 0;
    for (state.items()) |token| {
        if (token.kind == .comment) continue;
        const bytes = token.bytes(input);
        if (token.kind == .bare_word and equal(bytes, "union")) {
            saw_union = true;
            distance = 0;
            continue;
        }
        if (!saw_union) continue;
        distance +|= 1;
        if (token.kind == .bare_word and equal(bytes, "select")) return true;
        if (distance > 3 or (token.kind == .punctuation and bytes[0] == ';')) saw_union = false;
    }
    return false;
}

fn containsBooleanTautology(input: []const u8, state: *const sql.State) bool {
    const tokens = state.items();
    var index: usize = 0;
    while (index < tokens.len) : (index += 1) {
        if (tokens[index].kind != .bare_word or !isLogicWord(tokens[index].bytes(input))) continue;
        const lhs_index = nextValue(tokens, index + 1) orelse continue;
        const op_index = nextSignificant(tokens, lhs_index + 1) orelse continue;
        const rhs_index = nextValue(tokens, op_index + 1) orelse continue;
        if (tokens[op_index].kind != .operator) continue;
        const operator = tokens[op_index].bytes(input);
        if (!equal(operator, "=") and !equal(operator, "==") and !equal(operator, "<=>")) continue;
        if (valuesEqual(tokens[lhs_index].bytes(input), tokens[rhs_index].bytes(input))) return true;
    }
    return false;
}

fn containsStackedStatement(input: []const u8, state: *const sql.State) bool {
    const tokens = state.items();
    for (tokens, 0..) |token, index| {
        if (token.kind != .punctuation or token.bytes(input)[0] != ';') continue;
        const next = nextSignificant(tokens, index + 1) orelse continue;
        if (tokens[next].kind != .bare_word) continue;
        const word = tokens[next].bytes(input);
        if (isAny(word, &.{ "select", "insert", "update", "delete", "drop", "alter", "create", "exec", "execute", "call", "grant", "truncate" })) return true;
    }
    return false;
}

fn containsTimeDelay(input: []const u8, state: *const sql.State) bool {
    for (state.items(), 0..) |token, index| {
        if (token.kind != .bare_word) continue;
        const word = token.bytes(input);
        if (!isAny(word, &.{ "sleep", "benchmark", "pg_sleep", "waitfor" })) continue;
        if (equal(word, "waitfor") or nextSignificantIsLeftParen(input, state, index + 1)) return true;
    }
    return false;
}

fn nextSignificantIsLeftParen(input: []const u8, state: *const sql.State, start: usize) bool {
    const index = nextSignificant(state.items(), start) orelse return false;
    const token = state.items()[index];
    return token.kind == .punctuation and token.bytes(input)[0] == '(';
}

fn nextSignificant(tokens: []const sql.Token, start: usize) ?usize {
    var index = start;
    while (index < tokens.len) : (index += 1) {
        if (tokens[index].kind != .comment) return index;
    }
    return null;
}

fn nextValue(tokens: []const sql.Token, start: usize) ?usize {
    var index = start;
    while (index < tokens.len) : (index += 1) {
        return switch (tokens[index].kind) {
            .number, .string, .bare_word, .quoted_identifier, .variable => index,
            .comment => continue,
            else => null,
        };
    }
    return null;
}

fn valuesEqual(lhs: []const u8, rhs: []const u8) bool {
    return equal(trimQuotes(lhs), trimQuotes(rhs));
}

fn trimQuotes(value: []const u8) []const u8 {
    if (value.len < 2) return value;
    const first = value[0];
    const last = value[value.len - 1];
    if ((first == '\'' and last == '\'') or (first == '"' and last == '"') or (first == '`' and last == '`')) {
        return value[1 .. value.len - 1];
    }
    return value;
}

fn isLogicWord(word: []const u8) bool {
    return isAny(word, &.{ "and", "or", "xor" });
}

fn isKeyword(word: []const u8) bool {
    return isAny(word, &.{
        "select",  "from",   "where",  "having",   "group",   "order",  "by",
        "insert",  "into",   "values", "update",   "set",     "delete", "drop",
        "alter",   "create", "table",  "join",     "on",      "as",     "case",
        "when",    "then",   "else",   "end",      "limit",   "offset", "exec",
        "execute", "call",   "grant",  "truncate", "waitfor", "delay",
    });
}

fn isFunction(word: []const u8) bool {
    return isAny(word, &.{
        "sleep",     "benchmark", "pg_sleep", "load_file", "char",    "concat",
        "substring", "substr",    "ascii",    "cast",      "convert", "coalesce",
        "count",     "sum",       "min",      "max",       "avg",     "if",
        "iif",
    });
}

fn isAny(word: []const u8, values: []const []const u8) bool {
    for (values) |value| if (equal(word, value)) return true;
    return false;
}

fn equal(lhs: []const u8, rhs: []const u8) bool {
    return std.ascii.eqlIgnoreCase(lhs, rhs);
}

test "detects union select and emits a bounded fingerprint" {
    var state: State = .{};
    const result = detect("1 UNION ALL SELECT password FROM users", &state);
    try std.testing.expect(result.is_sqli);
    try std.testing.expectEqual(Reason.union_select, result.reason);
    try std.testing.expect(result.fingerprint_len <= fingerprint_capacity);
    try std.testing.expectEqualStrings("1U", result.fingerprintBytes()[0..2]);
}

test "detects boolean tautology in a leading quote context" {
    var state: State = .{};
    const result = detect("' OR 1=1 --", &state);
    try std.testing.expect(result.is_sqli);
    try std.testing.expectEqual(Reason.boolean_tautology, result.reason);
    try std.testing.expectEqual(@as(u32, 2), state.sql.items()[0].start);
}

test "detects stacked statements and time delays" {
    var state: State = .{};
    try std.testing.expectEqual(Reason.stacked_statement, detect("ok; DROP TABLE users", &state).reason);
    try std.testing.expectEqual(Reason.time_delay, detect("1 AND SLEEP(5)", &state).reason);
}

test "does not flag ordinary request values" {
    var state: State = .{};
    for ([_][]const u8{
        "alice@example.com",
        "union station",
        "select size and color",
        "order-12345",
        "sleep quality",
    }) |input| {
        const result = detect(input, &state);
        try std.testing.expect(!result.is_sqli);
        try std.testing.expectEqual(Reason.none, result.reason);
    }
}
