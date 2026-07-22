//! Allocation-free SQL lexical analysis.
//!
//! Tokens retain byte offsets into caller-owned input. A `State` may be reset
//! and reused for successive requests, avoiding heap traffic on the WAF hot
//! path. Reaching `max_tokens` is reported explicitly rather than silently
//! ignoring the remainder of hostile input.

const std = @import("std");

pub const max_tokens = 128;

pub const Kind = enum(u8) {
    bare_word,
    number,
    string,
    quoted_identifier,
    variable,
    operator,
    punctuation,
    comment,
    invalid,
};

pub const Quote = enum(u8) {
    none,
    single,
    double,
    backtick,
    bracket,
    dollar,
};

pub const Token = struct {
    kind: Kind,
    start: u32,
    len: u32,
    quote: Quote = .none,
    terminated: bool = true,

    pub fn bytes(self: Token, input: []const u8) []const u8 {
        const start: usize = self.start;
        const end = start + self.len;
        std.debug.assert(end <= input.len);
        return input[start..end];
    }
};

pub const State = struct {
    tokens: [max_tokens]Token = undefined,
    count: u16 = 0,
    truncated: bool = false,
    has_invalid: bool = false,
    has_unterminated: bool = false,

    pub fn reset(self: *State) void {
        self.count = 0;
        self.truncated = false;
        self.has_invalid = false;
        self.has_unterminated = false;
    }

    pub fn items(self: *const State) []const Token {
        return self.tokens[0..self.count];
    }

    fn append(self: *State, token: Token) bool {
        if (self.count == max_tokens) {
            self.truncated = true;
            return false;
        }
        self.tokens[self.count] = token;
        self.count += 1;
        self.has_invalid = self.has_invalid or token.kind == .invalid;
        self.has_unterminated = self.has_unterminated or !token.terminated;
        return true;
    }
};

/// Tokenize `input` into caller-owned reusable storage.
///
/// Whitespace is discarded. Comments remain visible because comment placement
/// is meaningful to SQL injection fingerprints. All lengths and offsets are
/// bytes, not Unicode scalar values, matching HTTP payload and C ABI semantics.
pub fn tokenize(input: []const u8, state: *State) void {
    tokenizeFrom(input, 0, state);
}

/// Tokenize a suffix while retaining offsets relative to the original input.
/// This supports quote-context differential passes without copying payloads.
pub fn tokenizeFrom(input: []const u8, start_offset: usize, state: *State) void {
    state.reset();
    if (start_offset >= input.len) return;

    var cursor = start_offset;
    while (cursor < input.len) {
        if (isSpace(input[cursor])) {
            cursor += 1;
            continue;
        }

        const start = cursor;
        const byte = input[cursor];
        const token = switch (byte) {
            '\'', '"', '`' => scanQuoted(input, &cursor, byte),
            '[' => scanBracketIdentifier(input, &cursor),
            '$' => scanDollarOrVariable(input, &cursor),
            '@', ':' => scanVariable(input, &cursor),
            '0'...'9' => scanNumber(input, &cursor),
            '#' => scanLineComment(input, &cursor),
            '-' => if (peek(input, cursor + 1) == '-')
                scanLineComment(input, &cursor)
            else
                scanOperator(input, &cursor),
            '/' => if (peek(input, cursor + 1) == '*')
                scanBlockComment(input, &cursor)
            else
                scanOperator(input, &cursor),
            '(', ')', ',', ';', '.' => scanPunctuation(&cursor),
            '+', '*', '%', '=', '<', '>', '!', '|', '&', '^', '~', '?' => scanOperator(input, &cursor),
            else => if (isWordStart(byte))
                scanBareWord(input, &cursor)
            else
                scanInvalid(&cursor),
        };

        std.debug.assert(cursor > start);
        if (!state.append(token)) return;
    }
}

fn scanBareWord(input: []const u8, cursor: *usize) Token {
    const start = cursor.*;
    cursor.* += 1;
    while (cursor.* < input.len and isWordContinue(input[cursor.*])) cursor.* += 1;
    return makeToken(.bare_word, start, cursor.*);
}

fn scanNumber(input: []const u8, cursor: *usize) Token {
    const start = cursor.*;

    if (input[cursor.*] == '0' and cursor.* + 2 <= input.len) {
        const marker = peek(input, cursor.* + 1);
        if (marker == 'x' or marker == 'X') {
            cursor.* += 2;
            while (cursor.* < input.len and std.ascii.isHex(input[cursor.*])) cursor.* += 1;
            return makeToken(.number, start, cursor.*);
        }
        if (marker == 'b' or marker == 'B') {
            cursor.* += 2;
            while (cursor.* < input.len and (input[cursor.*] == '0' or input[cursor.*] == '1')) cursor.* += 1;
            return makeToken(.number, start, cursor.*);
        }
    }

    while (cursor.* < input.len and std.ascii.isDigit(input[cursor.*])) cursor.* += 1;
    if (peek(input, cursor.*) == '.' and std.ascii.isDigit(peek(input, cursor.* + 1))) {
        cursor.* += 1;
        while (cursor.* < input.len and std.ascii.isDigit(input[cursor.*])) cursor.* += 1;
    }
    if (peek(input, cursor.*) == 'e' or peek(input, cursor.*) == 'E') {
        const exponent = cursor.*;
        cursor.* += 1;
        if (peek(input, cursor.*) == '+' or peek(input, cursor.*) == '-') cursor.* += 1;
        const digit_start = cursor.*;
        while (cursor.* < input.len and std.ascii.isDigit(input[cursor.*])) cursor.* += 1;
        if (cursor.* == digit_start) cursor.* = exponent;
    }
    return makeToken(.number, start, cursor.*);
}

fn scanQuoted(input: []const u8, cursor: *usize, delimiter: u8) Token {
    const start = cursor.*;
    cursor.* += 1;
    var terminated = false;

    while (cursor.* < input.len) {
        if (input[cursor.*] == '\\' and cursor.* + 1 < input.len) {
            cursor.* += 2;
            continue;
        }
        if (input[cursor.*] != delimiter) {
            cursor.* += 1;
            continue;
        }
        if (peek(input, cursor.* + 1) == delimiter) {
            cursor.* += 2;
            continue;
        }
        cursor.* += 1;
        terminated = true;
        break;
    }

    return .{
        .kind = if (delimiter == '\'') .string else .quoted_identifier,
        .start = int32(start),
        .len = int32(cursor.* - start),
        .quote = switch (delimiter) {
            '\'' => .single,
            '"' => .double,
            '`' => .backtick,
            else => unreachable,
        },
        .terminated = terminated,
    };
}

fn scanBracketIdentifier(input: []const u8, cursor: *usize) Token {
    const start = cursor.*;
    cursor.* += 1;
    var terminated = false;
    while (cursor.* < input.len) {
        if (input[cursor.*] != ']') {
            cursor.* += 1;
            continue;
        }
        if (peek(input, cursor.* + 1) == ']') {
            cursor.* += 2;
            continue;
        }
        cursor.* += 1;
        terminated = true;
        break;
    }
    return .{
        .kind = .quoted_identifier,
        .start = int32(start),
        .len = int32(cursor.* - start),
        .quote = .bracket,
        .terminated = terminated,
    };
}

fn scanDollarOrVariable(input: []const u8, cursor: *usize) Token {
    const start = cursor.*;
    if (dollarTagEnd(input, start)) |tag_end| {
        const delimiter = input[start .. tag_end + 1];
        cursor.* = tag_end + 1;
        if (std.mem.indexOfPos(u8, input, cursor.*, delimiter)) |close| {
            cursor.* = close + delimiter.len;
            return .{
                .kind = .string,
                .start = int32(start),
                .len = int32(cursor.* - start),
                .quote = .dollar,
            };
        }
        cursor.* = input.len;
        return .{
            .kind = .string,
            .start = int32(start),
            .len = int32(cursor.* - start),
            .quote = .dollar,
            .terminated = false,
        };
    }
    return scanVariable(input, cursor);
}

fn dollarTagEnd(input: []const u8, start: usize) ?usize {
    if (input[start] != '$') return null;
    var cursor = start + 1;
    if (peek(input, cursor) == '$') return cursor;
    if (!isWordStart(peek(input, cursor))) return null;
    cursor += 1;
    while (cursor < input.len and isWordContinue(input[cursor])) cursor += 1;
    return if (peek(input, cursor) == '$') cursor else null;
}

fn scanVariable(input: []const u8, cursor: *usize) Token {
    const start = cursor.*;
    cursor.* += 1;
    if (cursor.* < input.len and input[cursor.*] == input[start]) cursor.* += 1;
    while (cursor.* < input.len and (isWordContinue(input[cursor.*]) or input[cursor.*] == '.')) cursor.* += 1;
    return makeToken(.variable, start, cursor.*);
}

fn scanLineComment(input: []const u8, cursor: *usize) Token {
    const start = cursor.*;
    cursor.* += if (input[start] == '-') 2 else 1;
    while (cursor.* < input.len and input[cursor.*] != '\n' and input[cursor.*] != '\r') cursor.* += 1;
    return makeToken(.comment, start, cursor.*);
}

fn scanBlockComment(input: []const u8, cursor: *usize) Token {
    const start = cursor.*;
    cursor.* += 2;
    var depth: u16 = 1;
    while (cursor.* < input.len) {
        if (peek(input, cursor.*) == '/' and peek(input, cursor.* + 1) == '*') {
            if (depth != std.math.maxInt(u16)) depth += 1;
            cursor.* += 2;
            continue;
        }
        if (peek(input, cursor.*) == '*' and peek(input, cursor.* + 1) == '/') {
            cursor.* += 2;
            depth -= 1;
            if (depth == 0) break;
            continue;
        }
        cursor.* += 1;
    }
    return .{
        .kind = .comment,
        .start = int32(start),
        .len = int32(cursor.* - start),
        .terminated = depth == 0,
    };
}

fn scanOperator(input: []const u8, cursor: *usize) Token {
    const start = cursor.*;
    const first = input[cursor.*];
    cursor.* += 1;
    const second = peek(input, cursor.*);
    const paired = switch (first) {
        '<' => second == '=' or second == '>' or second == '<',
        '>' => second == '=' or second == '>',
        '!' => second == '=' or second == '<' or second == '>',
        '=' => second == '=',
        '|' => second == '|' or second == '=',
        '&' => second == '&' or second == '=',
        ':' => second == ':',
        '-' => second == '>',
        else => false,
    };
    if (paired) cursor.* += 1;
    return makeToken(.operator, start, cursor.*);
}

fn scanPunctuation(cursor: *usize) Token {
    const start = cursor.*;
    cursor.* += 1;
    return makeToken(.punctuation, start, cursor.*);
}

fn scanInvalid(cursor: *usize) Token {
    const start = cursor.*;
    cursor.* += 1;
    return makeToken(.invalid, start, cursor.*);
}

fn makeToken(kind: Kind, start: usize, end: usize) Token {
    return .{ .kind = kind, .start = int32(start), .len = int32(end - start) };
}

fn int32(value: usize) u32 {
    return std.math.cast(u32, value) orelse std.math.maxInt(u32);
}

fn peek(input: []const u8, index: usize) u8 {
    return if (index < input.len) input[index] else 0;
}

fn isSpace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\n' or byte == '\r' or byte == 0x0b or byte == 0x0c;
}

fn isWordStart(byte: u8) bool {
    return std.ascii.isAlphabetic(byte) or byte == '_' or byte >= 0x80;
}

fn isWordContinue(byte: u8) bool {
    return isWordStart(byte) or std.ascii.isDigit(byte) or byte == '$';
}

test "tokenizes common SQL injection syntax without allocations" {
    const input = "'x' OR 1=1 -- comment";
    var state: State = .{};
    tokenize(input, &state);

    try std.testing.expectEqual(@as(u16, 6), state.count);
    try std.testing.expectEqual(Kind.string, state.items()[0].kind);
    try std.testing.expectEqualStrings("OR", state.items()[1].bytes(input));
    try std.testing.expectEqual(Kind.number, state.items()[2].kind);
    try std.testing.expectEqualStrings("=", state.items()[3].bytes(input));
    try std.testing.expectEqual(Kind.comment, state.items()[5].kind);
    try std.testing.expect(!state.has_unterminated);
}

test "supports SQL dialect quoting and nested comments" {
    const input = "[a]]b] `c``d` $$body$$ /* outer /* inner */ done */";
    var state: State = .{};
    tokenize(input, &state);

    try std.testing.expectEqual(@as(u16, 4), state.count);
    try std.testing.expectEqual(Quote.bracket, state.items()[0].quote);
    try std.testing.expectEqual(Quote.backtick, state.items()[1].quote);
    try std.testing.expectEqual(Quote.dollar, state.items()[2].quote);
    try std.testing.expectEqual(Kind.comment, state.items()[3].kind);
    try std.testing.expect(!state.has_unterminated);
}

test "reports unterminated and capacity-limited input" {
    var state: State = .{};
    tokenize("'unterminated", &state);
    try std.testing.expect(state.has_unterminated);

    var long: [max_tokens * 2 + 1]u8 = undefined;
    for (&long, 0..) |*byte, index| byte.* = if (index % 2 == 0) '1' else ' ';
    tokenize(&long, &state);
    try std.testing.expectEqual(@as(u16, max_tokens), state.count);
    try std.testing.expect(state.truncated);
}

test "reuses state across requests" {
    var state: State = .{};
    tokenize("SELECT 1", &state);
    try std.testing.expectEqual(@as(u16, 2), state.count);
    tokenize("@user", &state);
    try std.testing.expectEqual(@as(u16, 1), state.count);
    try std.testing.expectEqual(Kind.variable, state.items()[0].kind);
}
