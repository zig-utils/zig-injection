//! Allocation-free SQL injection detection.
//!
//! A faithful Zig port of libinjection-go v0.3.2 (`sqli.go`, `sqli_parse.go`,
//! `sqli_token.go`, `sqli_helpers.go`, `sqli_const.go`): it tokenizes the input,
//! folds the token stream, builds a five-token fingerprint, and matches it
//! against the pinned libinjection keyword/fingerprint table (`sqli_data.zig`).
//! Detection is deterministic, reads no memory beyond the input, and never
//! allocates. The detector is reused across the five ANSI/MySQL quote contexts
//! libinjection evaluates.

const std = @import("std");
const data = @import("sqli_data.zig");

pub const fingerprint_capacity = 5;

// SQL parsing flags.
const flag_quote_none = 1;
const flag_quote_single = 2;
const flag_quote_double = 4;
const flag_sql_ansi = 8;
const flag_sql_mysql = 16;

const lookup_word = 1;
const lookup_operator = 3;
const lookup_fingerprint = 4;

const byte_null: u8 = 0;
const byte_single: u8 = '\'';
const byte_double: u8 = '"';
const byte_tick: u8 = '`';

// Single-byte token categories, matching libinjection's fingerprint alphabet.
const t_none: u8 = 0;
const t_keyword: u8 = 'k';
const t_union: u8 = 'U';
const t_group: u8 = 'B';
const t_expression: u8 = 'E';
const t_sqltype: u8 = 't';
const t_function: u8 = 'f';
const t_bareword: u8 = 'n';
const t_number: u8 = '1';
const t_variable: u8 = 'v';
const t_string: u8 = 's';
const t_operator: u8 = 'o';
const t_logic_operator: u8 = '&';
const t_comment: u8 = 'c';
const t_collate: u8 = 'A';
const t_lparen: u8 = '(';
const t_rparen: u8 = ')';
const t_lbrace: u8 = '{';
const t_rbrace: u8 = '}';
const t_dot: u8 = '.';
const t_comma: u8 = ',';
const t_colon: u8 = ':';
const t_semicolon: u8 = ';';
const t_tsql: u8 = 'T';
const t_unknown: u8 = '?';
const t_evil: u8 = 'X';
const t_fingerprint: u8 = 'F';
const t_backslash: u8 = '\\';

const max_tokens = 5;
const token_size = 32;

/// Dispatch categories for the first byte of a token; the table lives in
/// `sqli_data.zig`.
pub const ParserKind = enum {
    parse_white,
    parse_operator1,
    parse_operator2,
    parse_string,
    parse_hash,
    parse_money,
    parse_byte,
    parse_dash,
    parse_number,
    parse_slash,
    parse_other,
    parse_var,
    parse_word,
    parse_bstring,
    parse_estring,
    parse_nqstring,
    parse_qstring,
    parse_ustring,
    parse_xstring,
    parse_bword,
    parse_backslash,
    parse_tick,
};

const Token = struct {
    pos: usize = 0,
    len: usize = 0,
    count: i32 = 0,
    category: u8 = 0,
    str_open: u8 = 0,
    str_close: u8 = 0,
    val: [token_size]u8 = @splat(0),

    fn bytes(self: *const Token) []const u8 {
        return self.val[0..self.len];
    }

    fn assign(self: *Token, category: u8, pos: usize, length: usize, value: []const u8) void {
        const last = if (length < token_size) length else token_size - 1;
        const copy = @min(last, value.len);
        self.category = category;
        self.pos = pos;
        self.len = last;
        @memcpy(self.val[0..copy], value[0..copy]);
        if (copy < last) @memset(self.val[copy..last], 0);
    }

    fn isUnaryOp(self: *const Token) bool {
        if (self.category != t_operator) return false;
        return switch (self.len) {
            1 => self.val[0] == '+' or self.val[0] == '-' or self.val[0] == '!' or self.val[0] == '~',
            2 => self.val[0] == '!' and self.val[1] == '!',
            3 => toUpperCmp("NOT", self.val[0..3]),
            else => false,
        };
    }

    fn isArithmeticOp(self: *const Token) bool {
        return self.category == t_operator and self.len == 1 and
            (self.val[0] == '*' or self.val[0] == '/' or self.val[0] == '+' or self.val[0] == '-' or self.val[0] == '%');
    }
};

pub const Result = struct {
    is_sqli: bool,
    fingerprint: [fingerprint_capacity]u8,
    fingerprint_len: u8,

    pub fn fingerprintBytes(self: *const Result) []const u8 {
        return self.fingerprint[0..self.fingerprint_len];
    }
};

/// Reusable caller-owned detection state. It is large enough that callers
/// should keep one per worker rather than per call.
pub const State = struct {
    input: []const u8 = "",
    flags: i32 = 0,
    pos: usize = 0,
    token_vec: [8]Token = @splat(.{}),
    current: usize = 0,
    fingerprint: [8]u8 = @splat(0),
    fingerprint_len: usize = 0,
    stats_comment_ddx: i32 = 0,
    stats_comment_hash: i32 = 0,
    stats_folds: i32 = 0,
    stats_tokens: i32 = 0,

    pub fn reset(self: *State) void {
        self.* = .{};
    }

    fn cur(self: *State) *Token {
        return &self.token_vec[self.current];
    }

    fn init(self: *State, input: []const u8, flags: i32) void {
        const resolved = if (flags == 0) flag_quote_none | flag_sql_ansi else flags;
        self.* = .{ .input = input, .flags = resolved };
    }

    fn resetFlags(self: *State, flags: i32) void {
        const resolved = if (flags == 0) flag_quote_none | flag_sql_ansi else flags;
        const input = self.input;
        self.* = .{ .input = input, .flags = resolved };
    }
};

fn flag2Delimiter(flag: i32) u8 {
    if ((flag & flag_quote_single) != 0) return byte_single;
    if ((flag & flag_quote_double) != 0) return byte_double;
    return byte_null;
}

fn isBackslashEscaped(str: []const u8) bool {
    if (std.mem.indexOfScalar(u8, str, '\\') == null) return false;
    var count: usize = 0;
    var i: usize = str.len;
    while (i > 0) {
        i -= 1;
        if (str[i] == '\\') count += 1 else break;
    }
    return count % 2 != 0;
}

fn isByteWhite(ch: u8) bool {
    return ch == ' ' or ch == '\t' or ch == '\n' or ch == 0x0B or ch == 0x0C or ch == '\r' or ch == 0xA0 or ch == 0x00;
}

fn strLenSpn(s: []const u8, accept: []const u8) usize {
    for (s, 0..) |c, i| {
        if (std.mem.indexOfScalar(u8, accept, c) == null) return i;
    }
    return s.len;
}

fn strLenCSpn(s: []const u8, accept: *const [256]bool) usize {
    for (s, 0..) |c, i| {
        if (accept[c]) return i;
    }
    return s.len;
}

fn isMysqlComment(s: []const u8, pos: usize) bool {
    if (pos + 2 >= s.len) return false;
    return s[pos + 2] == '!';
}

fn toUpperCmp(expected_upper: []const u8, s: []const u8) bool {
    if (expected_upper.len != s.len) return false;
    for (expected_upper, s) |e, sc| {
        var c = sc;
        if (c >= 'a' and c <= 'z') c -= 0x20;
        if (e != c) return false;
    }
    return true;
}

fn searchKeyword(word: []const u8) u8 {
    if (word.len == 0 or word.len >= token_size) {
        // Keys never exceed token_size-1; empty never matches.
        if (word.len == 0) return byte_null;
    }
    var upper: [token_size]u8 = undefined;
    if (word.len > upper.len) return byte_null;
    for (word, 0..) |c, i| {
        upper[i] = if (c >= 'a' and c <= 'z') c - 0x20 else c;
    }
    return data.lookupKeyword(upper[0..word.len]);
}

fn buildAccept(accept_str: []const u8) [256]bool {
    var table: [256]bool = @splat(false);
    for (accept_str) |c| table[c] = true;
    return table;
}

const word_accept_table = buildAccept(" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0B\x0C\r\"\xA0\x00");
const var_accept_table = buildAccept(" <>:\\?=@!#~+-*/&|^%(),';\t\n\x0B\x0C\r'`\"");

// ---- parseStringCore ----------------------------------------------------

fn parseStringCore(state: *State, offset: usize, delimiter: u8) usize {
    const input = state.input;
    const length = input.len;
    const pos = state.pos;
    const base = pos + offset;
    var str_start = base;
    state.cur().str_open = if (offset > 0) delimiter else byte_null;

    while (true) {
        if (std.mem.indexOfScalarPos(u8, input, str_start, delimiter)) |abs| {
            str_start = abs;
            if (isBackslashEscaped(input[base..str_start])) {
                str_start += 1;
                continue;
            }
            if (str_start + 1 < length and input[str_start] == input[str_start + 1]) {
                str_start += 2;
                continue;
            }
            state.cur().assign(t_string, base, str_start - base, input[base..]);
            state.cur().str_close = delimiter;
            return str_start + 1;
        } else {
            state.cur().assign(t_string, base, length - base, input[base..]);
            state.cur().str_close = byte_null;
            return length;
        }
    }
}

// ---- individual parsers -------------------------------------------------

fn parseWhite(state: *State) usize {
    return state.pos + 1;
}

fn parseOperator1(state: *State) usize {
    state.cur().assign(t_operator, state.pos, 1, state.input[state.pos..]);
    return state.pos + 1;
}

fn parseByteTok(state: *State) usize {
    state.cur().assign(state.input[state.pos], state.pos, 1, state.input[state.pos..]);
    return state.pos + 1;
}

fn parseOther(state: *State) usize {
    state.cur().assign(t_unknown, state.pos, 1, state.input[state.pos..]);
    return state.pos + 1;
}

fn parseChar(state: *State) usize {
    // '(', ')', ',', ';', '{', '}' — assign the byte itself as the category.
    state.cur().assign(state.input[state.pos], state.pos, 1, state.input[state.pos..]);
    return state.pos + 1;
}

fn parseEolComment(state: *State) usize {
    const s = state.input;
    if (std.mem.indexOfScalarPos(u8, s, state.pos, '\n')) |abs| {
        const index = abs - state.pos;
        state.cur().assign(t_comment, state.pos, index, s[state.pos..]);
        return state.pos + index + 1;
    }
    state.cur().assign(t_comment, state.pos, s.len - state.pos, s[state.pos..]);
    return s.len;
}

fn parseHash(state: *State) usize {
    state.stats_comment_hash += 1;
    if ((state.flags & flag_sql_mysql) != 0) {
        state.stats_comment_hash += 1;
        return parseEolComment(state);
    }
    state.cur().assign(t_operator, state.pos, 1, "#");
    return state.pos + 1;
}

fn parseDash(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 2 < s.len and s[pos + 1] == '-' and isByteWhite(s[pos + 2])) {
        return parseEolComment(state);
    } else if (pos + 2 == s.len and s[pos + 1] == '-') {
        return parseEolComment(state);
    } else if (pos + 1 < s.len and s[pos + 1] == '-' and (state.flags & flag_sql_ansi) != 0) {
        state.stats_comment_ddx += 1;
        return parseEolComment(state);
    }
    state.cur().assign(t_operator, pos, 1, "-");
    return pos + 1;
}

fn parseSlash(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 1 == s.len or s[pos + 1] != '*') return parseOperator1(state);

    var length: usize = undefined;
    var ctype: u8 = t_comment;
    const found = std.mem.indexOfPos(u8, s, pos + 2, "*/");
    if (found) |abs| {
        const index = abs - (pos + 2);
        length = 2 + index + 2;
        if (std.mem.indexOfPos(u8, s[pos + 2 .. pos + 2 + index + 1], 0, "/*") != null) {
            ctype = t_evil;
        } else if (isMysqlComment(s, pos)) {
            ctype = t_evil;
        }
    } else {
        length = s.len - pos;
        if (isMysqlComment(s, pos)) ctype = t_evil;
    }

    state.cur().assign(ctype, pos, length, s[pos..]);
    return pos + length;
}

fn parseBackslash(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 1 < s.len and s[pos + 1] == 'N') {
        state.cur().assign(t_number, pos, 2, s[pos..]);
        return pos + 2;
    }
    state.cur().assign(t_backslash, pos, 1, s[pos..]);
    return pos + 1;
}

fn parseOperator2(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 1 >= s.len) return parseOperator1(state);

    if (pos + 2 < s.len and s[pos] == '<' and s[pos + 1] == '=' and s[pos + 2] == '>') {
        state.cur().assign(t_operator, pos, 3, s[pos..]);
        return pos + 3;
    }

    const ch = lookupWordState(state, lookup_operator, s[pos .. pos + 2]);
    if (ch != byte_null) {
        state.cur().assign(ch, pos, 2, s[pos..]);
        return pos + 2;
    }

    if (s[pos] == ':') {
        state.cur().assign(t_colon, pos, 1, s[pos..]);
        return pos + 1;
    }
    return parseOperator1(state);
}

fn parseStringTok(state: *State) usize {
    return parseStringCore(state, 1, state.input[state.pos]);
}

fn parseWord(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    const length = strLenCSpn(s[pos..], &word_accept_table);
    state.cur().assign(t_bareword, pos, length, s[pos..]);

    var i: usize = 0;
    while (i < state.cur().len) : (i += 1) {
        const delimiter = state.cur().val[i];
        if (delimiter == '.' or delimiter == '`') {
            const ch = lookupWordState(state, lookup_word, state.cur().val[0..i]);
            if (ch != t_none and ch != t_bareword) {
                state.cur().* = .{};
                state.cur().assign(ch, pos, i, s[pos..]);
                return pos + i;
            }
        }
    }

    if (length < token_size) {
        var ch = lookupWordState(state, lookup_word, state.cur().val[0..length]);
        if (ch == byte_null) ch = t_bareword;
        state.cur().category = ch;
    }
    return pos + length;
}

fn parseTick(state: *State) usize {
    const pos = parseStringCore(state, 1, byte_tick);
    const ch = lookupWordState(state, lookup_word, state.cur().val[0..state.cur().len]);
    state.cur().category = if (ch == t_function) t_function else t_bareword;
    return pos;
}

fn parseVar(state: *State) usize {
    const s = state.input;
    var pos = state.pos + 1;
    if (pos < s.len and s[pos] == '@') {
        pos += 1;
        state.cur().count = 2;
    } else {
        state.cur().count = 1;
    }

    if (pos < s.len) {
        if (s[pos] == '`') {
            state.pos = pos;
            const p = parseTick(state);
            state.cur().category = t_variable;
            return p;
        } else if (s[pos] == byte_single or s[pos] == byte_double) {
            state.pos = pos;
            const p = parseStringTok(state);
            state.cur().category = t_variable;
            return p;
        }
    }

    const length = strLenCSpn(s[pos..], &var_accept_table);
    if (length == 0) {
        state.cur().assign(t_variable, pos, 0, s[pos..]);
        return pos;
    }
    state.cur().assign(t_variable, pos, length, s[pos..]);
    return pos + length;
}

fn parseMoney(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 1 == s.len) {
        state.cur().assign(t_bareword, pos, 1, "$");
        return s.len;
    }

    const length = strLenSpn(s[pos + 1 ..], "0123456789.,");
    if (length == 0) {
        if (s[pos + 1] == '$') {
            if (std.mem.indexOfPos(u8, s, pos + 2, "$$")) |abs| {
                const index = abs - (pos + 2);
                state.cur().assign(t_string, pos + 2, index, s[pos + 2 ..]);
                state.cur().str_open = '$';
                state.cur().str_close = '$';
                return pos + 2 + index + 2;
            }
            state.cur().assign(t_string, pos + 2, s.len - (pos + 2), s[pos + 2 ..]);
            state.cur().str_open = '$';
            state.cur().str_close = byte_null;
            return s.len;
        }
        const xlen = strLenSpn(s[pos + 1 ..], "abcdefghjiklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
        if (xlen == 0) {
            state.cur().assign(t_bareword, pos, 1, "$");
            return pos + 1;
        }
        if (pos + xlen + 1 == s.len or s[pos + xlen + 1] != '$') {
            state.cur().assign(t_bareword, pos, 1, "$");
            return pos + 1;
        }
        const tag = s[pos .. pos + xlen + 2];
        if (std.mem.indexOfPos(u8, s, pos + xlen + 2, tag)) |abs| {
            const index = abs - (pos + xlen + 2);
            state.cur().assign(t_string, pos + xlen + 2, index, s[pos + xlen + 2 ..]);
            state.cur().str_open = '$';
            state.cur().str_close = '$';
            return pos + xlen + 2 + index + xlen + 2;
        }
        state.cur().assign(t_string, pos + xlen + 2, s.len - pos - xlen - 2, s[pos + xlen + 2 ..]);
        state.cur().str_open = '$';
        state.cur().str_close = byte_null;
        return s.len;
    } else if (length == 1 and s[pos + 1] == '.') {
        return parseWord(state);
    } else {
        state.cur().assign(t_number, pos, length + 1, s[pos..]);
        return pos + length + 1;
    }
}

fn parseNumber(state: *State) usize {
    const s = state.input;
    const start = state.pos;
    var pos = state.pos;
    var have_e: bool = false;
    var have_exp: bool = false;

    if (s[pos] == '0' and pos + 1 < s.len) {
        var digits: []const u8 = "";
        if (s[pos + 1] == 'X' or s[pos + 1] == 'x') {
            digits = "0123456789ABCDEFabcdef";
        } else if (s[pos + 1] == 'B' or s[pos + 1] == 'b') {
            digits = "01";
        }
        if (digits.len != 0) {
            const length = strLenSpn(s[pos + 2 ..], digits);
            if (length == 0) {
                state.cur().assign(t_bareword, pos, 2, s[pos..]);
                return pos + 2;
            }
            state.cur().assign(t_number, pos, 2 + length, s[pos..]);
            return pos + 2 + length;
        }
    }

    while (pos < s.len and s[pos] -% '0' <= 9) pos += 1;

    if (pos < s.len and s[pos] == '.') {
        pos += 1;
        while (pos < s.len and s[pos] -% '0' <= 9) pos += 1;
        if (pos - start == 1) {
            state.cur().assign(t_dot, start, 1, ".");
            return pos;
        }
    }

    if (pos < s.len) {
        if (s[pos] == 'E' or s[pos] == 'e') {
            have_e = true;
            pos += 1;
            if (pos < s.len and (s[pos] == '+' or s[pos] == '-')) pos += 1;
            while (pos < s.len and s[pos] -% '0' <= 9) {
                have_exp = true;
                pos += 1;
            }
        }
    }

    if (pos < s.len and (s[pos] == 'd' or s[pos] == 'D' or s[pos] == 'f' or s[pos] == 'F')) {
        if (pos + 1 == s.len) {
            pos += 1;
        } else if (isByteWhite(s[pos + 1]) or s[pos + 1] == ';') {
            pos += 1;
        } else if (s[pos + 1] == 'u' or s[pos + 1] == 'U') {
            pos += 1;
        }
    }

    if (!(have_e and !have_exp)) {
        state.cur().assign(t_number, start, pos - start, s[start..]);
    }
    return pos;
}

fn parseBWord(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (std.mem.indexOfScalarPos(u8, s, pos, ']')) |abs| {
        const end = abs - pos;
        state.cur().assign(t_bareword, pos, end + 1, s[pos..]);
        return pos + end + 1;
    }
    state.cur().assign(t_bareword, pos, s.len - pos, s[pos..]);
    return s.len;
}

fn parseEString(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 2 >= s.len or s[pos + 1] != byte_single) return parseWord(state);
    return parseStringCore(state, 2, byte_single);
}

fn parseUString(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 2 < s.len and s[pos + 1] == '&' and s[pos + 2] == byte_single) {
        state.pos += 2;
        const p = parseStringTok(state);
        state.cur().str_open = 'u';
        if (state.cur().str_close == byte_single) state.cur().str_close = 'u';
        return p;
    }
    return parseWord(state);
}

fn parseQStringCore(state: *State, offset: usize) usize {
    const s = state.input;
    const pos = state.pos + offset;
    if (pos >= s.len or (s[pos] != 'q' and s[pos] != 'Q') or pos + 2 >= s.len or s[pos + 1] != byte_single) {
        return parseWord(state);
    }
    var ch = s[pos + 2];
    if (ch < 33) return parseWord(state);
    ch = switch (ch) {
        '(' => ')',
        '[' => ']',
        '{' => '}',
        '<' => '>',
        else => ch,
    };
    var needle = [2]u8{ ch, byte_single };
    if (std.mem.indexOfPos(u8, s, pos + 3, &needle)) |abs| {
        const index = abs - (pos + 3);
        state.cur().assign(t_string, pos + 3, index, s[pos + 3 ..]);
        state.cur().str_open = 'q';
        state.cur().str_close = 'q';
        return pos + 3 + index + 2;
    }
    state.cur().assign(t_string, pos + 3, s.len - pos - 3, s[pos + 3 ..]);
    state.cur().str_open = 'q';
    state.cur().str_close = byte_null;
    return s.len;
}

fn parseQString(state: *State) usize {
    return parseQStringCore(state, 0);
}

fn parseNqString(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 2 < s.len and s[pos + 1] == byte_single) return parseEString(state);
    return parseQStringCore(state, 1);
}

fn parseXString(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 2 >= s.len or s[pos + 1] != byte_single) return parseWord(state);
    const length = strLenSpn(s[pos + 2 ..], "0123456789abcdefABCDEF");
    if (pos + 2 + length >= s.len or s[pos + 2 + length] != byte_single) return parseWord(state);
    state.cur().assign(t_number, pos, length + 3, s[pos..]);
    return pos + 2 + length + 1;
}

fn parseBString(state: *State) usize {
    const s = state.input;
    const pos = state.pos;
    if (pos + 2 >= s.len or s[pos + 1] != byte_single) return parseWord(state);
    const length = strLenSpn(s[pos + 2 ..], "01");
    if (pos + 2 + length >= s.len or s[pos + 2 + length] != byte_single) return parseWord(state);
    state.cur().assign(t_number, pos, length + 3, s[pos..]);
    return pos + 2 + length + 1;
}

fn dispatch(state: *State, ch: u8) usize {
    return switch (data.byte_parsers[ch]) {
        .parse_white => parseWhite(state),
        .parse_operator1 => parseOperator1(state),
        .parse_operator2 => parseOperator2(state),
        .parse_string => parseStringTok(state),
        .parse_hash => parseHash(state),
        .parse_money => parseMoney(state),
        .parse_byte => parseChar(state),
        .parse_dash => parseDash(state),
        .parse_number => parseNumber(state),
        .parse_slash => parseSlash(state),
        .parse_other => parseOther(state),
        .parse_var => parseVar(state),
        .parse_word => parseWord(state),
        .parse_bstring => parseBString(state),
        .parse_estring => parseEString(state),
        .parse_nqstring => parseNqString(state),
        .parse_qstring => parseQString(state),
        .parse_ustring => parseUString(state),
        .parse_xstring => parseXString(state),
        .parse_bword => parseBWord(state),
        .parse_backslash => parseBackslash(state),
        .parse_tick => parseTick(state),
    };
}

// ---- folding & fingerprinting ------------------------------------------

fn lookupWordState(state: *State, lookup_type: i32, word: []const u8) u8 {
    if (lookup_type == lookup_fingerprint) {
        return if (checkFingerprint(state)) 'X' else byte_null;
    }
    return searchKeyword(word);
}

fn tokenize(state: *State) bool {
    if (state.input.len == 0) return false;
    state.cur().* = .{};

    if (state.pos == 0 and (state.flags & (flag_quote_single | flag_quote_double)) != 0) {
        state.pos = parseStringCore(state, 0, flag2Delimiter(state.flags));
        state.stats_tokens += 1;
        return true;
    }

    while (state.pos < state.input.len) {
        const ch = state.input[state.pos];
        state.pos = dispatch(state, ch);
        if (state.cur().category != byte_null) {
            state.stats_tokens += 1;
            return true;
        }
    }
    return false;
}

fn merge(state: *State, a: usize, b: usize) bool {
    const ta = &state.token_vec[a];
    const tb = &state.token_vec[b];
    const a_ok = ta.category == t_keyword or ta.category == t_bareword or ta.category == t_operator or
        ta.category == t_union or ta.category == t_function or ta.category == t_expression or
        ta.category == t_tsql or ta.category == t_sqltype;
    if (!a_ok) return false;
    const b_ok = tb.category == t_keyword or tb.category == t_bareword or tb.category == t_operator or
        tb.category == t_union or tb.category == t_function or tb.category == t_expression or
        tb.category == t_tsql or tb.category == t_sqltype or tb.category == t_logic_operator;
    if (!b_ok) return false;

    if (ta.len + tb.len + 1 > token_size) return false;
    var buf: [token_size]u8 = undefined;
    @memcpy(buf[0..ta.len], ta.val[0..ta.len]);
    buf[ta.len] = ' ';
    @memcpy(buf[ta.len + 1 .. ta.len + 1 + tb.len], tb.val[0..tb.len]);
    const tmp = buf[0 .. ta.len + 1 + tb.len];
    const ch = searchKeyword(tmp);
    if (ch != byte_null) {
        ta.assign(ch, ta.pos, tmp.len, tmp);
        return true;
    }
    return false;
}

fn fold(state: *State) usize {
    var pos: usize = 0;
    var left: usize = 0;
    var more = true;
    var last_comment: Token = .{};

    state.current = 0;
    while (more) {
        more = tokenize(state);
        const c = state.token_vec[0].category;
        if (!(c == t_comment or c == t_lparen or c == t_sqltype or state.token_vec[0].isUnaryOp())) break;
    }

    if (!more) return 0;
    pos += 1;

    while (true) {
        if (pos >= max_tokens) {
            const v = &state.token_vec;
            if ((v[0].category == t_number and (v[1].category == t_operator or v[1].category == t_comma) and
                v[2].category == t_lparen and v[3].category == t_number and v[4].category == t_rparen) or
                (v[0].category == t_bareword and v[1].category == t_operator and v[2].category == t_lparen and
                    (v[3].category == t_bareword or v[3].category == t_number) and v[4].category == t_rparen) or
                (v[0].category == t_number and v[1].category == t_rparen and v[2].category == t_comma and
                    v[3].category == t_lparen and v[4].category == t_number) or
                (v[0].category == t_bareword and v[1].category == t_rparen and v[2].category == t_operator and
                    v[3].category == t_lparen and v[4].category == t_bareword))
            {
                if (pos > max_tokens) {
                    v[1] = v[5];
                    pos = 2;
                    left = 0;
                } else {
                    pos = 1;
                    left = 0;
                }
            }
        }

        if (!more or left >= max_tokens) {
            left = pos;
            break;
        }

        while (more and pos <= max_tokens and pos - left < 2) {
            state.current = pos;
            more = tokenize(state);
            if (more) {
                if (state.token_vec[pos].category == t_comment) {
                    last_comment = state.token_vec[pos];
                } else {
                    last_comment.category = byte_null;
                    pos += 1;
                }
            }
        }

        if (pos - left < 2) {
            left = pos;
            continue;
        }

        const v = &state.token_vec;
        if (v[left].category == t_string and v[left + 1].category == t_string) {
            pos -= 1;
            state.stats_folds += 1;
            continue;
        } else if (v[left].category == t_semicolon and v[left + 1].category == t_semicolon) {
            pos -= 1;
            state.stats_folds += 1;
            continue;
        } else if ((v[left].category == t_operator or v[left].category == t_logic_operator) and
            (v[left + 1].isUnaryOp() or v[left + 1].category == t_sqltype))
        {
            pos -= 1;
            state.stats_folds += 1;
            left = 0;
            continue;
        } else if (v[left].category == t_lparen and v[left + 1].isUnaryOp()) {
            pos -= 1;
            state.stats_folds += 1;
            if (left > 0) left -= 1;
            continue;
        } else if (merge(state, left, left + 1)) {
            pos -= 1;
            state.stats_folds += 1;
            if (left > 0) left -= 1;
            continue;
        } else if (v[left].category == t_semicolon and v[left + 1].category == t_function and
            (v[left + 1].val[0] == 'I' or v[left + 1].val[0] == 'i') and
            (v[left + 1].val[1] == 'F' or v[left + 1].val[1] == 'f'))
        {
            v[left + 1].category = t_tsql;
            continue;
        } else if ((v[left].category == t_bareword or v[left].category == t_variable) and
            v[left + 1].category == t_lparen and
            (toUpperCmp("USER_ID", v[left].bytes()) or toUpperCmp("USER_NAME", v[left].bytes()) or
                toUpperCmp("DATABASE", v[left].bytes()) or toUpperCmp("PASSWORD", v[left].bytes()) or
                toUpperCmp("USER", v[left].bytes()) or toUpperCmp("CURRENT_USER", v[left].bytes()) or
                toUpperCmp("CURRENT_DATE", v[left].bytes()) or toUpperCmp("CURRENT_TIME", v[left].bytes()) or
                toUpperCmp("CURRENT_TIMESTAMP", v[left].bytes()) or toUpperCmp("LOCALTIME", v[left].bytes()) or
                toUpperCmp("LOCALTIMESTAMP", v[left].bytes())))
        {
            v[left].category = t_function;
            continue;
        } else if (v[left].category == t_keyword and
            (toUpperCmp("IN", v[left].bytes()) or toUpperCmp("NOT IN", v[left].bytes())))
        {
            if (v[left + 1].category == t_lparen) {
                v[left].category = t_operator;
            } else {
                v[left].category = t_bareword;
            }
            continue;
        } else if (v[left].category == t_operator and
            (toUpperCmp("LIKE", v[left].bytes()) or toUpperCmp("NOT LIKE", v[left].bytes())))
        {
            if (v[left + 1].category == t_lparen) {
                v[left].category = t_function;
            }
        } else if (v[left].category == t_sqltype and
            (v[left + 1].category == t_bareword or v[left + 1].category == t_number or
                v[left + 1].category == t_sqltype or v[left + 1].category == t_lparen or
                v[left + 1].category == t_function or v[left + 1].category == t_variable or
                v[left + 1].category == t_string))
        {
            v[left] = v[left + 1];
            pos -= 1;
            state.stats_folds += 1;
            left = 0;
            continue;
        } else if (v[left].category == t_collate and v[left + 1].category == t_bareword) {
            if (std.mem.indexOfScalar(u8, v[left + 1].bytes(), '_') != null) {
                v[left + 1].category = t_sqltype;
                left = 0;
            }
        } else if (v[left].category == t_backslash) {
            if (v[left + 1].isArithmeticOp()) {
                v[left].category = t_number;
            } else {
                v[left] = v[left + 1];
                pos -= 1;
                state.stats_folds += 1;
            }
            left = 0;
            continue;
        } else if (v[left].category == t_lparen and v[left + 1].category == t_lparen) {
            pos -= 1;
            left = 0;
            state.stats_folds += 1;
            continue;
        } else if (v[left].category == t_rparen and v[left + 1].category == t_rparen) {
            pos -= 1;
            left = 0;
            state.stats_folds += 1;
            continue;
        } else if (v[left].category == t_lbrace and v[left + 1].category == t_bareword) {
            if (v[left + 1].len == 0) {
                v[left + 1].category = t_evil;
                return left + 2;
            }
            left = 0;
            pos -= 2;
            state.stats_folds += 2;
            continue;
        } else if (v[left + 1].category == t_rbrace) {
            pos -= 1;
            left = 0;
            state.stats_folds += 1;
            continue;
        }

        while (more and pos <= max_tokens and pos - left < 3) {
            state.current = pos;
            more = tokenize(state);
            if (more) {
                if (state.token_vec[pos].category == t_comment) {
                    last_comment = state.token_vec[pos];
                } else {
                    last_comment.category = byte_null;
                    pos += 1;
                }
            }
        }

        if (pos - left < 3) {
            left = pos;
            continue;
        }

        if (v[left].category == t_number and v[left + 1].category == t_operator and v[left + 2].category == t_number) {
            pos -= 2;
            left = 0;
            continue;
        } else if (v[left].category == t_operator and v[left + 1].category != t_lparen and v[left + 2].category == t_operator) {
            pos -= 2;
            left = 0;
            continue;
        } else if (v[left].category == t_logic_operator and v[left + 2].category == t_logic_operator) {
            pos -= 2;
            left = 0;
            continue;
        } else if (v[left].category == t_variable and v[left + 1].category == t_operator and
            (v[left + 2].category == t_variable or v[left + 2].category == t_number or v[left + 2].category == t_bareword))
        {
            pos -= 2;
            left = 0;
            continue;
        } else if ((v[left].category == t_bareword or v[left].category == t_number) and
            v[left + 1].category == t_operator and
            (v[left + 2].category == t_number or v[left + 2].category == t_bareword))
        {
            pos -= 2;
            left = 0;
            continue;
        } else if ((v[left].category == t_bareword or v[left].category == t_number or
            v[left].category == t_variable or v[left].category == t_string) and
            v[left + 1].category == t_operator and std.mem.eql(u8, v[left + 1].bytes(), "::") and
            v[left + 2].category == t_sqltype)
        {
            pos -= 2;
            left = 0;
            state.stats_folds += 2;
            continue;
        } else if ((v[left].category == t_bareword or v[left].category == t_number or
            v[left].category == t_string or v[left].category == t_variable) and
            v[left + 1].category == t_comma and
            (v[left + 2].category == t_number or v[left + 2].category == t_bareword or
                v[left + 2].category == t_string or v[left + 2].category == t_variable))
        {
            pos -= 2;
            left = 0;
            continue;
        } else if ((v[left].category == t_expression or v[left].category == t_group or v[left].category == t_comma) and
            v[left + 1].isUnaryOp() and v[left + 2].category == t_lparen)
        {
            v[left + 1] = v[left + 2];
            pos -= 1;
            left = 0;
            continue;
        } else if ((v[left].category == t_keyword or v[left].category == t_expression or v[left].category == t_group) and
            v[left + 1].isUnaryOp() and
            (v[left + 2].category == t_number or v[left + 2].category == t_bareword or
                v[left + 2].category == t_variable or v[left + 2].category == t_string or v[left + 2].category == t_function))
        {
            v[left + 1] = v[left + 2];
            pos -= 1;
            left = 0;
            continue;
        } else if (v[left].category == t_comma and v[left + 1].isUnaryOp() and
            (v[left + 2].category == t_number or v[left + 2].category == t_bareword or
                v[left + 2].category == t_variable or v[left + 2].category == t_string))
        {
            v[left + 1] = v[left + 2];
            left = 0;
            pos -= 3;
            continue;
        } else if (v[left].category == t_comma and v[left + 1].isUnaryOp() and v[left + 2].category == t_function) {
            v[left + 1] = v[left + 2];
            pos -= 1;
            left = 0;
            continue;
        } else if (v[left].category == t_bareword and v[left + 1].category == t_dot and v[left + 2].category == t_bareword) {
            pos -= 2;
            left = 0;
            continue;
        } else if (v[left].category == t_expression and v[left + 1].category == t_dot and v[left + 2].category == t_bareword) {
            v[left + 1] = v[left + 2];
            pos -= 1;
            left = 0;
            continue;
        } else if (v[left].category == t_function and v[left + 1].category == t_lparen and v[left + 2].category != t_rparen) {
            if (toUpperCmp("USER", v[left].bytes())) {
                v[left].category = t_bareword;
            }
        }

        left += 1;
    }

    if (left < max_tokens and last_comment.category == t_comment) {
        state.token_vec[left] = last_comment;
        left += 1;
    }
    if (left > max_tokens) left = max_tokens;
    return left;
}

fn sqliFingerprint(state: *State, flags: i32) void {
    state.resetFlags(flags);
    const length = fold(state);

    if (length > 2 and state.token_vec[length - 1].category == t_bareword and
        state.token_vec[length - 1].str_open == byte_tick and
        state.token_vec[length - 1].len == 0 and
        state.token_vec[length - 1].str_close == byte_null)
    {
        state.token_vec[length - 1].category = t_comment;
    }

    var i: usize = 0;
    while (i < length) : (i += 1) {
        const c = state.token_vec[i].category;
        if (c == t_evil) {
            state.fingerprint[0] = t_evil;
            state.fingerprint_len = 1;
            state.token_vec[0].category = t_evil;
            state.token_vec[0].assign(t_evil, state.token_vec[0].pos, 1, "X");
            return;
        }
        state.fingerprint[i] = c;
    }
    state.fingerprint_len = length;
}

fn blacklist(state: *State) bool {
    const length = state.fingerprint_len;
    if (length < 1) return false;
    var buf: [max_tokens + 1]u8 = undefined;
    buf[0] = '0';
    var i: usize = 0;
    while (i < length) : (i += 1) {
        var ch = state.fingerprint[i];
        if (ch >= 'a' and ch <= 'z') ch -= 0x20;
        buf[i + 1] = ch;
    }
    const fp = buf[0 .. length + 1];
    const val = data.lookupKeyword(fp);
    return val == t_fingerprint;
}

fn notWhitelist(state: *State) bool {
    const length = state.fingerprint_len;

    if (length > 1 and state.fingerprint[length - 1] == t_comment) {
        if (std.mem.indexOf(u8, state.input, "sp_password") != null) return true;
    }

    switch (length) {
        2 => {
            if (state.fingerprint[1] == t_union) {
                return state.stats_tokens != 2;
            }
            if (state.token_vec[1].val[0] == '#') return false;
            if (state.token_vec[0].category == t_bareword and state.token_vec[1].category == t_comment and
                state.token_vec[1].val[0] != '/') return false;
            if (state.token_vec[0].category == t_number and state.token_vec[1].category == t_comment and
                state.token_vec[1].val[0] != '/') return true;
            if (state.token_vec[0].category == t_number and state.token_vec[1].category == t_comment) {
                if (state.stats_tokens > 2) return true;
                const ch = state.input[state.token_vec[0].len];
                if (ch <= 32) return true;
                if (ch == '/' and state.input[state.token_vec[0].len + 1] == '*') return true;
                if (ch == '-' and state.input[state.token_vec[0].len + 1] == '-') return true;
                return false;
            }
            if (state.token_vec[1].len > 2 and state.token_vec[1].val[0] == '-') return false;
        },
        3 => {
            const fp = state.fingerprint[0..length];
            if (std.mem.eql(u8, fp, "sos") or std.mem.eql(u8, fp, "s&s")) {
                if (state.token_vec[0].str_open == byte_null and
                    state.token_vec[2].str_close == byte_null and
                    state.token_vec[0].str_close == state.token_vec[2].str_open) return true;
                return false;
            } else if (std.mem.eql(u8, fp, "s&n") or std.mem.eql(u8, fp, "n&1") or
                std.mem.eql(u8, fp, "1&1") or std.mem.eql(u8, fp, "1&v") or std.mem.eql(u8, fp, "1&s"))
            {
                if (state.stats_tokens == 3) return false;
            }
            if (state.token_vec[1].category == t_keyword and
                (state.token_vec[1].len < 5 or !toUpperCmp("INTO", state.token_vec[1].val[0..4]))) return false;
        },
        else => {},
    }
    return true;
}

fn checkFingerprint(state: *State) bool {
    return blacklist(state) and notWhitelist(state);
}

fn reparseAsMySQL(state: *State) bool {
    return state.stats_comment_ddx != 0 or state.stats_comment_hash != 0;
}

fn check(state: *State) bool {
    if (state.input.len == 0) return false;

    sqliFingerprint(state, flag_quote_none | flag_sql_ansi);
    if (lookupWordState(state, lookup_fingerprint, state.fingerprint[0..state.fingerprint_len]) != byte_null) {
        return true;
    } else if (reparseAsMySQL(state)) {
        sqliFingerprint(state, flag_quote_none | flag_sql_mysql);
        if (lookupWordState(state, lookup_fingerprint, state.fingerprint[0..state.fingerprint_len]) != byte_null) return true;
    }

    if (std.mem.indexOfScalar(u8, state.input, byte_single) != null) {
        sqliFingerprint(state, flag_quote_single | flag_sql_ansi);
        if (lookupWordState(state, lookup_fingerprint, state.fingerprint[0..state.fingerprint_len]) != byte_null) {
            return true;
        } else if (reparseAsMySQL(state)) {
            sqliFingerprint(state, flag_quote_single | flag_sql_mysql);
            if (lookupWordState(state, lookup_fingerprint, state.fingerprint[0..state.fingerprint_len]) != byte_null) return true;
        }
    }

    if (std.mem.indexOfScalar(u8, state.input, byte_double) != null) {
        sqliFingerprint(state, flag_quote_double | flag_sql_mysql);
        if (lookupWordState(state, lookup_fingerprint, state.fingerprint[0..state.fingerprint_len]) != byte_null) return true;
    }

    return false;
}

/// Detect SQL injection using reusable caller-owned state. Returns whether the
/// input is SQLi and, when it is, the matched libinjection fingerprint.
pub fn detect(input: []const u8, state: *State) Result {
    state.init(input, 0);
    const is_sqli = check(state);
    var result = Result{ .is_sqli = is_sqli, .fingerprint = @splat(0), .fingerprint_len = 0 };
    if (is_sqli) {
        const n = @min(state.fingerprint_len, fingerprint_capacity);
        @memcpy(result.fingerprint[0..n], state.fingerprint[0..n]);
        result.fingerprint_len = @intCast(n);
    }
    return result;
}

/// Fold `input` and format each resulting token as libinjection's test driver
/// does (`category value`, one per line), for the differential folding corpus.
pub fn formatFolding(input: []const u8, state: *State, out: []u8) []const u8 {
    state.init(input, flag_quote_none | flag_sql_ansi);
    const n = fold(state);
    var w: usize = 0;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const tok = &state.token_vec[i];
        if (w != 0) {
            out[w] = '\n';
            w += 1;
        }
        out[w] = tok.category;
        w += 1;
        out[w] = ' ';
        w += 1;
        if (tok.category == t_string) {
            if (tok.str_open != 0) {
                out[w] = tok.str_open;
                w += 1;
            }
            @memcpy(out[w .. w + tok.len], tok.val[0..tok.len]);
            w += tok.len;
            if (tok.str_close != 0) {
                out[w] = tok.str_close;
                w += 1;
            }
        } else if (tok.category == t_variable) {
            if (tok.count == 1) {
                out[w] = '@';
                w += 1;
            } else if (tok.count == 2) {
                out[w] = '@';
                out[w + 1] = '@';
                w += 2;
            }
            if (tok.str_open != 0) {
                out[w] = tok.str_open;
                w += 1;
            }
            @memcpy(out[w .. w + tok.len], tok.val[0..tok.len]);
            w += tok.len;
            if (tok.str_close != 0) {
                out[w] = tok.str_close;
                w += 1;
            }
        } else {
            @memcpy(out[w .. w + tok.len], tok.val[0..tok.len]);
            w += tok.len;
        }
    }
    return out[0..w];
}

test "detects representative SQL injection payloads" {
    var state: State = .{};
    try std.testing.expect(detect("-1' and 1=1 union/* foo */select load_file('/etc/passwd')--", &state).is_sqli);
    try std.testing.expect(detect("1 UNION SELECT password FROM users", &state).is_sqli);
    try std.testing.expect(detect("' OR '1'='1", &state).is_sqli);
    try std.testing.expect(detect("admin'--", &state).is_sqli);
    try std.testing.expect(detect("1; DROP TABLE users", &state).is_sqli);
}

test "does not flag ordinary values" {
    var state: State = .{};
    try std.testing.expect(!detect("", &state).is_sqli);
    try std.testing.expect(!detect("alice@example.com", &state).is_sqli);
    try std.testing.expect(!detect("foo 'bar' \"zap\"", &state).is_sqli);
    try std.testing.expect(!detect("just a normal sentence", &state).is_sqli);
}

test "exposes the matched fingerprint" {
    var state: State = .{};
    const result = detect("1 UNION SELECT password FROM users", &state);
    try std.testing.expect(result.is_sqli);
    try std.testing.expect(result.fingerprint_len > 0);
}
