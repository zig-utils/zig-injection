//! Allocation-free cross-site-scripting detection.
//!
//! A faithful Zig port of libinjection-go v0.3.2 (`xss.go`, `html5.go`,
//! `xss_helpers.go`). It drives an HTML5 tokenizer over the input in five
//! parsing contexts and flags known-dangerous doctypes, tags, attributes,
//! attribute URLs, styles, and comment forms. The blacklist tables live in
//! `xss_data.zig`. Detection is deterministic, reads no memory beyond the
//! input, and performs no allocation.

const std = @import("std");
const data = @import("xss_data.zig");

pub const AttributeType = enum(u8) {
    none,
    black,
    attr_url,
    style,
    attr_indirect,
};

const TokenType = enum {
    data_text,
    tag_name_open,
    tag_name_close,
    tag_name_self_close,
    tag_data,
    tag_close,
    attr_name,
    attr_value,
    tag_comment,
    doc_type,
};

/// The five HTML5 parsing contexts libinjection reparses the input under.
pub const Flags = enum {
    data_state,
    value_no_quote,
    value_single_quote,
    value_double_quote,
    value_back_quote,
};

const max_normalized_token_len = 64;

const State = enum {
    eof,
    data,
    tag_open,
    end_tag_open,
    tag_name,
    tag_name_close,
    markup_declaration_open,
    doctype,
    cdata,
    comment,
    bogus_comment,
    bogus_comment2,
    self_closing_start_tag,
    before_attribute_name,
    attribute_name,
    after_attribute_name,
    before_attribute_value,
    attribute_value_no_quote,
    attribute_value_single_quote,
    attribute_value_double_quote,
    attribute_value_back_quote,
    after_attribute_value_quoted,
};

const H5State = struct {
    s: []const u8,
    pos: usize = 0,
    is_close: bool = false,
    state: State,
    token: []const u8 = "",
    token_type: TokenType = .data_text,

    fn init(input: []const u8, flags: Flags) H5State {
        return .{
            .s = input,
            .state = switch (flags) {
                .data_state => .data,
                .value_no_quote => .before_attribute_name,
                .value_single_quote => .attribute_value_single_quote,
                .value_double_quote => .attribute_value_double_quote,
                .value_back_quote => .attribute_value_back_quote,
            },
        };
    }

    fn setToken(self: *H5State, start: usize, len: usize, token_type: TokenType) void {
        self.token = self.s[start .. start + len];
        self.token_type = token_type;
    }

    fn next(self: *H5State) bool {
        return switch (self.state) {
            .eof => false,
            .data => self.stateData(),
            .tag_open => self.stateTagOpen(),
            .end_tag_open => self.stateEndTagOpen(),
            .tag_name => self.stateTagName(),
            .tag_name_close => self.stateTagNameClose(),
            .markup_declaration_open => self.stateMarkupDeclarationOpen(),
            .doctype => self.stateDoctype(),
            .cdata => self.stateCData(),
            .comment => self.stateComment(),
            .bogus_comment => self.stateBogusComment(),
            .bogus_comment2 => self.stateBogusComment2(),
            .self_closing_start_tag => self.stateSelfClosingStartTag(),
            .before_attribute_name => self.stateBeforeAttributeName(),
            .attribute_name => self.stateAttributeName(),
            .after_attribute_name => self.stateAfterAttributeName(),
            .before_attribute_value => self.stateBeforeAttributeValue(),
            .attribute_value_no_quote => self.stateAttributeValueNoQuote(),
            .attribute_value_single_quote => self.stateAttributeValueQuote('\''),
            .attribute_value_double_quote => self.stateAttributeValueQuote('"'),
            .attribute_value_back_quote => self.stateAttributeValueQuote('`'),
            .after_attribute_value_quoted => self.stateAfterAttributeValueQuotedState(),
        };
    }

    /// Returns the next non-whitespace byte, or null at end of input.
    fn skipWhite(self: *H5State) ?u8 {
        while (self.pos < self.s.len) {
            const ch = self.s[self.pos];
            switch (ch) {
                0x00, 0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D => self.pos += 1,
                else => return ch,
            }
        }
        return null;
    }

    fn stateData(self: *H5State) bool {
        if (indexRel(self.s, self.pos, '<')) |index| {
            self.setToken(self.pos, index, .data_text);
            self.pos = self.pos + index + 1;
            self.state = .tag_open;
            if (index == 0) return self.stateTagOpen();
        } else {
            self.setToken(self.pos, self.s.len - self.pos, .data_text);
            self.state = .eof;
            if (self.token.len == 0) return false;
        }
        return true;
    }

    fn stateTagOpen(self: *H5State) bool {
        if (self.pos >= self.s.len) return false;
        const ch = self.s[self.pos];
        switch (ch) {
            '!' => {
                self.pos += 1;
                return self.stateMarkupDeclarationOpen();
            },
            '/' => {
                self.pos += 1;
                self.is_close = true;
                return self.stateEndTagOpen();
            },
            '?' => {
                self.pos += 1;
                return self.stateBogusComment();
            },
            '%' => {
                self.pos += 1;
                return self.stateBogusComment2();
            },
            'a'...'z', 'A'...'Z', 0 => return self.stateTagName(),
            else => {
                if (self.pos == 0) return self.stateData();
                self.setToken(self.pos - 1, 1, .data_text);
                self.state = .data;
                return true;
            },
        }
    }

    fn stateEndTagOpen(self: *H5State) bool {
        if (self.pos >= self.s.len) return false;
        const ch = self.s[self.pos];
        if (ch == '>') return self.stateData();
        if ((ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z')) return self.stateTagName();
        self.is_close = false;
        return self.stateBogusComment();
    }

    fn stateTagName(self: *H5State) bool {
        var pos = self.pos;
        while (pos < self.s.len) {
            const ch = self.s[pos];
            if (ch == 0) {
                pos += 1;
            } else if (isH5White(ch)) {
                self.setToken(self.pos, pos - self.pos, .tag_name_open);
                self.pos = pos + 1;
                self.state = .before_attribute_name;
                return true;
            } else if (ch == '/') {
                self.setToken(self.pos, pos - self.pos, .tag_name_open);
                self.pos = pos + 1;
                self.state = .self_closing_start_tag;
                return true;
            } else if (ch == '>') {
                if (self.is_close) {
                    self.setToken(self.pos, pos - self.pos, .tag_close);
                    self.pos = pos + 1;
                    self.is_close = false;
                    self.state = .data;
                } else {
                    self.setToken(self.pos, pos - self.pos, .tag_name_open);
                    self.pos = pos;
                    self.state = .tag_name_close;
                }
                return true;
            } else {
                pos += 1;
            }
        }
        self.setToken(self.pos, self.s.len - self.pos, .tag_name_open);
        self.state = .eof;
        return true;
    }

    fn stateTagNameClose(self: *H5State) bool {
        self.is_close = false;
        self.setToken(self.pos, 1, .tag_name_close);
        self.pos += 1;
        self.state = if (self.pos < self.s.len) .data else .eof;
        return true;
    }

    fn stateMarkupDeclarationOpen(self: *H5State) bool {
        const remaining = self.s.len - self.pos;
        if (remaining >= 7 and asciiEqualFold(self.s[self.pos .. self.pos + 7], "doctype")) {
            return self.stateDoctype();
        }
        if (remaining >= 7 and std.mem.eql(u8, self.s[self.pos .. self.pos + 7], "[CDATA[")) {
            self.pos += 7;
            return self.stateCData();
        }
        if (remaining >= 2 and std.mem.eql(u8, self.s[self.pos .. self.pos + 2], "--")) {
            self.pos += 2;
            return self.stateComment();
        }
        return self.stateBogusComment();
    }

    fn stateDoctype(self: *H5State) bool {
        const start = self.pos;
        if (indexRel(self.s, self.pos, '>')) |index| {
            self.state = .data;
            self.setToken(start, index, .doc_type);
            self.pos = self.pos + index + 1;
        } else {
            self.state = .eof;
            self.setToken(start, self.s.len - self.pos, .doc_type);
        }
        return true;
    }

    fn stateCData(self: *H5State) bool {
        var pos = self.pos;
        while (true) {
            const abs = std.mem.indexOfScalarPos(u8, self.s, pos, ']');
            if (abs == null or self.pos + (abs.? - pos) + 3 > self.s.len) {
                self.state = .eof;
                self.setToken(self.pos, self.s.len - self.pos, .data_text);
                return true;
            }
            const index = abs.? - pos;
            if (self.s[pos + index + 1] == ']' and self.s[pos + index + 2] == '>') {
                self.state = .data;
                self.setToken(self.pos, pos + index - self.pos, .data_text);
                self.pos = pos + index + 3;
                return true;
            }
            pos = pos + index + 1;
        }
    }

    fn stateComment(self: *H5State) bool {
        var pos = self.pos;
        while (true) {
            const abs = std.mem.indexOfScalarPos(u8, self.s, pos, '-');
            if (abs == null or self.pos + (abs.? - pos) + 3 > self.s.len) {
                self.state = .eof;
                self.setToken(self.pos, self.s.len - self.pos, .tag_comment);
                return true;
            }
            const index = abs.? - pos;
            var offset: usize = 1;
            while (pos + index + offset < self.s.len and self.s[pos + index + offset] == 0x00) offset += 1;
            if (pos + index + offset == self.s.len) {
                self.state = .eof;
                self.setToken(self.pos, self.s.len - self.pos, .tag_comment);
                return true;
            }
            const ch = self.s[pos + index + offset];
            if (ch != '-' and ch != '!') {
                pos = pos + index + 1;
                continue;
            }
            offset += 1;
            if (pos + index + offset == self.s.len) {
                self.state = .eof;
                self.setToken(self.pos, self.s.len - self.pos, .tag_comment);
                return true;
            }
            if (self.s[pos + index + offset] != '>') {
                pos = pos + index + 1;
                continue;
            }
            offset += 1;
            self.setToken(self.pos, index + pos - self.pos, .tag_comment);
            self.pos = pos + index + offset;
            self.state = .data;
            return true;
        }
    }

    fn stateBogusComment(self: *H5State) bool {
        if (indexRel(self.s, self.pos, '>')) |index| {
            self.setToken(self.pos, index, .tag_comment);
            self.pos = self.pos + index + 1;
            self.state = .data;
        } else {
            self.setToken(self.pos, self.s.len - self.pos, .tag_comment);
            self.pos = self.s.len;
            self.state = .eof;
        }
        return true;
    }

    fn stateBogusComment2(self: *H5State) bool {
        var pos = self.pos;
        while (true) {
            const abs = std.mem.indexOfScalarPos(u8, self.s, pos, '%');
            if (abs == null or (abs.? - pos) + pos + 1 >= self.s.len) {
                self.setToken(self.pos, self.s.len - self.pos, .tag_comment);
                self.pos = self.s.len;
                self.state = .eof;
                return true;
            }
            const index = abs.? - pos;
            if (self.s[self.pos + index + 1] != '>') {
                pos = pos + index + 1;
                continue;
            }
            self.setToken(self.pos, index, .tag_comment);
            self.pos = pos + index + 2;
            self.state = .data;
            return true;
        }
    }

    fn stateSelfClosingStartTag(self: *H5State) bool {
        if (self.pos >= self.s.len) return false;
        const ch = self.s[self.pos];
        if (ch == '>') {
            self.setToken(self.pos - 1, 2, .tag_name_self_close);
            self.state = .data;
            self.pos += 1;
            return true;
        }
        return self.stateBeforeAttributeName();
    }

    fn stateBeforeAttributeName(self: *H5State) bool {
        while (self.pos < self.s.len) {
            const ch = self.skipWhite() orelse return false;
            switch (ch) {
                '/' => {
                    self.pos += 1;
                    if (self.pos < self.s.len and self.s[self.pos] != '>') continue;
                    return self.stateSelfClosingStartTag();
                },
                '>' => {
                    self.state = .data;
                    self.setToken(self.pos, 1, .tag_name_close);
                    self.pos += 1;
                    return true;
                },
                else => return self.stateAttributeName(),
            }
        }
        return false;
    }

    fn stateAttributeName(self: *H5State) bool {
        var pos = self.pos + 1;
        while (pos < self.s.len) {
            const ch = self.s[pos];
            if (isH5White(ch)) {
                self.setToken(self.pos, pos - self.pos, .attr_name);
                self.state = .after_attribute_name;
                self.pos = pos + 1;
                return true;
            } else if (ch == '/') {
                self.setToken(self.pos, pos - self.pos, .attr_name);
                self.state = .self_closing_start_tag;
                self.pos = pos + 1;
                return true;
            } else if (ch == '=') {
                self.setToken(self.pos, pos - self.pos, .attr_name);
                self.state = .before_attribute_value;
                self.pos = pos + 1;
                return true;
            } else if (ch == '>') {
                self.setToken(self.pos, pos - self.pos, .attr_name);
                self.state = .tag_name_close;
                self.pos = pos;
                return true;
            } else {
                pos += 1;
            }
        }
        self.setToken(self.pos, self.s.len - self.pos, .attr_name);
        self.state = .eof;
        self.pos = self.s.len;
        return true;
    }

    fn stateAfterAttributeName(self: *H5State) bool {
        const ch = self.skipWhite() orelse return false;
        switch (ch) {
            '/' => {
                self.pos += 1;
                return self.stateSelfClosingStartTag();
            },
            '=' => {
                self.pos += 1;
                return self.stateBeforeAttributeValue();
            },
            '>' => return self.stateTagNameClose(),
            else => return self.stateAttributeName(),
        }
    }

    fn stateBeforeAttributeValue(self: *H5State) bool {
        const ch = self.skipWhite() orelse {
            self.state = .eof;
            return false;
        };
        switch (ch) {
            '"' => return self.stateAttributeValueQuote('"'),
            '\'' => return self.stateAttributeValueQuote('\''),
            '`' => return self.stateAttributeValueQuote('`'),
            else => return self.stateAttributeValueNoQuote(),
        }
    }

    fn stateAttributeValueNoQuote(self: *H5State) bool {
        var pos = self.pos;
        while (pos < self.s.len) {
            const ch = self.s[pos];
            if (isH5White(ch)) {
                self.setToken(self.pos, pos - self.pos, .attr_value);
                self.pos = pos + 1;
                self.state = .before_attribute_name;
                return true;
            } else if (ch == '>') {
                self.setToken(self.pos, pos - self.pos, .attr_value);
                self.pos = pos;
                self.state = .tag_name_close;
                return true;
            }
            pos += 1;
        }
        self.state = .eof;
        self.setToken(self.pos, self.s.len - self.pos, .attr_value);
        return true;
    }

    fn stateAttributeValueQuote(self: *H5State, ch: u8) bool {
        // Skip the initial quote in the normal case, but not when we started in
        // a non-data quote state at position 0.
        if (self.pos > 0) self.pos += 1;
        if (std.mem.indexOfScalarPos(u8, self.s, self.pos, ch)) |abs| {
            const index = abs - self.pos;
            self.setToken(self.pos, index, .attr_value);
            self.state = .after_attribute_value_quoted;
            self.pos += index + 1;
        } else {
            self.setToken(self.pos, self.s.len - self.pos, .attr_value);
            self.state = .eof;
        }
        return true;
    }

    fn stateAfterAttributeValueQuotedState(self: *H5State) bool {
        if (self.pos >= self.s.len) return false;
        const ch = self.s[self.pos];
        if (isH5White(ch)) {
            self.pos += 1;
            return self.stateBeforeAttributeName();
        } else if (ch == '/') {
            self.pos += 1;
            return self.stateSelfClosingStartTag();
        } else if (ch == '>') {
            self.setToken(self.pos, 1, .tag_name_close);
            self.pos += 1;
            self.state = .data;
            return true;
        }
        return self.stateBeforeAttributeName();
    }
};

/// Go `strings.IndexByte(s[pos:], needle)`: the index relative to `pos`.
fn indexRel(s: []const u8, pos: usize, needle: u8) ?usize {
    const abs = std.mem.indexOfScalarPos(u8, s, pos, needle) orelse return null;
    return abs - pos;
}

fn isH5White(ch: u8) bool {
    return ch == '\n' or ch == '\t' or ch == 0x0B or ch == 0x0C or ch == '\r' or ch == ' ';
}

fn asciiEqualFold(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ca_in, cb_in| {
        var ca = ca_in;
        var cb = cb_in;
        if (ca >= 'A' and ca <= 'Z') ca += 0x20;
        if (cb >= 'A' and cb <= 'Z') cb += 0x20;
        if (ca != cb) return false;
    }
    return true;
}

const Normalized = struct { bytes: []const u8, truncated: bool };

fn upperRemoveNulls(buf: []u8, s: []const u8) Normalized {
    var n: usize = 0;
    var truncated = false;
    for (s) |c_in| {
        var c = c_in;
        if (c == 0) continue;
        if (n == buf.len) {
            truncated = true;
            break;
        }
        if (c >= 'a' and c <= 'z') c -= 0x20;
        buf[n] = c;
        n += 1;
    }
    return .{ .bytes = buf[0..n], .truncated = truncated };
}

fn isBlackTag(s: []const u8) bool {
    if (s.len < 3) return false;
    var buf: [max_normalized_token_len]u8 = undefined;
    const norm = upperRemoveNulls(&buf, s);
    if (norm.truncated) return false;
    for (data.black_tags) |tag| {
        if (std.mem.eql(u8, norm.bytes, tag)) return true;
    }
    const n = norm.bytes;
    if (n.len >= 3 and ((n[0] == 'S' and n[1] == 'V' and n[2] == 'G') or
        (n[0] == 'X' and n[1] == 'S' and n[2] == 'L'))) return true;
    return false;
}

fn isBlackAttr(s: []const u8) AttributeType {
    var buf: [max_normalized_token_len]u8 = undefined;
    const norm = upperRemoveNulls(&buf, s);
    if (norm.truncated) return .none;
    const n = norm.bytes;
    if (n.len < 2) return .none;

    if (n.len >= 5) {
        if (std.mem.eql(u8, n, "XMLNS") or std.mem.eql(u8, n, "XLINK")) return .black;
        if (n[0] == 'O' and n[1] == 'N') {
            const event_name = n[2..];
            for (data.black_events) |event| {
                if (std.mem.eql(u8, event_name, event.name)) return event.attribute_type;
            }
        }
    }
    for (data.blacks) |black| {
        if (std.mem.eql(u8, n, black.name)) return black.attribute_type;
    }
    return .none;
}

fn hexVal(ch: u8) u16 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => 256,
    };
}

const Decoded = struct { val: i32, consumed: usize };

fn htmlDecodeByteAt(s: []const u8) Decoded {
    if (s.len == 0) return .{ .val = -1, .consumed = 0 };
    if (s[0] != '&' or s.len < 2) return .{ .val = s[0], .consumed = 1 };
    if (s[1] != '#' or s.len < 3) return .{ .val = '&', .consumed = 1 };

    if (s[2] == 'x' or s[2] == 'X') {
        if (s.len < 4) return .{ .val = '&', .consumed = 1 };
        var ch = hexVal(s[3]);
        if (ch == 256) return .{ .val = '&', .consumed = 1 };
        var val: i32 = ch;
        var i: usize = 4;
        while (i < s.len) : (i += 1) {
            if (s[i] == ';') return .{ .val = val, .consumed = i + 1 };
            ch = hexVal(s[i]);
            if (ch == 256) return .{ .val = val, .consumed = i };
            val = val * 16 + ch;
            if (val > 0x1000FF) return .{ .val = '&', .consumed = 1 };
        }
        return .{ .val = val, .consumed = i };
    }

    var i: usize = 2;
    if (s[i] < '0' or s[i] > '9') return .{ .val = '&', .consumed = 1 };
    var val: i32 = s[i] - '0';
    i += 1;
    while (i < s.len) : (i += 1) {
        if (s[i] == ';') return .{ .val = val, .consumed = i + 1 };
        if (s[i] < '0' or s[i] > '9') return .{ .val = val, .consumed = i };
        val = val * 10 + (s[i] - '0');
        if (val > 0x1000FF) return .{ .val = '&', .consumed = 1 };
    }
    return .{ .val = val, .consumed = i };
}

/// Whether the HTML-encoded `b` starts with the uppercase ASCII prefix `a`
/// (case-insensitive), ignoring leading whitespace/control bytes and embedded
/// NUL and vertical-tab bytes.
fn htmlEncodeStartsWith(a: []const u8, b: []const u8) bool {
    var first = true;
    var pos: usize = 0;
    var ai: usize = 0;
    while (pos < b.len) {
        const decoded = htmlDecodeByteAt(b[pos..]);
        if (decoded.consumed == 0) break;
        pos += decoded.consumed;
        var cb = decoded.val;

        if (first and cb <= 32) continue;
        first = false;
        if (cb == 0 or cb == 10) continue;
        if (cb >= 'a' and cb <= 'z') cb -= 0x20;
        const ch: u8 = @truncate(@as(u32, @bitCast(cb)));

        if (ai >= a.len) return true;
        if (ch != a[ai]) return false;
        ai += 1;
    }
    return ai >= a.len;
}

fn isBlackURL(s: []const u8) bool {
    const urls = [_][]const u8{ "DATA", "VIEW-SOURCE", "VBSCRIPT", "JAVA" };
    // Skip leading control and high-bit bytes (byte-oriented; matches the
    // ASCII intent of libinjection's TrimLeftFunc(r <= 32 || r >= 127)).
    var start: usize = 0;
    while (start < s.len and (s[start] <= 32 or s[start] >= 127)) start += 1;
    const trimmed = s[start..];
    for (urls) |url| {
        if (htmlEncodeStartsWith(url, trimmed)) return true;
    }
    return false;
}

fn isXSS(input: []const u8, flags: Flags) bool {
    var h5 = H5State.init(input, flags);
    var attr: AttributeType = .none;
    while (h5.next()) {
        if (h5.token_type != .attr_value) attr = .none;
        switch (h5.token_type) {
            .doc_type => return true,
            .tag_name_open => {
                if (isBlackTag(h5.token)) return true;
            },
            .attr_name => attr = isBlackAttr(h5.token),
            .attr_value => {
                switch (attr) {
                    .none => {},
                    .black => return true,
                    .attr_url => {
                        if (isBlackURL(h5.token)) return true;
                    },
                    .style => return true,
                    .attr_indirect => {
                        if (isBlackAttr(h5.token) == .black) return true;
                    },
                }
                attr = .none;
            },
            .tag_comment => {
                if (std.mem.indexOfScalar(u8, h5.token, '`') != null) return true;
                if (h5.token.len > 3) {
                    if (h5.token[0] == '[' and
                        (h5.token[1] == 'I' or h5.token[1] == 'i') and
                        (h5.token[2] == 'F' or h5.token[2] == 'f')) return true;
                    if ((h5.token[0] == 'X' or h5.token[0] == 'x') and
                        (h5.token[1] == 'M' or h5.token[1] == 'm') and
                        (h5.token[2] == 'L' or h5.token[2] == 'l')) return true;
                }
                if (h5.token.len > 5) {
                    var buf: [6]u8 = undefined;
                    const norm = upperRemoveNulls(&buf, h5.token[0..6]);
                    if (norm.bytes.len == 6 and
                        (std.mem.eql(u8, norm.bytes, "IMPORT") or std.mem.eql(u8, norm.bytes, "ENTITY"))) return true;
                }
            },
            else => {},
        }
    }
    return false;
}

/// Whether `input` contains cross-site scripting, checked across all five
/// HTML5 parsing contexts libinjection reparses under.
pub fn detect(input: []const u8) bool {
    return isXSS(input, .data_state) or
        isXSS(input, .value_no_quote) or
        isXSS(input, .value_single_quote) or
        isXSS(input, .value_double_quote) or
        isXSS(input, .value_back_quote);
}

test "detects representative XSS payloads" {
    try std.testing.expect(detect("<script>alert(1)</script>"));
    try std.testing.expect(detect("<IMG SRC=javascript:alert('XSS')>"));
    try std.testing.expect(detect("<a href=\"javascript:alert(1)\">x</a>"));
    try std.testing.expect(detect("<div onmouseover=alert(1)>"));
    try std.testing.expect(detect("<iframe src=data:text/html,<script>alert(1)</script>>"));
    try std.testing.expect(detect("<svg/onload=alert(1)>"));
    try std.testing.expect(detect("<!DOCTYPE html>"));
}

test "does not flag ordinary values" {
    try std.testing.expect(!detect(""));
    try std.testing.expect(!detect("hello world"));
    try std.testing.expect(!detect("1 < 2 and 3 > 2"));
    try std.testing.expect(!detect("just a normal sentence"));
    try std.testing.expect(!detect("price: $5 (each)"));
}

test "matches the pinned libinjection XSS differential vectors" {
    const Vector = struct { input: []const u8, is_xss: bool };
    const vectors = [_]Vector{
        .{ .input = "<script>alert(1);</script>", .is_xss = true },
        .{ .input = "><script>alert(1);</script>", .is_xss = true },
        .{ .input = "x ><script>alert(1);</script>", .is_xss = true },
        .{ .input = "' ><script>alert(1);</script>", .is_xss = true },
        .{ .input = "\"><script>alert(1);</script>", .is_xss = true },
        .{ .input = "red;</style><script>alert(1);</script>", .is_xss = true },
        .{ .input = "red;}</style><script>alert(1);</script>", .is_xss = true },
        .{ .input = "red;\"/><script>alert(1);</script>", .is_xss = true },
        .{ .input = "');}</style><script>alert(1);</script>", .is_xss = true },
        .{ .input = "onerror=alert(1)>", .is_xss = true },
        .{ .input = "x onerror=alert(1);>", .is_xss = true },
        .{ .input = "x' onerror=alert(1);>", .is_xss = true },
        .{ .input = "x\" onerror=alert(1);>", .is_xss = true },
        .{ .input = "<a href=\"javascript:alert(1)\">", .is_xss = true },
        .{ .input = "<a href='javascript:alert(1)'>", .is_xss = true },
        .{ .input = "<a href=javascript:alert(1)>", .is_xss = true },
        .{ .input = "<a href  =   javascript:alert(1); >", .is_xss = true },
        .{ .input = "<a href=\"  javascript:alert(1);\" >", .is_xss = true },
        .{ .input = "<a href=\"JAVASCRIPT:alert(1);\" >", .is_xss = true },
        .{ .input = "<style>@keyframes x{}</style><xss style=\"animation-name:x\" onanimationstart=\"alert(1)\"></xss>", .is_xss = true },
        .{ .input = "<noembed><img title=\"</noembed><img src onerror=alert(1)>\"></noembed>", .is_xss = true },
        .{ .input = "javascript:/*--></title></style></textarea></script></xmp><svg/onload='+/\"/+/onmouseover=1/+/[*/[]/+alert(1)//'>", .is_xss = true },
        .{ .input = "<xss class=progress-bar-animated onanimationstart=alert(1)>", .is_xss = true },
        .{ .input = "<button popovertarget=x>Click me</button><xss ontoggle=alert(1) popover id=x>XSS</xss>", .is_xss = true },
        .{ .input = "<HTML xmlns:xss><?import namespace=\"xss\" implementation=\"%(htc)s\"><xss:xss>XSS</xss:xss></HTML>\"\"\",\"XML namespace.\"),(\"\"\"<XML ID=\"xss\"><I><B>&lt;IMG SRC=\"javas<!-- -->cript:javascript:alert(1)\"&gt;</B></I></XML><SPAN DATASRC=\"#xss\" DATAFLD=\"B\" DATAFORMATAS=\"HTML\"></SPAN>", .is_xss = true },
        .{ .input = "<img onauxclick=alert(1)>", .is_xss = true },
        .{ .input = "<img onpagereveal=alert(1)>", .is_xss = true },
        .{ .input = "<img onpageswap=alert(1)>", .is_xss = true },
        .{ .input = "<img onscrollsnapchange=alert(1)>", .is_xss = true },
        .{ .input = "<img onscrollsnapchanging=alert(1)>", .is_xss = true },
        .{ .input = "<!--xml -->", .is_xss = true },
        .{ .input = "<!--xmlfoo-->", .is_xss = true },
        .{ .input = "<!--xml:namespace-->", .is_xss = true },
        .{ .input = "<!--XML -->", .is_xss = true },
        .{ .input = "<svg>", .is_xss = true },
        .{ .input = "<svg onload=alert(1)>", .is_xss = true },
        .{ .input = "<svganimate>", .is_xss = true },
        .{ .input = "<!--xml-->", .is_xss = false },
        .{ .input = "<!--?xml -->", .is_xss = false },
        .{ .input = "<!--axml -->", .is_xss = false },
        .{ .input = "myvar=onfoobar==", .is_xss = false },
        .{ .input = "onY29va2llcw==", .is_xss = false },
        .{ .input = "=<a href=\"https://data\">", .is_xss = false },
        .{ .input = "<a href=\"https://github.com/Simbiat/database\">", .is_xss = false },
    };
    for (vectors) |vector| {
        std.testing.expectEqual(vector.is_xss, detect(vector.input)) catch |err| {
            std.debug.print("XSS mismatch for [{s}] expected {}\n", .{ vector.input, vector.is_xss });
            return err;
        };
    }
}
