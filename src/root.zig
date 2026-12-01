//! Genereate, read and validate
//! [BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
//! Seed Phrases.

/// Choose a valid word length from these options.
/// 12, 15, 18, 21, and 24 are valid word lengths.
//
// Mathematically the above word lengths divide
// evenly into 8 and 11.
//
// Divisible by 8 to support entropy/key sizes of
// 128, 160, 192, 224, or 256.
//
// Divisble by 11 to index into the list of
// 2048 words in the word list.
//
//  Words  ENT  CS Total
//
//   12    128  4  132
//   15    160  5  165
//   18    192  6  198
//   21    224  7  231
//   24    256  8  264
pub const PhraseLength = enum(u8) {
    length_12 = 12,
    length_15 = 15,
    length_18 = 18,
    length_21 = 21,
    length_24 = 24,

    // Each valid phrase length represents a fixed number of entropy bytes.
    pub fn entropyLength(self: PhraseLength) usize {
        return switch (self) {
            .length_12 => 16,
            .length_15 => 20,
            .length_18 => 24,
            .length_21 => 28,
            .length_24 => 32,
        };
    }
};

const Error = error{
    InvalidPhrase,
    InvalidPhraseLength,
    InvalidEntropyLength,
    UnknownWord,
};

/// Validate and return the number of words
/// requested for the phrase length.
/// Returns InvalidPhraseLength if the number
/// is not valid.
pub fn intToPhraseLength(length: usize) !PhraseLength {
    return switch (length) {
        12 => .length_12,
        15 => .length_15,
        18 => .length_18,
        21 => .length_21,
        24 => .length_24,
        else => {
            return Error.InvalidPhraseLength;
        },
    };
}

/// Each phrase length maps to a corresponding amount
/// of entropy bytes. Infer the number of words needed
/// to generate the entropy length.
pub fn inferPhraseLength(entropy_byte_count: usize) !PhraseLength {
    return switch (entropy_byte_count) {
        16 => .length_12,
        20 => .length_15,
        24 => .length_18,
        28 => .length_21,
        32 => .length_24,
        else => {
            return Error.InvalidEntropyLength;
        },
    };
}

/// Generate a number of random bytes corresponding to
/// the desired seed phrase length.
pub fn generateEntropy(
    io: std.Io,
    phrase_length: PhraseLength,
    out: *[32]u8,
) ![]const u8 {
    // number of words, produces a certain number of entropy.
    //
    // words = (entropy + checksum) / 11
    // checksum = entropy / 32
    //
    // entropy  = (words * 11 * 32) / 33
    // i.e.  (12 words * 11 * 32) / 33 = 128 bits
    var entropy = @as(u64, @backingInt(phrase_length)) * 11 * 32;
    entropy = @divExact(entropy, 33);

    // Entropy bits can be stuffed into between 16 and 32 bytes
    const length = @divExact(entropy, 8);
    std.debug.assert(inferPhraseLength(length) != Error.InvalidEntropyLength);

    const data = out[0..length];
    try std.Io.randomSecure(io, data);

    return data;
}

/// Print the word sequence corresponding to the provided entropy.
/// The word sequence represents the entropy data combined with the
/// checksum data. The result must be deallocated.
///
/// Returns InvalidEntropyLength error if the data is not valid entropy.
pub fn entropyToSeedPhrase(
    entropy: []const u8,
    language: wordlist.Language,
    allocator: std.mem.Allocator,
) ![]const u8 {
    const word_count = inferPhraseLength(entropy.len) catch {
        return Error.InvalidEntropyLength;
    };

    // Hash the entropy data, and take part of the hash
    // for the checksum.
    var hash: [32]u8 = undefined;
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(entropy);
    h.final(&hash);

    var words: [24]u16 = @splat(0);
    words[0] = (@as(u16, (entropy[0])) << 3) + (entropy[1] >> 5); // 8 + 3 (5 remaining)
    words[1] = (@as(u16, (entropy[1] & 0b11111)) << 6) + (entropy[2] >> 2); // 5 + 6 (2 remaining)
    words[2] = (@as(u16, (entropy[2] & 0b11)) << 9) + (@as(u16, entropy[3]) << 1) + (entropy[4] >> 7); // 2 + 8 + 1 (7 remaining)
    words[3] = (@as(u16, (entropy[4] & 0b1111111)) << 4) + (entropy[5] >> 4); // 7 + 4 (4 remaining)
    words[4] = (@as(u16, (entropy[5] & 0b1111)) << 7) + (entropy[6] >> 1); // 4 + 7 (1 remaining)
    words[5] = (@as(u16, (entropy[6] & 0b1)) << 10) + (@as(u16, entropy[7]) << 2) + (entropy[8] >> 6); // 1 + 8 + 2 (6 remaining)
    words[6] = (@as(u16, (entropy[8] & 0b111111)) << 5) + (entropy[9] >> 3); // 6 + 5 (3 remaining)
    words[7] = (@as(u16, (entropy[9] & 0b111)) << 8) + (entropy[10]); // 3 + 8 (none remaining)
    words[8] = (@as(u16, (entropy[11])) << 3) + (entropy[12] >> 5); // 8 + 3 (5 remaining)
    words[9] = (@as(u16, (entropy[12] & 0b11111)) << 6) + (entropy[13] >> 2); // 5 + 6 (2 remaining)
    words[10] = (@as(u16, (entropy[13] & 0b11)) << 9) + (@as(u16, entropy[14]) << 1) + (entropy[15] >> 7); // 2 + 8 + 1 (7 remaining)
    if (word_count == .length_12) {
        words[11] = (@as(u16, (entropy[15] & 0b1111111)) << 4) + (hash[0] >> 4); // 7 + 4 (4 remaining)
    } else {
        words[11] = (@as(u16, (entropy[15] & 0b1111111)) << 4) + (entropy[16] >> 4); // 7 + 4 (4 remaining)
        words[12] = (@as(u16, (entropy[16] & 0b1111)) << 7) + (entropy[17] >> 1); // 4 + 7 (1 remaining)
        words[13] = (@as(u16, (entropy[17] & 0b1)) << 10) + (@as(u16, entropy[18]) << 2) + (entropy[19] >> 6); // 1 + 8 + 2 (6 remaining)
        if (word_count == .length_15) {
            words[14] = (@as(u16, (entropy[19] & 0b111111)) << 5) + (hash[0] >> 3); // 6 + 5 (3 remaining)
        } else {
            words[14] = (@as(u16, (entropy[19] & 0b111111)) << 5) + (entropy[20] >> 3); // 6 + 5 (3 remaining)
            words[15] = (@as(u16, (entropy[20] & 0b111)) << 8) + (entropy[21]); // 3 + 8 (none remaining)
            words[16] = (@as(u16, (entropy[22])) << 3) + (entropy[23] >> 5); // 8 + 3 (5 remaining)
            if (word_count == .length_18) {
                words[17] = (@as(u16, (entropy[23] & 0b11111)) << 6) + (hash[0] >> 2); // 5 + 6 (2 remaining)
            } else {
                words[17] = (@as(u16, (entropy[23] & 0b11111)) << 6) + (entropy[24] >> 2); // 5 + 6 (2 remaining)
                words[18] = (@as(u16, (entropy[24] & 0b11)) << 9) + (@as(u16, entropy[25]) << 1) + (entropy[26] >> 7); // 2 + 8 + 1 (7 remaining)
                words[19] = (@as(u16, (entropy[26] & 0b1111111)) << 4) + (entropy[27] >> 4); // 7 + 4 (4 remaining)
                if (word_count == .length_21) {
                    words[20] = (@as(u16, (entropy[27] & 0b1111)) << 7) + (hash[0] >> 1); // 4 + 7 (1 remaining)
                } else {
                    words[20] = (@as(u16, (entropy[27] & 0b1111)) << 7) + (entropy[28] >> 1); // 4 + 7 (1 remaining)
                    words[21] = (@as(u16, (entropy[28] & 0b1)) << 10) + (@as(u16, entropy[29]) << 2) + (entropy[30] >> 6); // 1 + 8 + 2 (6 remaining)
                    words[22] = (@as(u16, (entropy[30] & 0b111111)) << 5) + (entropy[31] >> 3); // 6 + 5 (3 remaining)
                    words[23] = (@as(u16, (entropy[31] & 0b111)) << 8) + (hash[0]);
                }
            }
        }
    }

    const lang = language.wordlist();
    var phrase: std.ArrayList(u8) = .empty;
    defer phrase.deinit(allocator);
    try phrase.appendSlice(allocator, lang[words[0]]);
    for (1..@backingInt(word_count)) |i| {
        try phrase.append(allocator, ' ');
        try phrase.appendSlice(allocator, lang[words[i]]);
    }
    return allocator.dupe(u8, phrase.items);
}

/// Print the word sequence corresponding to the provided entropy.
/// The word sequence represents the entropy data combined with the
/// checksum data.
///
/// Returns InvalidPhaseLength if the correct number of words is not provided.
/// Returns UnknownWord if at least one word in the phrase is not recognised.
/// Returns InvalidPhase if the checksum word indicates the phrase is incorrect.
pub fn seedPhraseToEntropy(seed_phrase: []const u8, entropy: *[32]u8) ![]const u8 {
    var word_count: usize = 0;
    var words: [24]u11 = undefined;

    var lang = try detectLanguage(seed_phrase);
    const wordset = lang.wordlist();

    var iterator = std.mem.tokenizeAny(u8, seed_phrase, " ,|-\n\r\t");
    while (iterator.next()) |token| {
        var found = false;
        for (wordset, 0..wordset.len) |word, i| {
            if (std.ascii.eqlIgnoreCase(token, word)) {
                words[word_count] = @intCast(i);
                word_count += 1;
                found = true;
                break;
            }
        }
        if (!found) {
            std.debug.print("invalid word {s}\n", .{token});
            return Error.UnknownWord;
        }
    }

    // Validate the phrase length is a valid number of words
    const phrase_length = try intToPhraseLength(word_count);

    var hash: u8 = 0;
    var checksum_shift: u3 = 0;
    entropy[0] = @intCast(words[0] >> 3); // (8 + 3 remaining)
    entropy[1] = @intCast(((words[0] & 0b111) << 5) + (words[1] >> 6)); // (carry 3, use 5 with 6 remaining)
    entropy[2] = @intCast(((words[1] & 0b111111) << 2) + (words[2] >> 9)); // (carry 6 + use 2 with 9 remaining)
    entropy[3] = @intCast((words[2] >> 1) & 0b11111111); // (carry 9, use 8, 1 remaining)
    entropy[4] = @intCast(((words[2] & 0b1) << 7) + (words[3] >> 4)); // (carry 1, use 7 with 4 remaining)
    entropy[5] = @intCast(((words[3] & 0b1111) << 4) + (words[4] >> 7)); // (carry 4, use 4 with 7 remaining)
    entropy[6] = @intCast(((words[4] & 0b1111111) << 1) + (words[5] >> 10)); // (carry 7, use 1 with 10 remaining)
    entropy[7] = @intCast((words[5] >> 2) & 0b11111111); // (carry 10, use 8, 2 remaining)
    entropy[8] = @intCast(((words[5] & 0b11) << 6) + (words[6] >> 5)); // (carry 2, use 6 with 5 remaining)
    entropy[9] = @intCast(((words[6] & 0b11111) << 3) + (words[7] >> 8)); // (carry 5, use 3 with 8 remaining)
    entropy[10] = @intCast(words[7] & 0b11111111); // (carry 8, none remaining)
    entropy[11] = @intCast(words[8] >> 3); // (8 + 3 remaining)
    entropy[12] = @intCast(((words[8] & 0b111) << 5) + (words[9] >> 6)); // (carry 3, use 5 with 6 remaining)
    entropy[13] = @intCast(((words[9] & 0b111111) << 2) + (words[10] >> 9)); // (carry 6 + use 2 with 9 remaining)
    entropy[14] = @intCast((words[10] >> 1) & 0b11111111); // (carry 9, use 8, 1 remaining)
    entropy[15] = @intCast(((words[10] & 0b1) << 7) + (words[11] >> 4)); // (carry 1, use 7 with 4 remaining)
    if (phrase_length == .length_12) {
        hash = @intCast(words[11] & 0b1111);
        checksum_shift = 4;
    } else {
        entropy[16] = @intCast(((words[11] & 0b1111) << 4) + (words[12] >> 7)); // (carry 4, use 4 with 7 remaining)
        entropy[17] = @intCast(((words[12] & 0b1111111) << 1) + (words[13] >> 10)); // (carry 7, use 1 with 10 remaining)
        entropy[18] = @intCast((words[13] >> 2) & 0b11111111); // (carry 10, use 8, 2 remaining)
        entropy[19] = @intCast(((words[13] & 0b11) << 6) + (words[14] >> 5)); // (carry 2, use 6 with 5 remaining)
        if (phrase_length == .length_15) {
            hash = @intCast(words[14] & 0b11111);
            checksum_shift = 3;
        } else {
            entropy[20] = @intCast(((words[14] & 0b11111) << 3) + (words[15] >> 8)); // (carry 5, use 3 with 8 remaining)
            entropy[21] = @intCast(words[15] & 0b11111111); // (carry 8, none remaining)
            entropy[22] = @intCast(words[16] >> 3); // (8 + 3 remaining)
            entropy[23] = @intCast(((words[16] & 0b111) << 5) + (words[17] >> 6)); // (carry 3, use 5 with 6 remaining)
            if (phrase_length == .length_18) {
                hash = @intCast(words[17] & 0b111111);
                checksum_shift = 2;
            } else {
                entropy[24] = @intCast(((words[17] & 0b111111) << 2) + (words[18] >> 9)); // (carry 6 + use 2 with 9 remaining)
                entropy[25] = @intCast((words[18] >> 1) & 0b11111111); // (carry 9, use 8, 1 remaining)
                entropy[26] = @intCast(((words[18] & 0b1) << 7) + (words[19] >> 4)); // (carry 1, use 7 with 4 remaining)
                entropy[27] = @intCast(((words[19] & 0b1111) << 4) + (words[20] >> 7)); // (carry 4, use 4 with 7 remaining)
                if (phrase_length == .length_21) {
                    hash = @intCast(words[20] & 0b1111111);
                    checksum_shift = 1;
                } else {
                    entropy[28] = @intCast(((words[20] & 0b1111111) << 1) + (words[21] >> 10)); // (carry 7, use 1 with 10 remaining)
                    entropy[29] = @intCast((words[21] >> 2) & 0b11111111); // (carry 10, use 8, 2 remaining)
                    entropy[30] = @intCast(((words[21] & 0b11) << 6) + (words[22] >> 5)); // (carry 2, use 6 with 5 remaining)
                    entropy[31] = @intCast(((words[22] & 0b11111) << 3) + (words[23] >> 8)); // (carry 5, use 3 with 8 remaining)
                    hash = @intCast(words[23] & 0b11111111);
                    checksum_shift = 0;
                }
            }
        }
    }
    const result = entropy[0..phrase_length.entropyLength()];

    // Hash the entropy data, and take part of the hash
    // for the checksum.
    var check: [32]u8 = undefined;
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(result);
    h.final(&check);

    const check_value = check[0] >> checksum_shift;
    if (check_value != hash) {
        return Error.InvalidPhrase;
    }

    return result;
}

/// Generate the 64 byte seed that is deterministically
/// generated from this seed phrase.
pub fn createSeed(
    seed_phrase: []const u8,
    passphrase: []const u8,
    allocator: std.mem.Allocator,
) ![]const u8 {
    if (seed_phrase.len == 0) {
        return Error.InvalidPhraseLength;
    }
    var passphrase_data: std.ArrayList(u8) = .empty;
    defer passphrase_data.deinit(allocator);
    try passphrase_data.appendSlice(allocator, "mnemonic");
    try passphrase_data.appendSlice(allocator, passphrase);
    var seed: [64]u8 = undefined;
    try std.crypto.pwhash.pbkdf2(
        &seed,
        seed_phrase,
        passphrase_data.items,
        2048,
        std.crypto.auth.hmac.sha2.HmacSha512,
    );
    std.debug.assert(seed.len == 64);
    return allocator.dupe(u8, &seed);
}

/// Retern the language matching the first recognised word
/// in the seed phrase.
pub fn detectLanguage(seed_phrase: []const u8) !wordlist.Language {
    var iterator = std.mem.tokenizeAny(u8, seed_phrase, " ,|-\n\r\t");
    while (iterator.next()) |token| {
        for (wordlist.english) |word| {
            if (std.ascii.eqlIgnoreCase(token, word)) {
                return .english;
            }
        }
        for (wordlist.french) |word| {
            if (std.ascii.eqlIgnoreCase(token, word)) {
                return .french;
            }
        }
        for (wordlist.italian) |word| {
            if (std.ascii.eqlIgnoreCase(token, word)) {
                return .italian;
            }
        }
    }
    return Error.UnknownWord;
}

test "generate_entropy" {
    const io = std.testing.io;
    var out: [32]u8 = undefined;
    try testing.expectEqual((try generateEntropy(io, .length_12, &out)).len, 16);
    try testing.expectEqual((try generateEntropy(io, .length_24, &out)).len, 32);
}

test "generate_collisions" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var set = std.StringHashMap(void).init(allocator);
    defer set.deinit();
    for (0..1000) |_| {
        var out: [32]u8 = undefined;
        {
            const entropy = try generateEntropy(io, .length_12, &out);
            const phrase = try entropyToSeedPhrase(entropy, .english, allocator);
            defer allocator.free(phrase);
            try std.testing.expect(!set.contains(phrase));
            try set.put(try allocator.dupe(u8, phrase), {});
        }
        {
            const entropy2 = try generateEntropy(io, .length_24, &out);
            const phrase = try entropyToSeedPhrase(entropy2, .english, allocator);
            defer allocator.free(phrase);
            try std.testing.expect(!set.contains(phrase));
            try set.put(try allocator.dupe(u8, phrase), {});
        }
    }
    var i = set.iterator();
    while (i.next()) |v| {
        allocator.free(v.key_ptr.*);
    }
}

test "create_seed" {
    const allocator = std.testing.allocator;
    const seed_phrase = "member embrace push satoshi card surprise bicycle orbit vehicle fame romance envelope";

    var data: [32]u8 = @splat(0);
    const entropy = try seedPhraseToEntropy(seed_phrase, &data);
    try testing.expectEqualSlices(u8, entropy, &[_]u8{ 0x8a, 0xc9, 0x12, 0xba, 0xdf, 0xb2, 0x29, 0xb4, 0xc5, 0x7c, 0xdf, 0xf1, 0xea, 0x4e, 0xee, 0x25 });

    const seed = try createSeed(seed_phrase, "", allocator);
    defer allocator.free(seed);
    const expects = [_]u8{ 0x68, 0x3d, 0x0c, 0xe6, 0x4f, 0x1b, 0x95, 0x6e, 0x28, 0xab, 0xed, 0x3f, 0xaf, 0xd5, 0x6b, 0xec, 0xdd, 0x6c, 0x48, 0x05, 0x44, 0xf7, 0xa2, 0xf3, 0xf3, 0xc7, 0x85, 0x81, 0x1c, 0x1e, 0xbe, 0x89, 0xf5, 0x8f, 0x4a, 0x63, 0xfb, 0xd6, 0x2c, 0xd8, 0xb4, 0xc4, 0xeb, 0xbf, 0xeb, 0xaa, 0x65, 0x93, 0xd2, 0x8a, 0x24, 0xbe, 0xf6, 0x7d, 0x2c, 0x19, 0xc9, 0x3a, 0x89, 0x46, 0x5b, 0xc4, 0x8c, 0xcd };
    try std.testing.expectEqualSlices(u8, seed, &expects);
}

test "seed_phrases" {
    const allocator = std.testing.allocator;

    // Iterate over known valid example data to verify
    // this library behaves in the same way as other
    // implementations.
    for (TEST_SAMPLES) |i| {
        // Test entropy to seed phrase is correct
        const english_phrase = try entropyToSeedPhrase(i.entropy, .english, allocator);
        defer allocator.free(english_phrase);
        try testing.expectEqualStrings(english_phrase, i.phrase);

        // Test reversing a seed phrase to entropy is correct.
        var data: [32]u8 = @splat(0);
        const entropy = try seedPhraseToEntropy(i.phrase, &data);
        try testing.expectEqualSlices(u8, entropy, i.entropy);

        const french_phrase = try entropyToSeedPhrase(i.entropy, .french, allocator);
        defer allocator.free(french_phrase);
        const entropy2 = try seedPhraseToEntropy(french_phrase, &data);
        try testing.expectEqualSlices(u8, entropy2, i.entropy);
    }
}

const TestSample = struct {
    entropy: []const u8 = undefined,
    phrase: []const u8 = undefined,
};

const TEST_SAMPLES = [_]TestSample{
    // 12 words
    .{
        .entropy = &[_]u8{ 0x39, 0x46, 0x8c, 0xd2, 0x1a, 0x53, 0x4c, 0x6a, 0x4d, 0x91, 0xb3, 0x36, 0x86, 0xd4, 0xd9, 0x1b },
        .phrase = "deer crucial cruel cruise crumble cry curve cushion custom cute curve danger",
    },
    .{
        .entropy = &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    },
    .{
        .entropy = &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        .phrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    },
    .{
        .entropy = &[_]u8{ 0xe3, 0x02, 0x73, 0xc8, 0x3c, 0x61, 0xc2, 0xae, 0xe0, 0x9c, 0xc4, 0x49, 0x38, 0xa9, 0xca, 0x4a },
        .phrase = "toast bean velvet juice bring first list obtain empty shed income neutral",
    },
    // 15 words
    .{
        .entropy = &[_]u8{ 0x48, 0x0f, 0xed, 0x34, 0x4e, 0x0f, 0x39, 0x50, 0xdd, 0x67, 0x68, 0xdc, 0x89, 0x89, 0xd0, 0x5b, 0x6f, 0x7b, 0xc8, 0xd0 },
        .phrase = "elite legal escape orchard vicious position intact unfair symptom era inject replace waste tongue dream",
    },
    .{
        .entropy = &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        .phrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrist",
    },
    // 18 words
    .{
        .entropy = &[_]u8{ 0xa9, 0x73, 0xcd, 0xa6, 0x93, 0x80, 0x20, 0x80, 0xd9, 0x14, 0x5e, 0xc9, 0x97, 0x18, 0x29, 0x9e, 0x56, 0x6b, 0xae, 0xe8, 0xf4, 0x8c, 0xda, 0x78 },
        .phrase = "practice oyster have check acoustic document gold mesh sister rhythm apology device grit student phrase muscle surprise sense",
    },
    .{
        .entropy = &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        .phrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when",
    },
    // 21 words
    .{
        .entropy = &[_]u8{ 0x94, 0x26, 0xc2, 0x4e, 0xaa, 0x5b, 0x46, 0x6e, 0x89, 0x48, 0x45, 0x86, 0xd0, 0x13, 0xcf, 0xe9, 0xe9, 0x88, 0x96, 0x08, 0xcf, 0x85, 0x8b, 0xe7, 0xda, 0xaa, 0x38, 0x03 },
        .phrase = "neither current neck feed refuse dance cement anger man letter view stable obtain enrich case vague message disagree pride hybrid cross",
    },
    .{
        .entropy = &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        .phrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo veteran",
    },
    // 24 words
    .{
        .entropy = &[_]u8{ 0xd9, 0xe8, 0x0b, 0xe0, 0x26, 0x86, 0x13, 0xfe, 0xbd, 0x92, 0x60, 0x50, 0x50, 0xd4, 0x62, 0x88, 0x5f, 0xde, 0x46, 0x0d, 0x5c, 0x82, 0x0f, 0xc5, 0xe9, 0x8f, 0xe8, 0xfa, 0xdc, 0x87, 0xab, 0xcb },
        .phrase = "supreme doctor way escape gentle young wagon equal expect mammal board awful worth cart cube motion average consider glue spin punch duck quality giraffe",
    },
    .{
        .entropy = &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    },
    .{
        .entropy = &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        .phrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
    },
};

const std = @import("std");
const wordlist = @import("words.zig");
const testing = std.testing;
