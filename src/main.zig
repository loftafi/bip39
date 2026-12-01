pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;

    var buffer: [32]u8 = undefined;
    const entropy = try bip39.generateEntropy(init.io, bip39.PhraseLength.length_12, &buffer);
    const phrase = try bip39.entropyToSeedPhrase(entropy, .english, allocator);
    defer allocator.free(phrase);

    std.debug.print("{s}\n", .{phrase});
}

const std = @import("std");
const bip39 = @import("root.zig");
