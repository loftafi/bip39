pub fn main() !void {
    var da = std.heap.DebugAllocator(.{}){};
    defer {
        const deinit_status = da.deinit();
        if (deinit_status == .leak) {
            //std.debug.print("memory leak\n", .{});
        }
    }

    const allocator = da.allocator();

    var buffer: [32]u8 = undefined;
    const entropy = try bip39.generateEntropy(bip39.PhraseLength.length_12, &buffer);
    const phrase = try bip39.entropyToSeedPhrase(entropy, allocator);
    defer allocator.free(phrase);

    std.debug.print("{s}\n", .{phrase});
}

const std = @import("std");
const bip39 = @import("root.zig");
