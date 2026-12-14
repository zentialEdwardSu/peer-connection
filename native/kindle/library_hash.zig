const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

// Returns 1 on a match, 0 on a mismatch, and -1 with errno on a read error.
export fn peer_verify_sha256(fd: c_int, expected: *const [64]u8) c_int {
    var hash = Sha256.init(.{});
    var buffer: [16 * 1024]u8 = undefined;
    while (true) {
        const count = std.c.read(fd, &buffer, buffer.len);
        switch (std.posix.errno(count)) {
            .SUCCESS => {
                if (count == 0) break;
                hash.update(buffer[0..@intCast(count)]);
            },
            .INTR => continue,
            else => return -1,
        }
    }
    var digest: [Sha256.digest_length]u8 = undefined;
    hash.final(&digest);
    return @intFromBool(std.mem.eql(u8, &std.fmt.bytesToHex(digest, .lower), expected));
}
