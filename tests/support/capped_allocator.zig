//! An allocator that refuses any request that would take its live bytes above
//! `cap`, and records the peak. A suite run through it proves its memory bound
//! on any machine: an allocation sized by a script number before the checks
//! that bound it fails here as it would on a small runner.
const std = @import("std");

const Alignment = std.mem.Alignment;

pub const CappedAllocator = struct {
    child: std.mem.Allocator,
    cap: usize,
    live: usize = 0,
    peak: usize = 0,

    pub fn allocator(self: *CappedAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn reserve(self: *CappedAllocator, len: usize) bool {
        if (len > self.cap - self.live) return false;
        self.live += len;
        self.peak = @max(self.peak, self.live);
        return true;
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CappedAllocator = @ptrCast(@alignCast(ctx));
        if (!self.reserve(len)) return null;
        return self.child.rawAlloc(len, alignment, ret_addr) orelse {
            self.live -= len;
            return null;
        };
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CappedAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const grow = new_len - memory.len;
            if (!self.reserve(grow)) return false;
            if (self.child.rawResize(memory, alignment, new_len, ret_addr)) return true;
            self.live -= grow;
            return false;
        }
        if (!self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        self.live -= memory.len - new_len;
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CappedAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const grow = new_len - memory.len;
            if (!self.reserve(grow)) return null;
            return self.child.rawRemap(memory, alignment, new_len, ret_addr) orelse {
                self.live -= grow;
                return null;
            };
        }
        const ptr = self.child.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        self.live -= memory.len - new_len;
        return ptr;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: Alignment, ret_addr: usize) void {
        const self: *CappedAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
        self.live -= memory.len;
    }
};

test "the capped allocator refuses past its cap and records the peak" {
    var capped: CappedAllocator = .{ .child = std.testing.allocator, .cap = 100 };
    const a = capped.allocator();
    const first = try a.alloc(u8, 60);
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 41));
    const second = try a.alloc(u8, 40);
    a.free(first);
    a.free(second);
    try std.testing.expectEqual(@as(usize, 0), capped.live);
    try std.testing.expectEqual(@as(usize, 100), capped.peak);
}
