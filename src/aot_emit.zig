// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Ivar Vong
//! Offline AOT emitter (wasm64). JS host provides unkernel.kw_host_jit_*
//! (caps = mem32|simd, compile unused). Maps recorded pages, emits one
//! block at a time through jit/emit.zig emitModule, copies the module out.

const std = @import("std");
const kwemu = @import("emu/kwemu.zig");
const mach = @import("a64/machine.zig");
const tier = @import("a64/tier.zig");
const emit = @import("a64/jit/emit.zig");
const Machine = mach.Machine;

var heap: []align(4096) u8 = &.{};
var heap_used: usize = 0;

fn bump(len: usize, al: usize) []u8 {
    const a = @max(al, 1);
    heap_used = std.mem.alignForward(usize, heap_used, a);
    const start = heap_used;
    heap_used += len;
    if (heap_used > heap.len) @trap();
    return heap[start..][0..len];
}

const Bump = struct {
    fn alloc(_: *anyopaque, len: usize, al: std.mem.Alignment, _: usize) ?[*]u8 {
        return bump(len, @as(usize, 1) << @intFromEnum(al)).ptr;
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize) void {}
};

const vtable = std.mem.Allocator.VTable{
    .alloc = Bump.alloc,
    .resize = Bump.resize,
    .remap = Bump.remap,
    .free = Bump.free,
};
const gpa: std.mem.Allocator = .{ .ptr = undefined, .vtable = &vtable };

var machine: Machine = undefined;
var ready: bool = false;
var page_buf: [4096]u8 = undefined;
var mapped: [64]u64 = @splat(0);
var nmapped: usize = 0;
var last_ninsn: u32 = 0;
var last_nops: u32 = 0;
var last_len: u32 = 0;

fn growHeap() void {
    if (heap.len != 0) return;
    const want: usize = 24 << 20;
    const pages = want / 65536;
    const old = @wasmMemoryGrow(0, pages);
    if (old < 0) @trap();
    const begin_unaligned: usize = @intCast(old * 65536);
    const begin = std.mem.alignForward(usize, begin_unaligned, 4096);
    const end: usize = @intCast((@as(i64, old) + pages) * 65536);
    heap = @as([*]align(4096) u8, @ptrFromInt(begin))[0 .. end - begin];
}

export fn aot_init() void {
    growHeap();
    heap_used = 0;
    nmapped = 0;
    mapped = @splat(0);
    machine = Machine.initSize(gpa, 2 << 20) catch @trap();
    ready = true;
}

export fn aot_page_ptr() u64 {
    return @intFromPtr(&page_buf);
}

export fn aot_load_page(va: u64) i32 {
    if (!ready) return -1;
    const page = va & ~@as(u64, 0xfff);
    var i: usize = 0;
    while (i < nmapped) : (i += 1) {
        if (mapped[i] == page) {
            @memcpy(machine.at(page)[0..4096], &page_buf);
            machine.cpu.flushAll();
            return 0;
        }
    }
    if (nmapped == mapped.len) return -2;
    const pa = machine.frame();
    @memcpy(machine.bytes(pa), &page_buf);
    machine.map(page, pa, 2 | 8); // R | X
    mapped[nmapped] = page;
    nmapped += 1;
    return 0;
}

export fn aot_last_ninsn() u32 {
    return last_ninsn;
}
export fn aot_last_nops() u32 {
    return last_nops;
}
export fn aot_last_len() u32 {
    return last_len;
}

export fn aot_emit_ptr() u64 {
    if (!ready) return 0;
    return @intFromPtr(&machine.cpu.priv.jit.buf);
}

export fn aot_emit(pc: u64) i32 {
    if (!ready) return -1;
    last_ninsn = 0;
    last_nops = 0;
    last_len = 0;
    const cpu = machine.cpu;
    const b = cpu.lookupIn(tier.Blocks, pc) catch return -2;
    const all = emit.ops(cpu, b);
    var limit: usize = all.len;
    const n = emit.C.emitModule(cpu, b, null, &limit) catch |e| switch (e) {
        error.Unsupported => return -3,
        error.Overflow => return -4,
    };
    last_ninsn = b.ninsn;
    last_nops = @intCast(limit);
    last_len = @intCast(n);
    return @intCast(n);
}
