// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Ivar Vong
//! Local-only heat recorder for an AOT prototype (-Dkwemu-stats).
//! Counts retired instructions per decoded-block entry (host page + entry pc)
//! and per code page, with a content hash of the 4 KiB page. Not part of the
//! ABI. BSS lives outside struct kw_cpu so KW_CPU_SIZE is unchanged.

const kwemu = @import("kwemu.zig");
const Cpu = kwemu.Cpu;
const Block = kwemu.Block;

pub const enabled = kwemu.stats_on;
const page_mask: u64 = 0xfff;
const nblks = 16384;
const npages = 4096;

pub const Blk = extern struct {
    host_page: u64 = 0,
    pc: u64 = 0,
    hash: u64 = 0,
    insns: u64 = 0,
    entries: u64 = 0,
    ninsn: u32 = 0,
};

pub const Page = extern struct {
    host_page: u64 = 0,
    phys: u64 = 0,
    hash: u64 = 0,
    insns: u64 = 0,
    entries: u64 = 0,
    body: u32 = 0xffff_ffff,
    _pad: u32 = 0,
};

pub const Store = extern struct {
    nblk: u32 = 0,
    npage: u32 = 0,
    overflow_insns: u64 = 0,
    overflow_entries: u64 = 0,
    overflow_pages: u64 = 0,
    nbody: u32 = 0,
    _pad: u32 = 0,
    blks: [nblks]Blk = [_]Blk{.{}} ** nblks,
    pages: [npages]Page = [_]Page{.{}} ** npages,
};

const max_bodies = 256;
pub var store: if (enabled) Store else struct {} = .{};
pub var bodies: if (enabled) [max_bodies][4096]u8 else void = if (enabled) undefined else {};

fn fnv(page: u64) u64 {
    var h: u64 = 0xcbf29ce484222325;
    const p: [*]allowzero const u8 = @ptrFromInt(@as(usize, @intCast(page)));
    for (0..4096) |i| {
        h ^= p[i];
        h *%= 0x100000001b3;
    }
    return h;
}

fn mix(a: u64, b: u64) u64 {
    var x = a *% 0x9E3779B97F4A7C15;
    x ^= b *% 0xBF58476D1CE4E5B9;
    x = (x ^ (x >> 33)) *% 0x94D049BB133111EB;
    return x ^ (x >> 29);
}

pub fn reset() void {
    if (comptime !enabled) return;
    store = .{};
}

pub fn note(cpu: *Cpu, b: *const Block, n: u64) void {
    if (comptime !enabled) return;
    if (n == 0) return;
    const host_page = b.host & ~page_mask;
    if (host_page == 0) {
        store.overflow_insns += n;
        store.overflow_entries += 1;
        return;
    }
    const pc = b.pc;
    const s = &store;

    var i: usize = @intCast(mix(host_page, pc) & (nblks - 1));
    var probes: usize = 0;
    var slot: ?*Blk = null;
    while (probes < 32) : (probes += 1) {
        const e = &s.blks[i];
        if (e.entries == 0) {
            e.host_page = host_page;
            e.pc = pc;
            e.hash = fnv(host_page);
            e.ninsn = b.ninsn;
            s.nblk += 1;
            slot = e;
            break;
        }
        if (e.host_page == host_page and e.pc == pc) {
            slot = e;
            break;
        }
        i = (i + 1 + probes) & (nblks - 1);
    }
    if (slot) |e| {
        e.insns += n;
        e.entries += 1;
    } else {
        s.overflow_insns += n;
        s.overflow_entries += 1;
    }

    var j: usize = @intCast(mix(host_page, 0) & (npages - 1));
    probes = 0;
    var pslot: ?*Page = null;
    while (probes < 32) : (probes += 1) {
        const e = &s.pages[j];
        if (e.entries == 0) {
            e.host_page = host_page;
            e.phys = host_page -% cpu.phys_base;
            e.hash = fnv(host_page);
            if (s.nbody < max_bodies) {
                const src: [*]const u8 = @ptrFromInt(@as(usize, @intCast(host_page)));
                @memcpy(bodies[s.nbody][0..], src[0..4096]);
                e.body = s.nbody;
                s.nbody += 1;
            }
            s.npage += 1;
            pslot = e;
            break;
        }
        if (e.host_page == host_page) {
            pslot = e;
            break;
        }
        j = (j + 1 + probes) & (npages - 1);
    }
    if (pslot) |e| {
        e.insns += n;
        e.entries += 1;
    } else {
        s.overflow_pages += n;
    }
}

pub fn kw_hot_ptr() callconv(.c) u32 {
    return if (comptime enabled) @intCast(@intFromPtr(&store)) else 0;
}
pub fn kw_hot_bytes() callconv(.c) u32 {
    return if (comptime enabled) @intCast(@sizeOf(Store)) else 0;
}
pub fn kw_hot_reset() callconv(.c) void {
    reset();
}
pub fn kw_hot_bodies_ptr() callconv(.c) u32 {
    return if (comptime enabled) @intCast(@intFromPtr(&bodies)) else 0;
}
pub fn kw_hot_nbody() callconv(.c) u32 {
    return if (comptime enabled) store.nbody else 0;
}
