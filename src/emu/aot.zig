// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Ivar Vong
//! Bundled AOT dispatch for pre-translated guest blocks. Off unless
//! -Dkwemu-aot. Keys are (page content hash, page offset). The host
//! provides aot.kw_aot_enter / kw_aot_caps; enter is a wasm function
//! of a module instantiated on the kernel's memory. Not part of the ABI.

const kwemu = @import("kwemu.zig");
const jc = @import("jitcore.zig");
const Cpu = kwemu.Cpu;
const Block = kwemu.Block;
const options = @import("kwemu_options");
const builtin = @import("builtin");

pub const enabled = (if (@hasDecl(options, "aot")) options.aot else false) and builtin.cpu.arch == .wasm64;

// Placeholder: 16-byte empty AOTC header (0 pages). A workload corpus is
// written over this file only in a local emit tree, not in the default repo.
const catalog = if (enabled) @embedFile("aot_catalog.bin") else "";
const miss: u64 = 0xffff_ffff_ffff_ffff;

const Page = extern struct { hash: u64, n: u32, first: u32 };
const Ent = extern struct { off: u16, fn_id: u16, ninsn: u16, nops: u16 };

pub const Stats = extern struct {
    fills: u64 = 0,
    fill_hits: u64 = 0,
    lookups: u64 = 0,
    hits: u64 = 0,
    insns: u64 = 0,
    handbacks: u64 = 0,
    invalidations: u64 = 0,
    misses: u64 = 0,
};

pub var stats: Stats = .{};
/// 0 until the host arms after pinning ASLR (libc pages would otherwise
/// hit the corpus at the wrong VA).
pub var armed: u32 = 0;
var zero: u32 = 0;
var caps_asked: u32 = 0;
var caps: u32 = 0;

fn pages() []const Page {
    const n = stdU32(catalog, 8);
    const p: [*]const Page = @ptrCast(@alignCast(catalog[16..].ptr));
    return p[0..n];
}
fn ents() []const Ent {
    const np = stdU32(catalog, 8);
    const nb = stdU32(catalog, 12);
    const off = 16 + np * 16;
    const p: [*]const Ent = @ptrCast(@alignCast(catalog[off..].ptr));
    return p[0..nb];
}
fn stdU32(s: []const u8, o: usize) u32 {
    return @as(u32, s[o]) | @as(u32, s[o + 1]) << 8 | @as(u32, s[o + 2]) << 16 | @as(u32, s[o + 3]) << 24;
}

fn fnv(page: u64) u64 {
    var h: u64 = 0xcbf29ce484222325;
    const p: [*]allowzero const u8 = @ptrFromInt(@as(usize, @intCast(page)));
    for (0..4096) |i| {
        h ^= p[i];
        h *%= 0x100000001b3;
    }
    return h;
}

fn pageIndex(hash: u64) ?u32 {
    const ps = pages();
    var lo: usize = 0;
    var hi: usize = ps.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (ps[mid].hash < hash) lo = mid + 1 else if (ps[mid].hash > hash) hi = mid else return @intCast(mid);
    }
    return null;
}

fn findEnt(pi: u32, off: u16) ?Ent {
    const p = pages()[pi];
    const es = ents()[p.first..][0..p.n];
    var lo: usize = 0;
    var hi: usize = es.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (es[mid].off < off) lo = mid + 1 else if (es[mid].off > off) hi = mid else return es[mid];
    }
    return null;
}

/// Value stored in XTlb._pad on an exec fill: page index + 1, or `miss`.
pub fn pageKey(host_page: u64) u64 {
    if (comptime !enabled) return 0;
    stats.fills += 1;
    const h = fnv(host_page);
    if (pageIndex(h)) |i| {
        stats.fill_hits += 1;
        return i + 1;
    }
    return miss;
}

pub fn clearKey() u64 {
    return 0;
}

pub fn onInvalidate() void {
    if (comptime !enabled) return;
    stats.invalidations += 1;
}

fn hostCaps() u32 {
    if (comptime !enabled) return 0;
    if (caps_asked == 0) {
        const H = struct {
            extern "aot" fn kw_aot_caps() u32;
        };
        caps = H.kw_aot_caps();
        caps_asked = 1;
    }
    return caps;
}

pub fn resetHost() void {
    if (comptime !enabled) return;
    caps_asked = 0;
    caps = 0;
    armed = 0;
    stats = .{};
}

pub fn tryEnter(cpu: *Cpu, b: *const Block, x: [*]u64, left: u64, key: u64) ?struct { ret: u64, nops: u16, ninsn: u16 } {
    if (comptime !enabled) return null;
    if (armed == 0 or hostCaps() == 0) return null;
    if (key == 0 or key == miss) {
        stats.misses += 1;
        return null;
    }
    stats.lookups += 1;
    const e = findEnt(@intCast(key - 1), @truncate(b.pc & 0xfff)) orelse {
        stats.misses += 1;
        return null;
    };
    const jl = @min(left, jc.max_jl);
    const irqp: u64 = if (cpu.irq_pending) |p| @intFromPtr(p) else @intFromPtr(&zero);
    const H = struct {
        extern "aot" fn kw_aot_enter(id: u64, x: u64, cpu: u64, irqp: u64, jl: u64) u64;
    };
    const ret = H.kw_aot_enter(e.fn_id, @intFromPtr(x), @intFromPtr(cpu), irqp, jl);
    stats.hits += 1;
    return .{ .ret = ret, .nops = e.nops, .ninsn = e.ninsn };
}

pub fn noteRet(ret: u64, nops: u16, ninsn: u16, jl: u64) void {
    if (comptime !enabled) return;
    const code: u32 = @intCast(ret & 0xff);
    const left_jl = ret >> 8;
    if (code >= jc.code_done) {
        var n: u64 = ninsn;
        n += jl -% left_jl;
        if (code >= jc.code_side) {
            const k = code - jc.code_side;
            if (k + 1 < ninsn) n -= ninsn - (k + 1);
        }
        stats.insns += n;
    } else {
        stats.handbacks += 1;
        stats.insns += nops;
    }
}

pub fn kw_aot_stats_ptr() callconv(.c) u32 {
    return @intCast(@intFromPtr(&stats));
}
pub fn kw_aot_stats_bytes() callconv(.c) u32 {
    return @intCast(@sizeOf(Stats));
}
pub fn kw_aot_reset() callconv(.c) void {
    stats = .{};
}
pub fn kw_aot_arm() callconv(.c) void {
    armed = 1;
}
