// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Ivar Vong
//! Forced telemetry (the kernel's kwtel.c, asm/kwtel.h): a shadow call
//! stack per guest thread, kept by kwemu on BL, BLR and RET, so the kernel's
//! instruction samples get exact user stacks without frame pointers or
//! DWARF. Not part of the ABI (like kw_debug_last_stop): the kernel owns the
//! stack (`struct kw_tel_cs`, one per task) and names the current task's
//! before every kw_run (`kw_tel_stack`); kwemu only writes it.
//!
//! Off (`kw_tel_enable(cpu, 0)`, the default) nothing changes: the decoder
//! marks no op and compiled code calls nothing. On, `tier.decode` marks the
//! call and return ops (`Op.g = mark`: bl, bl_f, blr, and br when the word
//! is a RET); the decoded tier calls `push`/`pop` for them and the JIT one
//! helper through the function table (`jitTel`), or hands the op back
//! without a table. Turning it on or off drops all decoded code.
//!
//! Each entry is (return address, sp at the call). Live callers' entries
//! always have sp >= the current sp, so entries with sp below it belong to
//! frames that are gone (longjmp, an exception unwind, a coroutine switch):
//! every push, pop and the kernel's sample drop those first. A RET whose
//! target is not the top entry's return address is a mismatch (a signal
//! handler's return to its restorer, a RET used as a jump): the entry stays
//! and `resync` counts it. Only the bottom `cap` entries are kept (the
//! roots, which a flame graph needs): deeper calls only count `depth`, and
//! since their frames lie below the last kept entry's sp, pruning past that
//! entry drops them all. `lo` is unused (0).

const kwemu = @import("../emu/kwemu.zig");
const Cpu = kwemu.Cpu;

/// Op.g of a marked op.
pub const mark: u8 = 1;

/// struct kw_tel_cs (asm/kwtel.h): the header the kernel owns per task.
pub const Cs = extern struct {
    depth: u32,
    lo: u32,
    resync: u32,
    /// Entries in `ents` (a power of two).
    cap: u32,
    /// Address of u64[2 * cap]: return address, sp.
    ents: u64,
    /// Unused (0).
    pushes: u64,
    pops: u64,
};

inline fn cs(cpu: *Cpu) ?*Cs {
    const a = cpu.priv.a64.tel_cs;
    if (a == 0) return null;
    return @ptrFromInt(@as(usize, @intCast(a)));
}

inline fn ent(s: *Cs, i: u32) [*]u64 {
    const e: [*]u64 = @ptrFromInt(@as(usize, @intCast(s.ents)));
    return e + 2 * @as(usize, i);
}

/// Drop the entries of frames that are gone (sp below the current one).
inline fn prune(s: *Cs, sp: u64) u32 {
    var d = s.depth;
    // Unkept deeper frames are below the last kept one: gone with it.
    if (d > s.cap and ent(s, s.cap - 1)[1] < sp) d = s.cap;
    if (d > s.cap) return d;
    while (d > 0 and ent(s, d - 1)[1] < sp) d -= 1;
    return d;
}

/// BL, BLR (and a followed BL): `ret` is the new x30. Inline fast path:
/// the top entry is live (the usual case), so nothing to prune.
pub inline fn push(cpu: *Cpu, ret: u64, sp: u64) void {
    const s = cs(cpu) orelse return;
    const d = s.depth;
    if (d > 0 and d <= s.cap and ent(s, d - 1)[1] < sp) return pushSlow(s, ret, sp);
    if (d < s.cap) {
        const e = ent(s, d);
        e[0] = ret;
        e[1] = sp;
    }
    s.depth = d + 1;
}

noinline fn pushSlow(s: *Cs, ret: u64, sp: u64) void {
    const d = prune(s, sp);
    if (d < s.cap) {
        const e = ent(s, d);
        e[0] = ret;
        e[1] = sp;
    }
    s.depth = d + 1;
}

/// RET to `target`. Inline fast path: the top entry is the one returned to.
pub inline fn pop(cpu: *Cpu, target: u64, sp: u64) void {
    const s = cs(cpu) orelse return;
    const d = s.depth;
    if (d > 0 and d <= s.cap) {
        const e = ent(s, d - 1);
        if (e[0] == target and e[1] >= sp) {
            s.depth = d - 1;
            return;
        }
    }
    popSlow(s, target, sp);
}

noinline fn popSlow(s: *Cs, target: u64, sp: u64) void {
    var d = prune(s, sp);
    if (d > s.cap) {
        d -= 1; // an unkept frame: taken on trust
    } else if (d > 0) {
        if (ent(s, d - 1)[0] == target) {
            d -= 1;
        } else s.resync +%= 1;
    }
    s.depth = d;
}

/// Compiled code's call (jit/branch.zig; type 0 of jitcore's table calls):
/// kind 0 push, 1 pop.
pub fn jitTel(cpu: u64, kind: u64, v: u64, sp: u64) callconv(.c) u64 {
    const cp: *Cpu = @ptrFromInt(@as(usize, @intCast(cpu)));
    if (kind == 0) push(cp, v, sp) else pop(cp, v, sp);
    return 0;
}

/// Is the A64 word a RET (BR, BLR and RET share an op kind)?
pub inline fn isRet(inst: u32) bool {
    return inst & 0xfffffc1f == 0xd65f0000;
}

pub fn enable(cpu: *Cpu, on: bool) u32 {
    const v: u32 = @intFromBool(on);
    if (cpu.priv.a64.tel_on != v) {
        cpu.priv.a64.tel_on = v;
        cpu.resetCache();
    }
    return v;
}
