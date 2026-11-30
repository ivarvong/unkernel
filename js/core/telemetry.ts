// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ivar Vong
// Forced telemetry (CreateKernelOptions.telemetry): the host side of the
// kernel's kwtel (arch/wasm/kernel/kwtel.c, asm/kwtel.h).
//
// Before _start the host writes KW_TEL_ON and the sample period into the
// exported struct kw_tel; the kernel then allocates a ring at boot and fills
// it with binary records (samples with exact user stacks from kwemu's shadow
// call stacks, task switches, exec and executable mappings, system calls,
// faults and the swap traffic they caused, kwblk requests, sockets). Guest
// user space cannot see or turn any of it off. This side drains the ring on
// the kernel's thread (a timer that runs at the kernel's 20 ms yields and
// while it idles, and at exit) into a log: the same records, except that
// each sample's stack is replaced by an id into a table of stacks written
// once (TEL_STACK before its first use, TEL_SAMPLE_REF for the sample).
// Every record also goes to a TelDecoder (kwtel-report.ts: resolved
// samples for folded stacks and flame graphs over a recent window).
// The log is what tools/kwtel (symbolize, aggregate, flame graphs, spans,
// OTLP) reads; its layout is the ring's (asm/kwtel.h) plus those two types.

/** CreateKernelOptions.telemetry. */
export interface TelemetryOptions {
	/** A sample every this many user instructions of a CPU (0: none). Default 100000. */
	period?: number;
	/** Most bytes of log to keep (later records are counted, not kept). Default 256 MiB. */
	maxBytes?: number;
	/** Keep the raw log (log()); false: only the decoder's state (a long-lived VM). Default true. */
	keepLog?: boolean;
	/** Samples the decoder keeps (the newest). Default 500000. */
	maxSamples?: number;
}

/** What Telemetry needs of the Kernel (kernel.ts). */
export interface TelemetryKernel {
	memory: WebAssembly.Memory;
	exports: WebAssembly.Exports | undefined;
	log: (msg: string) => void;
}

export interface TelemetryStats {
	period: number;
	armed: boolean;
	records: number;
	samples: number;
	stacks: number;
	bytes: number;
	/** Records the kernel could not write (ring full). */
	dropped: number;
	/** Bytes the host did not keep (maxBytes). */
	cut: number;
	drains: number;
	maxRingFill: number;
	/** SYS records of clock and yield calls left out of the log (LOG_SKIP_SYS). */
	skippedSys: number;
}

/** One raw_copy_from_user that completed, captured when the wrapper pokes wasm_tel_clock. */
export interface TelCopy {
	/** wasm_tel_clock ns (the same clock kwtel SYS/SOCK records use). */
	ts: number;
	/** Bytes successfully copied (n - remaining). */
	n: number;
	/** raw_copy_from_user's return (bytes not copied). */
	ret: number;
	bytes: Uint8Array;
	truncated: boolean;
}


// struct kw_tel (asm/kwtel.h)
const KW_TEL_VERSION = 1;
const T_FLAGS = 4, T_PERIOD = 8, T_RING = 16, T_SIZE = 20, T_HEAD = 24, T_TAIL = 28, T_DROPPED = 32, T_ARMED = 36;
const KW_TEL_ON = 1;
export const TEL = {
	PAD: 0, SAMPLE: 1, SWITCH: 2, EXEC: 3, MMAP: 4, SYS: 5, FAULT: 6, VM: 7, SOCK: 8, BLK: 9, CLONE: 10, EXIT: 11,
	COUNTERS: 12, BOOT: 13,
	/** Host log only: a stack (u32 id, u32 n, u64 pc, u64 frames[n - 1]) and a sample that names one. */
	STACK: 100, SAMPLE_REF: 101,
} as const;
const HDR = 16;
import { TelDecoder } from "./kwtel-report.ts";
const DRAIN_MS = 20;
/** arm64 syscalls kept out of the log: clock_gettime, gettimeofday, times, sched_yield. */
const LOG_SKIP_SYS = new Set([113, 169, 153, 124]);

/** The kernel's struct kw_tel, if it has one. */
export function telAddr(k: TelemetryKernel): number | undefined {
	const g = k.exports?.kw_tel;
	if (!(g instanceof WebAssembly.Global)) return undefined;
	const addr = Number(g.value);
	return new DataView(k.memory.buffer).getUint32(addr, true) === KW_TEL_VERSION ? addr : undefined;
}

/** A restored snapshot that was recording: clear KW_TEL_ON so the ring is not filled with no host drain. */
export function telemetryOff(k: TelemetryKernel): void {
	const addr = telAddr(k);
	if (addr !== undefined) new DataView(k.memory.buffer).setUint32(addr + T_FLAGS, 0, true);
}

export class Telemetry {
	period: number;
	maxBytes: number;
	k: TelemetryKernel | undefined;
	addr = 0;
	/** T_DROPPED when this host attached (a restored kernel's count includes earlier hops). */
	dropBase = 0;
	timer: ReturnType<typeof setInterval> | undefined;
	chunks: Uint8Array[] = [];
	cur: Uint8Array;
	pos = 0;
	stacks = new Map<string, number>();
	st: TelemetryStats;
	ended = false;
	keepLog: boolean;
	decoder: TelDecoder;
	/** Host-side write payloads (raw_copy_from_user), newest last. */
	copies: TelCopy[] = [];
	copiesBytes = 0;
	copiesDropped = 0;
	/** Most payload bytes kept across all copies. */
	maxCopyBytes: number;
	/** Most bytes kept of one copy. */
	maxOneCopy: number;

	constructor(opts: TelemetryOptions) {
		this.keepLog = opts.keepLog ?? true;
		this.decoder = new TelDecoder(Math.max(1000, Number(opts.maxSamples ?? 500_000)));
		this.maxCopyBytes = Math.max(1 << 20, Number((opts as TelemetryOptions & { maxCopyBytes?: number }).maxCopyBytes ?? 64 * 1048576));
		this.maxOneCopy = Math.max(4096, Number((opts as TelemetryOptions & { maxOneCopy?: number }).maxOneCopy ?? 256 * 1024));
		this.period = Math.max(0, Math.floor(Number(opts.period ?? 100_000) || 0));
		if (this.period && this.period < 1000) this.period = 1000;
		this.maxBytes = Math.max(1 << 20, Number(opts.maxBytes ?? 256 * 1048576));
		this.cur = new Uint8Array(1 << 20);
		this.st = { period: this.period, armed: false, records: 0, samples: 0, stacks: 0, bytes: 0, dropped: 0, cut: 0, drains: 0, maxRingFill: 0, skippedSys: 0 };
	}

	/**
	 * Ask the kernel to record. Before `_start` the host sets KW_TEL_ON and the
	 * period; the kernel allocates the ring at boot. On a snapshot restore
	 * (`restore: true`) the ring already exists if it was armed at the original
	 * boot: keep it, skip unread records from the previous incarnation so this
	 * host log starts clean, and do not re-allocate. False if this kernel has
	 * no kwtel, or a restored snapshot was never armed (the ring is only
	 * allocated at boot).
	 */
	attach(k: TelemetryKernel, restore = false): boolean {
		const addr = telAddr(k);
		if (addr === undefined) {
			k.log("[host] telemetry: this kernel has no kwtel (kw_tel); nothing is recorded");
			return false;
		}
		const dv = new DataView(k.memory.buffer);
		if (restore) {
			const armed = dv.getUint32(addr + T_ARMED, true);
			const ring = dv.getUint32(addr + T_RING, true);
			if (!armed || !ring) {
				k.log("[host] telemetry: restored snapshot has no kwtel ring (it was not armed at boot); nothing is recorded");
				return false;
			}
			// Do not zero T_RING / T_ARMED / T_SIZE: the guest already allocated the ring.
			const head = dv.getUint32(addr + T_HEAD, true);
			dv.setUint32(addr + T_TAIL, head, true);
			this.dropBase = dv.getUint32(addr + T_DROPPED, true);
		}
		this.k = k;
		this.addr = addr;
		dv.setBigUint64(addr + T_PERIOD, BigInt(this.period), true);
		dv.setUint32(addr + T_FLAGS, KW_TEL_ON, true);
		this.timer = setInterval(() => this.drain(), DRAIN_MS);
		(this.timer as { unref?: () => void }).unref?.();
		return true;
	}

	/** The kernel ended: take the rest. */
	stop(): void {
		if (!this.k || this.ended) return;
		this.drain();
		this.ended = true;
		clearInterval(this.timer);
		this.timer = undefined;
	}

	/** Pause or resume the records (the kernel keeps its shadow stacks either way). */
	setOn(on: boolean): void {
		if (!this.k) return;
		new DataView(this.k.memory.buffer).setUint32(this.addr + T_FLAGS, on ? KW_TEL_ON : 0, true);
	}

	#room(n: number): Uint8Array | null {
		if (this.st.bytes + n > this.maxBytes) {
			this.st.cut += n;
			return null;
		}
		if (this.pos + n > this.cur.length) {
			this.chunks.push(this.cur.subarray(0, this.pos));
			this.cur = new Uint8Array(Math.max(1 << 20, n));
			this.pos = 0;
		}
		const out = this.cur.subarray(this.pos, this.pos + n);
		this.pos += n;
		this.st.bytes += n;
		return out;
	}

	#copy(src: Uint8Array): void {
		const out = this.#room(src.length);
		if (out) out.set(src);
	}

	/** Take every record the ring holds. */
	drain(): void {
		const k = this.k;
		if (!k || this.ended) return;
		const buf = k.memory.buffer;
		const dv = new DataView(buf);
		const a = this.addr;
		if (!dv.getUint32(a + T_ARMED, true)) return;
		this.st.armed = true;
		const ring = dv.getUint32(a + T_RING, true);
		const size = dv.getUint32(a + T_SIZE, true);
		const head = dv.getUint32(a + T_HEAD, true);
		let tail = dv.getUint32(a + T_TAIL, true);
		this.st.dropped = dv.getUint32(a + T_DROPPED, true) - this.dropBase;
		this.st.drains++;
		const fill = (head - tail) >>> 0;
		if (fill > this.st.maxRingFill) this.st.maxRingFill = fill;
		const u8 = new Uint8Array(buf);
		while (tail !== head) {
			const off = tail & (size - 1);
			const p = ring + off;
			const type = dv.getUint16(p, true);
			let len = dv.getUint16(p + 2, true);
			if (type === TEL.PAD) {
				tail = (tail + (size - off)) >>> 0;
				continue;
			}
			if (len < HDR) {
				k.log(`[host] telemetry: bad record (type ${type}, len ${len}) at ${tail}; ring reset`);
				tail = head;
				break;
			}
			this.st.records++;
			this.decoder.feed(dv, p);
			if (type === TEL.SAMPLE) this.st.samples++;
			if (!this.keepLog) { /* decoder only */ }
			// Clock and yield calls stay out of the log (a guest spinning on clock_gettime makes millions); counted.
			else if (type === TEL.SYS && LOG_SKIP_SYS.has(dv.getUint32(p + HDR, true))) this.st.skippedSys++;
			else if (type === TEL.SAMPLE) this.#sample(dv, u8, p, len);
			else this.#copy(u8.subarray(p, p + len));
			tail = (tail + len) >>> 0;
			len = 0;
		}
		dv.setUint32(a + T_TAIL, tail, true);
	}

	/**
	 * struct kw_tel_sample at p: u32 tgid, u16 nframes, u16 flags, u32
	 * resync, u32 depth, u64 insns, u64 pc, u64 sp, u64 frames[nframes].
	 */
	#sample(dv: DataView, u8: Uint8Array, p: number, len: number): void {
		const b = p + HDR;
		const n = dv.getUint16(b + 4, true);
		const fr = b + 40;
		// key: pc and frames as hex
		let key = dv.getBigUint64(b + 24, true).toString(36);
		for (let i = 0; i < n; i++) key += "," + dv.getBigUint64(fr + 8 * i, true).toString(36);
		let id = this.stacks.get(key);
		if (id === undefined) {
			id = this.stacks.size;
			this.stacks.set(key, id);
			this.st.stacks++;
			// STACK: hdr + u32 id, u32 n (pc included), u64 pc, frames
			const slen = HDR + 8 + 8 * (n + 1);
			const out = this.#room(slen);
			if (out) {
				const o = new DataView(out.buffer, out.byteOffset, out.byteLength);
				o.setUint16(0, TEL.STACK, true);
				o.setUint16(2, slen, true);
				o.setUint32(8, 0, true);
				o.setBigUint64(8, dv.getBigUint64(p + 8, true), true);
				o.setUint32(HDR, id, true);
				o.setUint32(HDR + 4, n + 1, true);
				o.setBigUint64(HDR + 8, dv.getBigUint64(b + 24, true), true);
				out.set(u8.subarray(fr, fr + 8 * n), HDR + 16);
			}
		}
		// SAMPLE_REF: hdr (tid, ts) + u32 tgid, u32 stack, u16 flags, u16 nframes, u32 resync, u32 depth, u32 _pad, u64 insns, u64 sp
		const rlen = HDR + 40;
		const out = this.#room(rlen);
		if (!out) return;
		const o = new DataView(out.buffer, out.byteOffset, out.byteLength);
		o.setUint16(0, TEL.SAMPLE_REF, true);
		o.setUint16(2, rlen, true);
		o.setUint32(4, dv.getUint32(p + 4, true), true);
		o.setBigUint64(8, dv.getBigUint64(p + 8, true), true);
		o.setUint32(HDR, dv.getUint32(b, true), true);
		o.setUint32(HDR + 4, id, true);
		o.setUint16(HDR + 8, dv.getUint16(b + 6, true), true);
		o.setUint16(HDR + 10, n, true);
		o.setUint32(HDR + 12, dv.getUint32(b + 8, true), true);
		o.setUint32(HDR + 16, dv.getUint32(b + 12, true), true);
		o.setBigUint64(HDR + 24, dv.getBigUint64(b + 16, true), true);
		o.setBigUint64(HDR + 32, dv.getBigUint64(b + 32, true), true);
		void len;
	}

	/** The log so far (one array per chunk). */
	log(): Uint8Array[] {
		return [...this.chunks, this.cur.subarray(0, this.pos)];
	}

	stats(): TelemetryStats {
		return { ...this.st };
	}

	/**
	 * Called from wasm_tel_clock when the instrumented raw_copy_from_user
	 * wrapper has set kw_tel_cfu_on. The destination (`to`) is a kernel
	 * pointer in wasm linear memory and already holds the copied bytes.
	 */
	noteCopyFromUser(ts: bigint): void {
		const k = this.k;
		if (!k) return;
		const ex = k.exports as Record<string, unknown> | undefined;
		const on = ex?.kw_tel_cfu_on;
		if (!(on instanceof WebAssembly.Global) || !on.value) return;
		on.value = 0;
		const gTo = ex?.kw_tel_cfu_to, gN = ex?.kw_tel_cfu_n, gRet = ex?.kw_tel_cfu_ret;
		if (!(gTo instanceof WebAssembly.Global) || !(gN instanceof WebAssembly.Global) || !(gRet instanceof WebAssembly.Global)) return;
		const to = BigInt.asUintN(32, BigInt(gTo.value as bigint | number));
		const n = Number(gN.value);
		const rem = Number(gRet.value);
		const copied = n - rem;
		if (!Number.isFinite(copied) || copied <= 0) return;
		const keep = Math.min(copied, this.maxOneCopy);
		if (this.copiesBytes + keep > this.maxCopyBytes) {
			this.copiesDropped++;
			return;
		}
		const mem = new Uint8Array(k.memory.buffer);
		const off = Number(to);
		if (off < 0 || off + keep > mem.length) return;
		const bytes = mem.slice(off, off + keep);
		this.copies.push({ ts: Number(ts), n: copied, ret: rem, bytes, truncated: keep < copied });
		this.copiesBytes += keep;
	}

	/** Drop the kept log and copy payloads (the kernel ring is not reset). */
	clear(): void {
		this.drain();
		this.chunks = [];
		this.cur = new Uint8Array(1 << 20);
		this.pos = 0;
		this.stacks = new Map();
		this.st.bytes = 0;
		this.st.records = 0;
		this.st.samples = 0;
		this.st.stacks = 0;
		this.st.cut = 0;
		this.copies = [];
		this.copiesBytes = 0;
		this.copiesDropped = 0;
	}
}
