// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ivar Vong
// Forced telemetry (telemetry.ts): decode kwtel records into resolved
// samples, and turn them into folded stacks and a flame graph SVG.
//
// TelDecoder takes records one at a time (live, from Telemetry.drain(), or
// from a stored log) and keeps what samples need: each process's executable
// file mappings (EXEC resets them, MMAP adds, CLONE of a new process copies
// the parent's), each thread's command, and the samples themselves with
// their stacks resolved at once to (file, file offset) frames, so mappings
// that change later do not matter. Samples live in a bounded window (the
// newest `maxSamples`). folded() names the frames with ELF symbols through
// an ElfSource (the host reads the guest's files), and flameSvg() draws.

import { readElfSymbols, symbolAt, type ElfSyms } from "./profile.ts";

export const KWT = {
	PAD: 0, SAMPLE: 1, SWITCH: 2, EXEC: 3, MMAP: 4, SYS: 5, FAULT: 6, VM: 7, SOCK: 8, BLK: 9, CLONE: 10, EXIT: 11,
	COUNTERS: 12, BOOT: 13, STACK: 100, SAMPLE_REF: 101,
} as const;
const HDR = 16;
const dec = new TextDecoder();

interface Map1 { start: bigint; end: bigint; off: bigint; file: number }

/** A resolved frame: file index (-1: anonymous or unmapped) and offset in it (or the raw address). */
export interface Frame { file: number; off: number }

export interface TelSample { ts: number; tid: number; tgid: number; stack: number }

export class TelDecoder {
	maxSamples: number;
	files: string[] = [];
	fileIds = new Map<string, number>();
	maps = new Map<number, Map1[]>();
	comms = new Map<number, string>();
	procComm = new Map<number, string>();
	/** Resolved stacks (leaf first), deduplicated: (file, offset) pairs. */
	stacks: Float64Array[] = [];
	/** Stack ids by a 52-bit hash of their frames (a collision merges two stacks; at 1e5 stacks, odds ~1e-6). */
	stackIds = new Map<number, number>();
	/** Most distinct stacks kept; past it, those no sample in the window names are dropped. */
	maxStacks: number;
	/** Log stacks (STACK records) by their id: raw addresses, pc first. */
	rawStacks = new Map<number, bigint[]>();
	/** The newest maxSamples samples, a ring: ts, tid, tgid, stack. */
	sTs: Float64Array;
	sTid: Int32Array;
	sTgid: Int32Array;
	sStack: Int32Array;
	sHead = 0;
	sCount = 0;
	dropped = 0;
	period = 0;
	records = 0;
	firstTs = 0;
	lastTs = 0;

	constructor(maxSamples = 2_000_000, maxStacks = 200_000) {
		this.maxSamples = maxSamples;
		this.maxStacks = maxStacks;
		this.sTs = new Float64Array(maxSamples);
		this.sTid = new Int32Array(maxSamples);
		this.sTgid = new Int32Array(maxSamples);
		this.sStack = new Int32Array(maxSamples);
	}

	/** The samples in the window, oldest first. */
	*samples(): Generator<TelSample> {
		const n = this.maxSamples;
		for (let k = 0; k < this.sCount; k++) {
			const i = (this.sHead - this.sCount + k + n) % n;
			yield { ts: this.sTs[i]!, tid: this.sTid[i]!, tgid: this.sTgid[i]!, stack: this.sStack[i]! };
		}
	}

	/** Drop the stacks no sample in the window names (ids are renumbered). */
	#pruneStacks(): void {
		const n = this.maxSamples, used = new Map<number, number>(), keep: Float64Array[] = [];
		for (let k = 0; k < this.sCount; k++) {
			const i = (this.sHead - this.sCount + k + n) % n, id = this.sStack[i]!;
			let nid = used.get(id);
			if (nid === undefined) { nid = keep.length; keep.push(this.stacks[id]!); used.set(id, nid); }
			this.sStack[i] = nid;
		}
		const ids = new Map<number, number>();
		for (const [h, id] of this.stackIds) { const nid = used.get(id); if (nid !== undefined) ids.set(h, nid); }
		this.stacks = keep;
		this.stackIds = ids;
	}

	#file(path: string): number {
		let id = this.fileIds.get(path);
		if (id === undefined) {
			id = this.files.length;
			this.files.push(path);
			this.fileIds.set(path, id);
		}
		return id;
	}

	/** Feed every record of a log (or a ring's copy). */
	feedLog(b: Uint8Array): void {
		const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
		for (let p = 0; p + HDR <= b.length;) {
			const len = dv.getUint16(p + 2, true);
			if (len < HDR) break;
			this.feed(dv, p);
			p += len;
		}
	}

	/** One record at p (its header first). */
	feed(dv: DataView, p: number): void {
		const type = dv.getUint16(p, true);
		const tid = dv.getUint32(p + 4, true);
		const ts = Number(dv.getBigUint64(p + 8, true));
		const b = p + HDR;
		this.records++;
		if (ts) {
			if (!this.firstTs) this.firstTs = ts;
			if (ts > this.lastTs) this.lastTs = ts;
		}
		switch (type) {
		case KWT.BOOT:
			this.period = Number(dv.getBigUint64(b, true));
			break;
		case KWT.SWITCH: {
			const next = dv.getUint32(b, true);
			const comm = cstr(dv, b + 32, 16);
			this.comms.set(next, comm);
			break;
		}
		case KWT.EXEC: {
			const tgid = dv.getUint32(b, true);
			this.maps.set(tgid, []);
			const comm = cstr(dv, b + 8, 16);
			this.comms.set(tid, comm);
			this.procComm.set(tgid, comm);
			break;
		}
		case KWT.MMAP: {
			const tgid = dv.getUint32(b, true);
			const n = dv.getUint32(b + 44, true);
			const path = dec.decode(new Uint8Array(dv.buffer, dv.byteOffset + b + 48, n));
			const m: Map1 = { start: dv.getBigUint64(b + 8, true), end: dv.getBigUint64(b + 16, true), off: dv.getBigUint64(b + 24, true), file: this.#file(path) };
			let list = this.maps.get(tgid);
			if (!list) this.maps.set(tgid, list = []);
			// A new mapping replaces what it overlaps.
			const kept = list.filter((x) => x.end <= m.start || x.start >= m.end);
			kept.push(m);
			kept.sort((x, y) => (x.start < y.start ? -1 : 1));
			this.maps.set(tgid, kept);
			break;
		}
		case KWT.CLONE: {
			const child = dv.getUint32(b, true), ctgid = dv.getUint32(b + 4, true), tgid = dv.getUint32(b + 16, true);
			if (ctgid !== tgid) this.maps.set(ctgid, [...(this.maps.get(tgid) ?? [])]);
			const c = this.comms.get(tid);
			if (c) this.comms.set(child, c);
			break;
		}
		case KWT.EXIT: {
			const tgid = dv.getUint32(b, true);
			if (tid === tgid) this.maps.delete(tgid);
			break;
		}
		case KWT.STACK: {
			const id = dv.getUint32(b, true), n = dv.getUint32(b + 4, true);
			const fr: bigint[] = [];
			for (let i = 0; i < n; i++) fr.push(dv.getBigUint64(b + 8 + 8 * i, true));
			this.rawStacks.set(id, fr);
			break;
		}
		case KWT.SAMPLE: {
			const tgid = dv.getUint32(b, true), n = dv.getUint16(b + 4, true);
			const fr: bigint[] = [dv.getBigUint64(b + 24, true)];
			for (let i = 0; i < n; i++) fr.push(dv.getBigUint64(b + 40 + 8 * i, true));
			this.#sample(ts, tid, tgid, fr, (dv.getUint16(b + 6, true) & 1) !== 0);
			break;
		}
		case KWT.SAMPLE_REF: {
			const tgid = dv.getUint32(b, true), id = dv.getUint32(b + 4, true);
			const fr = this.rawStacks.get(id);
			if (fr) this.#sample(ts, tid, tgid, fr, (dv.getUint16(b + 8, true) & 1) !== 0);
			break;
		}
		}
	}

	#sample(ts: number, tid: number, tgid: number, raw: bigint[], trunc = false): void {
		const maps = this.maps.get(tgid) ?? [];
		const frames = new Float64Array(2 * (raw.length + (trunc ? 1 : 0)));
		let h1 = 0x811c9dc5, h2 = 0x01000193;
		// Deeper than the kernel kept: a marker between the leaf and the kept frames.
		if (trunc) frames[2] = -2;
		for (let i = 0; i < raw.length; i++) {
			// Return addresses point after the call: name the call.
			const a = i === 0 ? raw[i]! : raw[i]! - 4n;
			const m = findMap(maps, a);
			const file = m ? m.file : -1, off = m ? Number(a - m.start + m.off) : Number(a);
			const j = i === 0 || !trunc ? i : i + 1;
			frames[2 * j] = file;
			frames[2 * j + 1] = off;
			h1 = Math.imul(h1 ^ (file + 7), 0x01000193) ^ (off >>> 0);
			h1 = Math.imul(h1, 0x5bd1e995);
			h2 = Math.imul(h2 ^ ((off / 4294967296) | 0) ^ (i << 8), 0x85ebca6b) ^ (h1 >>> 13);
		}
		if (trunc) h2 ^= 0x7f4a7c15;
		const key = (h1 >>> 0) * 1048576 + ((h2 >>> 0) & 0xfffff) + raw.length / 1024;
		let id = this.stackIds.get(key);
		if (id === undefined) {
			if (this.stacks.length >= this.maxStacks) this.#pruneStacks();
			id = this.stacks.length;
			this.stacks.push(frames);
			this.stackIds.set(key, id);
		}
		const i = this.sHead;
		this.sTs[i] = ts; this.sTid[i] = tid; this.sTgid[i] = tgid; this.sStack[i] = id;
		this.sHead = (i + 1) % this.maxSamples;
		if (this.sCount < this.maxSamples) this.sCount++;
	}
}

function cstr(dv: DataView, at: number, n: number): string {
	const u = new Uint8Array(dv.buffer, dv.byteOffset + at, n);
	const z = u.indexOf(0);
	return dec.decode(z < 0 ? u : u.subarray(0, z));
}

function findMap(list: Map1[], a: bigint): Map1 | undefined {
	let lo = 0, hi = list.length - 1;
	while (lo <= hi) {
		const mid = (lo + hi) >> 1;
		const m = list[mid]!;
		if (a < m.start) hi = mid - 1;
		else if (a >= m.end) lo = mid + 1;
		else return m;
	}
	return undefined;
}

// ---- symbols ---------------------------------------------------------------------

/** Reads `len` bytes at `off` of a guest file (undefined: not available). */
export type RangeReader = (path: string, off: number, len: number) => Promise<Uint8Array | undefined>;

/**
 * The function symbols of a guest ELF file, read in pieces (the header, the
 * program and section headers, then only the symbol and string tables), so
 * a 30 MB server costs a few hundred KB.
 */
export async function readElfSparse(path: string, read: RangeReader): Promise<ElfSyms | undefined> {
	const h = await read(path, 0, 64);
	if (!h || h.length < 64 || h[0] !== 0x7f || h[1] !== 0x45 || h[4] !== 2 || h[5] !== 1) return undefined;
	const dv = new DataView(h.buffer, h.byteOffset, h.byteLength);
	const phoff = Number(dv.getBigUint64(32, true)), shoff = Number(dv.getBigUint64(40, true));
	const phsz = dv.getUint16(54, true) * dv.getUint16(56, true), shsz = dv.getUint16(58, true) * dv.getUint16(60, true);
	const parts: { off: number; b: Uint8Array }[] = [{ off: 0, b: h }];
	const ph = await read(path, phoff, phsz);
	if (ph) parts.push({ off: phoff, b: ph });
	const sh = shsz ? await read(path, shoff, shsz) : undefined;
	if (sh) {
		parts.push({ off: shoff, b: sh });
		const sv = new DataView(sh.buffer, sh.byteOffset, sh.byteLength);
		const n = sh.length / 64;
		const want = new Set<number>();
		for (let i = 0; i < n; i++) {
			const t = sv.getUint32(i * 64 + 4, true);
			if (t === 2 || t === 11) { want.add(i); want.add(sv.getUint32(i * 64 + 40, true)); }
		}
		// .symtab first: a file with one needs no .dynsym
		for (const i of want) {
			const off = Number(sv.getBigUint64(i * 64 + 24, true)), size = Number(sv.getBigUint64(i * 64 + 32, true));
			if (size > 64 << 20) continue;
			const b = await read(path, off, size);
			if (b) parts.push({ off, b });
		}
	}
	const end = Math.max(...parts.map((x) => x.off + x.b.length));
	const all = new Uint8Array(end);
	for (const x of parts) all.set(x.b, x.off);
	const e = readElfSymbols(all);
	if (!e || !ph) return e;
	// Function starts from .eh_frame_hdr (PT_GNU_EH_FRAME): a stripped file still has one per function.
	const pv = new DataView(ph.buffer, ph.byteOffset, ph.byteLength);
	for (let o = 0; o + 56 <= ph.length; o += 56) {
		if (pv.getUint32(o, true) !== 0x6474e550) continue;
		const off = Number(pv.getBigUint64(o + 8, true)), vaddr = Number(pv.getBigUint64(o + 16, true)), size = Number(pv.getBigUint64(o + 32, true));
		const hb = size > 0 && size < 32 << 20 ? await read(path, off, size) : undefined;
		if (hb) (e as ElfFns).starts = ehStarts(hb, vaddr);
	}
	return e;
}

export interface ElfFns extends ElfSyms { starts?: Float64Array }

/** The function start addresses of a .eh_frame_hdr at vaddr (its binary search table), sorted; empty if its encoding is not the usual one. */
function ehStarts(b: Uint8Array, vaddr: number): Float64Array {
	const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
	if (b.length < 12 || b[0] !== 1) return new Float64Array(0);
	const ptrEnc = b[1]!, cntEnc = b[2]!, tabEnc = b[3]!;
	let p = 4;
	const readEnc = (enc: number): number => {
		const f = enc & 0x0f;
		let v: number;
		if (f === 0x03) { v = dv.getUint32(p, true); p += 4; }
		else if (f === 0x0b) { v = dv.getInt32(p, true); p += 4; }
		else if (f === 0x04 || f === 0x0c) { v = Number(dv.getBigInt64(p, true)); p += 8; }
		else throw new Error("enc");
		return v;
	};
	try {
		readEnc(ptrEnc);
		const n = readEnc(cntEnc);
		if (tabEnc !== 0x3b || n <= 0 || p + n * 8 > b.length) return new Float64Array(0);
		const out = new Float64Array(n);
		for (let i = 0; i < n; i++) out[i] = vaddr + dv.getInt32(p + i * 8, true);
		out.sort();
		return out;
	} catch {
		return new Float64Array(0);
	}
}

/** The function at file offset `off`: its symbol, or `base+0x<start>` from the unwind table, or undefined. */
function fnAt(e: ElfFns, off: number, base: string): string | undefined {
	const seg = e.loads.find((l) => off >= l.off && off < l.off + l.size);
	if (!seg) return undefined;
	const va = off - seg.off + seg.vaddr;
	let start = -1;
	const st = e.starts;
	if (st && st.length) {
		let lo = 0, hi = st.length - 1;
		while (lo <= hi) { const mid = (lo + hi) >> 1; if (st[mid]! <= va) { start = st[mid]!; lo = mid + 1; } else hi = mid - 1; }
	}
	const s = symbolAt(e, off);
	if (s) {
		const m = /^(.*)\+0x([0-9a-f]+)(\??)$/.exec(s)!;
		const symStart = va - parseInt(m[2]!, 16);
		// A symbol that starts at or after the function's start (or no unwind table) names it.
		if (start < 0 || symStart >= start) {
			if (!m[3] || start < 0) return m[1];
		}
	}
	if (start >= 0) return `${base}+0x${(start - seg.vaddr + seg.off).toString(16)}`;
	return undefined;
}

export interface FoldOptions {
	/** Only samples at or after this many seconds before the last record. */
	seconds?: number;
	/** Only these processes (tgid) or commands. */
	tgids?: Set<number>;
	comms?: Set<string>;
	/** Prefix each frame with its file's basename (lib`sym). */
	modules?: boolean;
	/** Leave out a sample (the host's own symbol reads, say). */
	skip?: (s: TelSample, comm: string) => boolean;
}

export interface Folded {
	lines: Map<string, number>;
	samples: number;
	fromTs: number;
	toTs: number;
	period: number;
	files: number;
	symbolized: number;
}

/** Folded stacks (root first, `;`-separated, a count per line) of the decoder's samples. */
export async function folded(d: TelDecoder, read: RangeReader | undefined, o: FoldOptions = {}, cache = new Map<string, ElfSyms | null>()): Promise<Folded> {
	const toTs = d.lastTs;
	const fromTs = o.seconds ? toTs - o.seconds * 1e9 : 0;
	const picked = [...d.samples()].filter((s) => s.ts >= fromTs && (!o.tgids || o.tgids.has(s.tgid)) && (!o.comms || o.comms.has(d.comms.get(s.tid) ?? "")) && !o.skip?.(s, d.comms.get(s.tid) ?? ""));
	const counts = new Map<number, number>();
	for (const s of picked) counts.set(s.stack, (counts.get(s.stack) ?? 0) + 1);
	// The files the picked stacks name.
	const used = new Set<number>();
	for (const id of counts.keys()) { const fr = d.stacks[id]!; for (let i = 0; i < fr.length; i += 2) if (fr[i]! >= 0) used.add(fr[i]!); }
	let symbolized = 0;
	if (read) {
		for (const fi of used) {
			const path = d.files[fi]!;
			if (cache.has(path)) continue;
			let e: ElfSyms | undefined;
			try { e = await readElfSparse(path, read); } catch { e = undefined; }
			cache.set(path, e ?? null);
		}
	}
	const name = (f: Frame): string => {
		if (f.file === -2) return "[truncated]";
		if (f.file < 0) return `[anon 0x${f.off.toString(16)}]`;
		const path = d.files[f.file]!;
		const base = path.slice(path.lastIndexOf("/") + 1);
		const e = cache.get(path);
		const fn = e ? fnAt(e, f.off, base) : undefined;
		if (fn) {
			symbolized++;
			return o.modules && !fn.startsWith(base + "+") ? `${base}\`${fn}` : fn;
		}
		return `${base}+0x${f.off.toString(16)}`;
	};
	const lines = new Map<string, number>();
	const byStackTid = new Map<string, number>();
	for (const s of picked) {
		const k = `${s.stack}/${s.tgid}/${d.comms.get(s.tid) ?? ""}`;
		byStackTid.set(k, (byStackTid.get(k) ?? 0) + 1);
	}
	for (const [k, n] of byStackTid) {
		const [sid, , comm] = k.split("/");
		const fr = d.stacks[Number(sid)]!;
		const parts = [comm || "?"];
		for (let i = fr.length - 2; i >= 0; i -= 2) parts.push(name({ file: fr[i]!, off: fr[i + 1]! }).replace(/;/g, ":"));
		const line = parts.join(";");
		lines.set(line, (lines.get(line) ?? 0) + n);
	}
	return { lines, samples: picked.length, fromTs, toTs, period: d.period, files: used.size, symbolized };
}

export function foldedText(f: Folded): string {
	return [...f.lines].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([l, n]) => `${l} ${n}`).join("\n") + "\n";
}

// ---- flame graph -------------------------------------------------------------------

interface Node { name: string; n: number; kids: Map<string, Node> }

const esc = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function hue(name: string): string {
	let h = 0;
	for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
	const r = 205 + (h % 50), g = 60 + ((h >> 8) % 140), b = (h >> 16) % 55;
	return `rgb(${r},${g},${b})`;
}

/** A flame graph (root at the bottom, width by samples) of folded stacks, as a standalone SVG. */
export function flameSvg(lines: Map<string, number>, title: string, subtitle = "", width = 1200): string {
	const root: Node = { name: "all", n: 0, kids: new Map() };
	let depth = 0;
	for (const [line, n] of lines) {
		const parts = line.split(";");
		depth = Math.max(depth, parts.length);
		let at = root;
		at.n += n;
		for (const p of parts) {
			let k = at.kids.get(p);
			if (!k) at.kids.set(p, k = { name: p, n: 0, kids: new Map() });
			k.n += n;
			at = k;
		}
	}
	const fh = 16, pad = 10, top = 46;
	const height = top + (depth + 1) * fh + pad + 20;
	const total = root.n || 1;
	const scale = (width - 2 * pad) / total;
	const out: string[] = [];
	out.push(`<?xml version="1.0" standalone="no"?>`);
	out.push(`<svg version="1.1" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg" font-family="Verdana,sans-serif" font-size="11">`);
	out.push(`<style>.f:hover rect{stroke:#000;stroke-width:0.5} text{pointer-events:none}</style>`);
	out.push(`<rect x="0" y="0" width="${width}" height="${height}" fill="#fdfdf6"/>`);
	out.push(`<text x="${width / 2}" y="20" text-anchor="middle" font-size="15">${esc(title)}</text>`);
	if (subtitle) out.push(`<text x="${width / 2}" y="36" text-anchor="middle" fill="#555">${esc(subtitle)}</text>`);
	const draw = (n: Node, x: number, level: number): void => {
		const w = n.n * scale;
		if (w < 0.3) return;
		const y = height - pad - 20 - (level + 1) * fh;
		const pct = ((100 * n.n) / total).toFixed(2);
		out.push(`<g class="f"><title>${esc(n.name)} (${n.n} samples, ${pct}%)</title><rect x="${x.toFixed(2)}" y="${y}" width="${w.toFixed(2)}" height="${fh - 1}" fill="${level === 0 ? "#c8c8c8" : hue(n.name)}" rx="2"/>`);
		const chars = Math.floor((w - 4) / 6.5);
		if (chars >= 3) out.push(`<text x="${(x + 3).toFixed(2)}" y="${y + fh - 4}">${esc(n.name.length > chars ? n.name.slice(0, chars - 2) + ".." : n.name)}</text>`);
		out.push(`</g>`);
		let cx = x;
		for (const k of [...n.kids.values()].sort((a, b) => (a.name < b.name ? -1 : 1))) {
			draw(k, cx, level + 1);
			cx += k.n * scale;
		}
	};
	draw(root, pad, 0);
	out.push(`<text x="${pad}" y="${height - 6}" fill="#555">${total} samples</text>`);
	out.push(`</svg>`);
	return out.join("\n");
}
