// SPDX-License-Identifier: MIT
// Wasm-native processes: the host side of the kernel's kwnative.c.
//
// When the guest execs an ELF whose GNU build-id the registry knows, the
// kernel asks this host to run the matching precompiled WebAssembly.Module
// instead of interpreting the arm64 code. The task stays an ordinary task
// (pid, mm, files, credentials, signals); only "run user code" changes.
//
//   wasm_native_lookup(id, len) -> handle        is there a module for this build-id?
//   wasm_native_start(handle, pid, uaddr, phys, npages, parent) -> id
//                                                 a new instance for the task, with its
//                                                 bounce buffer (user address, page list);
//                                                 parent: the task is a fork of that instance's
//                                                 (it runs the role the parent gave its fork)
//   wasm_native_run(id, regs) -> KW_EV_*          (JSPI) run until the next syscall
//   wasm_native_release(id)                       the task exited or exec'd
//   wasm_native_copy(id, op, k, u, n) -> left     a direct task's uaccess: copy between
//                                                 kernel memory at k and the program's
//                                                 memory at u (op 0 from it, 1 to it,
//                                                 2 zeros to it); the bytes not copied
//
// The program runs on a stack of its own (WebAssembly.promising). A syscall
// from it (its glue calls NativeTask.sys) is handed to the
// kernel as kwemu would: x8 and x0-x5 in the task's pt_regs, then
// KW_EV_SYSCALL; the kernel runs it through the arm64 table, and the next
// wasm_native_run() reads x0 and resumes the module. So each syscall costs
// two stack switches and the kernel's own work, nothing else: the kernel's
// VFS, page cache, sockets, futexes and /proc serve native and arm64 tasks
// alike.
//
// User memory, two ways. A direct program (NativeModule.direct) owns it:
// the kernel has no address for it and copies through wasm_native_copy()
// from and to whatever NativeTask.umem returns, usually a module's own
// memory. Pointer arguments are then addresses in that memory, every
// syscall takes them as they are, and a module whose libc speaks the
// kernel's ABI (arm64's numbers and layouts) needs no glue at all.
// Otherwise pointer arguments point into the task's bounce buffer: pinned
// anonymous pages in its address space, which this side addresses by
// physical address (an offset into the kernel's memory), and the glue
// copies between its module's memory and the buffer.
//
// The glue is the caller's: a program is a function of its task that
// returns the exit code (NativeProgram.main). It may instantiate any
// module the embedder holds; the kernel only knows the build-id of the ELF
// the program stands in for. A module's memory is outside guest RAM:
// `reserve` accounts for it (isolate budget).

/** What a fork of a native task runs: the glue's own notion (it starts over from it). */
export type NativeRole = unknown;

/** kwnative.c KW_NATIVE_DIRECT: a module handle whose program owns its user memory. */
const DIRECT = 0x10000;

export const KW_EV_SYSCALL = 1;
export const KW_EV_FAULT = 2;
export const KW_EV_ILLEGAL = 3;

/** pc while the kernel runs a native task's syscall: a restart moves it back by 4. */
const SYSCALL_PC = 0x1000n;
const PC_OFF = 31 * 8 + 8; // struct kw_regs: x[31], sp, pc

/** One registered program: what runs instead of the arm64 code of an ELF. */
export interface NativeModule {
	/** For logs: "kwrun". */
	name: string;
	/** GNU build-ids (hex) of the arm64 ELFs this program stands in for. */
	buildIds: string[];
	/**
	 * The program's user memory is its own: it sets task.umem before its
	 * first syscall, and pointers are addresses in that. No bounce buffer.
	 * Needs a kernel whose kwnative.c has KW_NATIVE_DIRECT.
	 */
	direct?: boolean;
	/**
	 * The program: runs on the task (its syscalls through task.sys, its
	 * memory through the bounce buffer) and resolves with the exit code. It
	 * never resolves after an execve that succeeded.
	 */
	main: (task: NativeTask, host: NativeHost) => Promise<number>;
}

export interface NativeOptions {
	modules: NativeModule[];
	/**
	 * Account `bytes` more (positive) or fewer of module memory; false refuses
	 * the growth (the module then sees ENOMEM from its allocator).
	 */
	reserve?: (bytes: number) => boolean;
	log?: (m: string) => void;
	/** Log every syscall of native tasks (debugging). */
	trace?: boolean;
	/** Time every syscall (NativeStats.kernelMs, moduleMs): two clock reads per syscall. */
	time?: boolean;
}

export interface NativeStats {
	execs: number;
	syscalls: number;
	instances: number;
	memoryBytes: number;
	/** Most module memory at once (bytes). */
	peakBytes: number;
	/** Wall ms from a syscall's hand-off to its result (the kernel, and whatever ran meanwhile). */
	kernelMs: number;
	/** Wall ms in the modules between syscalls. */
	moduleMs: number;
	/** Syscalls by number. */
	byNr: Record<number, number>;
}

/** Linux errno to WASI errno (Emscripten's numbering). */
const LINUX_TO_WASI: Record<number, number> = {
	1: 63, 2: 44, 3: 71, 4: 27, 5: 29, 6: 60, 7: 1, 8: 45, 9: 8, 10: 12, 11: 6, 12: 48, 13: 2, 14: 21, 16: 10,
	17: 20, 18: 75, 19: 43, 20: 54, 21: 31, 22: 28, 23: 41, 24: 33, 25: 59, 26: 74, 27: 22, 28: 51, 29: 70,
	30: 69, 31: 34, 32: 64, 33: 18, 34: 68, 35: 16, 36: 37, 37: 46, 38: 52, 39: 55, 40: 32, 42: 49, 43: 24,
	61: 61, 67: 47, 71: 65, 72: 36, 74: 9, 75: 61, 84: 25, 88: 57, 89: 17, 90: 35, 91: 67, 92: 50, 93: 66,
	94: 66, 95: 58, 96: 5, 97: 5, 98: 3, 99: 4, 100: 38, 101: 40, 102: 39, 103: 13, 104: 15, 105: 42, 106: 30,
	107: 53, 108: 64, 110: 73, 111: 14, 112: 23, 113: 23, 114: 7, 115: 26, 116: 72, 122: 19, 125: 11, 130: 62,
	131: 56,
};
export function wasiErrno(linux: number): number {
	return LINUX_TO_WASI[linux] ?? 29; // EIO
}

/**
 * The kernel side of one native task: its pending syscall, the waits on
 * both sides, and its bounce buffer.
 */
export class NativeTask {
	readonly id: number;
	readonly pid: number;
	readonly uaddr: number;
	readonly bounceBytes: number;
	readonly name: string;
	#phys: number[];
	#contig: boolean;
	#kmem: () => WebAssembly.Memory;
	#k8: Uint8Array | null = null;
	#regs = 0;
	#pending: { nr: number; a: bigint[] } | null = null;
	#result: ((r: bigint) => void) | null = null;
	#kernelWait: ((ev: number) => void) | null = null;
	#ended: number = 0; // a KW_EV_* trap to report, or -1: exited
	#started = false;
	#main: () => Promise<number>;
	#onSyscall: (nr: number, kernelMs: number, moduleMs: number) => void;
	#tIssue = 0;
	#tResume = 0;
	released = false;
	/**
	 * A direct program's user memory, address 0 first: the kernel's uaccess
	 * reads and writes it (wasm_native_copy). Called on every copy, so it
	 * may return a fresh view after the memory grew.
	 */
	umem: (() => Uint8Array) | null = null;
	/** Called when the kernel drops the instance (exit, exec, the kernel's end). */
	onRelease?: () => void;
	log: (m: string) => void;
	/** What the next fork of this task runs (the glue sets it before it forks). */
	forkRole: NativeRole | null = null;
	/** Set at start: the fork's parent instance. */
	parent = 0;

	constructor(o: { id: number; pid: number; uaddr: number; phys: number[]; kmem: () => WebAssembly.Memory; name: string; log: (m: string) => void; onSyscall: (nr: number, kernelMs: number, moduleMs: number) => void; main: (t: NativeTask) => () => Promise<number> }) {
		this.id = o.id;
		this.pid = o.pid;
		this.uaddr = o.uaddr;
		this.#phys = o.phys;
		this.bounceBytes = o.phys.length * 4096;
		this.#contig = o.phys.every((p, i) => i === 0 || p === o.phys[i - 1]! + 4096);
		this.#kmem = o.kmem;
		this.name = o.name;
		this.log = o.log;
		this.#onSyscall = o.onSyscall;
		this.#main = o.main(this);
	}

	#kernel8(): Uint8Array {
		const b = this.#kmem().buffer;
		if (!this.#k8 || this.#k8.buffer !== b) this.#k8 = new Uint8Array(b);
		return this.#k8;
	}

	/** Copy `src` into the bounce buffer at `off`. */
	put(off: number, src: Uint8Array): void {
		const k = this.#kernel8();
		if (off < 0 || off + src.length > this.bounceBytes) throw new RangeError("bounce overflow");
		if (this.#contig) {
			k.set(src, this.#phys[0]! + off);
			return;
		}
		for (let i = 0; i < src.length;) {
			const o = off + i, po = o & 4095, n = Math.min(4096 - po, src.length - i);
			k.set(src.subarray(i, i + n), this.#phys[o >>> 12]! + po);
			i += n;
		}
	}

	/** Copy `len` bytes at bounce offset `off` into `dst` at `at`. */
	get(off: number, len: number, dst: Uint8Array, at: number): void {
		const k = this.#kernel8();
		if (off < 0 || off + len > this.bounceBytes) throw new RangeError("bounce overflow");
		if (this.#contig) {
			const p = this.#phys[0]! + off;
			dst.set(k.subarray(p, p + len), at);
			return;
		}
		for (let i = 0; i < len;) {
			const o = off + i, po = o & 4095, n = Math.min(4096 - po, len - i);
			const p = this.#phys[o >>> 12]! + po;
			dst.set(k.subarray(p, p + n), at + i);
			i += n;
		}
	}

	/** A copy of `len` bytes at bounce offset `off`. */
	bytes(off: number, len: number): Uint8Array {
		const b = new Uint8Array(len);
		this.get(off, len, b, 0);
		return b;
	}

	/**
	 * Hand syscall `nr` to the kernel; resolves with its result (x0, signed;
	 * negative: -errno). Never resolves for exit and exit_group.
	 */
	trace = false;
	time = false;

	sys(nr: number, ...a: (number | bigint)[]): Promise<bigint> {
		if (this.trace) {
			const p = this.#sys(nr, ...a);
			p.then((r) => this.log(`[native] ${this.name}[${this.pid}] ${nr}(${a.map((v) => typeof v === "bigint" ? `0x${BigInt.asUintN(64, v).toString(16)}` : v).join(", ")}) = ${r}`));
			return p;
		}
		return this.#sys(nr, ...a);
	}

	#sys(nr: number, ...a: (number | bigint)[]): Promise<bigint> {
		if (this.#result) throw new Error(`native ${this.name}[${this.pid}]: syscall ${nr} while syscall ${this.#pending?.nr} is pending`);
		return new Promise<bigint>((resolve) => {
			this.#result = resolve;
			this.#pending = { nr, a: a.map((v) => BigInt.asUintN(64, BigInt(v))) };
			const w = this.#kernelWait;
			if (w) {
				this.#kernelWait = null;
				w(this.#issue());
			}
		});
	}

	#issue(): number {
		const p = this.#pending!;
		this.#pending = null;
		const dv = new DataView(this.#kmem().buffer);
		const r = this.#regs;
		for (let i = 0; i < 6; i++) dv.setBigUint64(r + i * 8, p.a[i] ?? 0n, true);
		dv.setBigUint64(r + 8 * 8, BigInt(p.nr), true);
		dv.setBigUint64(r + PC_OFF, SYSCALL_PC, true);
		if (this.time) {
			const now = performance.now();
			this.#onSyscall(p.nr, 0, this.#tResume ? now - this.#tResume : 0);
			this.#tIssue = now;
		} else this.#onSyscall(p.nr, 0, 0);
		return KW_EV_SYSCALL;
	}

	/** wasm_native_run(): the last syscall's result in, the next syscall out. */
	run(regs: number): number | Promise<number> {
		this.#regs = regs;
		if (!this.#started) {
			this.#started = true;
			this.#main().then(
				(code) => this.#end(-1, code),
				(e) => this.#trap(e));
		} else if (this.#result) {
			const dv = new DataView(this.#kmem().buffer);
			if (dv.getBigUint64(regs + PC_OFF, true) !== SYSCALL_PC) {
				// The kernel restarts the syscall (a signal without a handler
				// interrupted it): as an SVC re-executed, with the registers it set.
				dv.setBigUint64(regs + PC_OFF, SYSCALL_PC, true);
				return KW_EV_SYSCALL;
			}
			const r = this.#result;
			this.#result = null;
			if (this.time) {
				this.#tResume = performance.now();
				this.#onSyscall(-1, this.#tResume - this.#tIssue, 0);
			}
			r(dv.getBigInt64(regs, true));
		}
		if (this.#pending) return this.#issue();
		if (this.#ended) return this.#endEvent();
		return new Promise<number>((resolve) => (this.#kernelWait = resolve));
	}

	#endEvent(): number {
		if (this.#ended > 0) {
			const ev = this.#ended;
			this.#ended = -1; // reported: if the kernel comes back, make it exit
			return ev;
		}
		// Exited without exit_group (main returned), or after a reported trap.
		this.#pending = { nr: 94, a: [BigInt(this.#exitCode)] };
		this.#result = () => {};
		return this.#issue();
	}

	#exitCode = 0;

	#end(ev: number, code = 0): void {
		this.#exitCode = code & 255;
		this.#ended = ev;
		this.#result = null;
		const w = this.#kernelWait;
		if (w) {
			this.#kernelWait = null;
			w(this.#endEvent());
		}
	}

	#trap(e: unknown): void {
		const msg = (e as Error)?.message ?? String(e);
		this.log(`[native] ${this.name}[${this.pid}]: ${(e as Error)?.name ?? "error"}: ${msg}`);
		if ((e as Error)?.stack) this.log(String((e as Error).stack).split("\n").slice(0, 8).join("\n"));
		this.#exitCode = 128 + 4;
		this.#end(/out of bounds/i.test(msg) ? KW_EV_FAULT : KW_EV_ILLEGAL);
	}
}

/** The registry and the kernel's four imports. */
export class NativeHost {
	#opts: NativeOptions;
	#kmem: () => WebAssembly.Memory;
	#byId = new Map<string, number>();
	#tasks = new Map<number, NativeTask>();
	#next = 1;
	/** Roles of forked children that have not started yet, by pid. */
	#childRoles = new Map<number, NativeRole>();
	log: (m: string) => void;
	stats: NativeStats = { execs: 0, syscalls: 0, instances: 0, memoryBytes: 0, peakBytes: 0, kernelMs: 0, moduleMs: 0, byNr: {} };

	constructor(opts: NativeOptions | undefined, kmem: () => WebAssembly.Memory, log: (m: string) => void) {
		this.#opts = opts ?? { modules: [] };
		this.#kmem = kmem;
		this.log = this.#opts.log ?? log;
		this.#opts.modules.forEach((m, i) => {
			for (const id of m.buildIds) this.#byId.set(id.toLowerCase(), (i + 1) | (m.direct ? DIRECT : 0));
		});
	}

	/** Account module memory (isolate budget): false refuses. */
	reserve(bytes: number): boolean {
		if (bytes > 0 && this.#opts.reserve && !this.#opts.reserve(bytes)) return false;
		if (bytes < 0) this.#opts.reserve?.(bytes);
		this.stats.memoryBytes += bytes;
		if (this.stats.memoryBytes > this.stats.peakBytes) this.stats.peakBytes = this.stats.memoryBytes;
		return true;
	}

	/** The parent's fork returned `pid`: the role it runs, if it has not started yet. */
	noteChild(pid: number, role: NativeRole): void {
		if (![...this.#tasks.values()].some((t) => t.pid === pid && t.parent)) this.#childRoles.set(pid, role);
	}

	/** At a fork's start: the role its parent gave it. */
	takeRole(t: NativeTask): NativeRole | null {
		if (!t.parent) return null;
		const r = this.#childRoles.get(t.pid);
		if (r) { this.#childRoles.delete(t.pid); return r; }
		return this.#tasks.get(t.parent)?.forkRole ?? null;
	}

	/** The kernel has ended: drop every instance (and its memory's reservation). */
	releaseAll(): void {
		for (const t of this.#tasks.values()) {
			t.released = true;
			t.onRelease?.();
		}
		this.#tasks.clear();
		this.stats.instances = 0;
	}

	imports(): Record<string, unknown> {
		const h = this;
		const mem = () => new Uint8Array(this.#kmem().buffer);
		return {
			wasm_native_lookup(id: number | bigint, len: number | bigint): number {
				if (!h.#byId.size) return 0;
				const b = mem().subarray(Number(id), Number(id) + Number(len));
				const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
				return h.#byId.get(hex) ?? 0;
			},
			wasm_native_start(handle: number, pid: number, uaddr: number | bigint, phys: number | bigint, npages: number | bigint, parent: number): number {
				const m = h.#opts.modules[(handle & (DIRECT - 1)) - 1];
				if (!m) return 0;
				const dv = new DataView(h.#kmem().buffer);
				const pages: number[] = [];
				for (let i = 0; i < Number(npages); i++) pages.push(Number(dv.getBigUint64(Number(phys) + i * 8, true)));
				const id = h.#next++;
				try {
					const t = new NativeTask({
						id, pid, uaddr: Number(uaddr), phys: pages, kmem: h.#kmem, name: m.name, log: h.log,
						onSyscall: (nr, km, mm) => {
							const st = h.stats;
							if (nr >= 0) { st.syscalls++; st.byNr[nr] = (st.byNr[nr] ?? 0) + 1; }
							st.kernelMs += km;
							st.moduleMs += mm;
						},
						main: (task) => { task.parent = parent | 0; return () => m.main(task, h); },
					});
					t.trace = !!h.#opts.trace;
					t.time = !!h.#opts.time;
					h.#tasks.set(id, t);
					if (t.trace) h.log(`[native] ${m.name}[${pid}]: instance ${id}, bounce 0x${t.uaddr.toString(16)} (${pages.length} pages)`);
				} catch (e) {
					h.log(`[native] ${m.name}[${pid}]: cannot start (${(e as Error)?.message ?? e}); running the arm64 ELF`);
					return 0;
				}
				h.stats.execs++;
				h.stats.instances = h.#tasks.size;
				return id;
			},
			wasm_native_run: new WebAssembly.Suspending((id: number, regs: number | bigint): number | Promise<number> => {
				const t = h.#tasks.get(id);
				if (!t) {
					h.log(`[native] run of unknown instance ${id}`);
					return KW_EV_ILLEGAL;
				}
				return t.run(Number(regs));
			}),
			wasm_native_copy(id: number, op: number, k: number | bigint, u: number | bigint, n: number): number {
				const um = h.#tasks.get(id)?.umem?.();
				if (!um) return n;
				const ua = Number(u), ka = Number(k), len = ua >= um.length ? 0 : Math.min(n, um.length - ua);
				if (len) {
					const km = mem();
					if (op === 0) km.set(um.subarray(ua, ua + len), ka);
					else if (op === 1) um.set(km.subarray(ka, ka + len), ua);
					else um.fill(0, ua, ua + len);
				}
				return n - len;
			},
			wasm_native_release(id: number): void {
				const t = h.#tasks.get(id);
				if (!t) return;
				t.released = true;
				h.#tasks.delete(id);
				h.stats.instances = h.#tasks.size;
				t.onRelease?.();
			},
		};
	}
}
