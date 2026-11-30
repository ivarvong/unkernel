// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ivar Vong
// kotel: live OpenTelemetry traces of a guest's unmodified servers, from the
// kernel's forced telemetry alone (telemetry.ts, kernel kwtel: SOCK records
// plus the first bytes each socket read or write moved, DATA, and the file
// behind slow file calls, PATH).
//
// A Kotel takes every record as Telemetry.drain() takes it off the ring
// (feed()), and keeps only what open requests need:
// - sockets by their struct sock: who accepted or connected them, which
//   processes hold them (fork shares them), their peer (AF_UNIX by struct
//   sock, loopback TCP by ports), the protocol their first bytes show (HTTP,
//   FastCGI, MySQL/MariaDB, other) and that protocol's state;
// - per thread, the span it works for: a server thread is bound to the
//   request it read last; a thread that reads a socket whose other end is
//   bound (php-fpm's FastCGI socket, MariaDB's client socket) is bound to
//   that end's span. Its on-CPU time (switch records), samples, slow system
//   calls, slow file calls, major faults (swap-in waits) and connects go to
//   that span.
// A request starts at an HTTP request read on an accepted socket nothing in
// the guest is known to have sent (or that a bound client sent: then it
// joins that trace), and ends when its response is written and the socket
// closes (or the next request on it starts). After a short grace for its
// children it is sampled (head ratio by trace id, the caller's traceparent
// flag; always kept: 5xx, errors, slow) and exported as OTLP/HTTP JSON in
// batches. Memory is bounded: open requests, sockets, spans per trace and
// the export queue are capped, and what a cap turns away is counted.

/** Kotel options (env: KOTEL_*, OTEL_EXPORTER_OTLP_*). */
export interface KotelOptions {
	/** OTLP/HTTP base (…/v1/traces is added unless it ends with it). Unset: traces only go to onTrace. */
	endpoint?: string;
	/** Extra request headers (OTEL_EXPORTER_OTLP_HEADERS: k=v,k2=v2). */
	headers?: Record<string, string>;
	/** service.namespace and host.name of every resource (the VM id). */
	vm?: string;
	/** Extra resource attributes. */
	resource?: Record<string, string | number | boolean>;
	/** Head sampling ratio, 0..1 (default 1). */
	sampleRatio?: number;
	/** Requests at least this slow are always kept (default 1000 ms). */
	slowMs?: number;
	/** System calls at least this slow become spans (default 10 ms). */
	slowSyscallMs?: number;
	/** File calls at least this slow become spans with their path (default 1 ms; the kernel's path_ns). */
	fileIoMs?: number;
	/** Bytes of each socket read and write the kernel copies (default 1024; the kernel's data_cap, at most 4096). */
	dataCap?: number;
	/** Requests assembled at once (default 256); more are counted and not traced. */
	maxOpenRequests?: number;
	/** Spans per trace (default 2000); more are counted on the root. */
	maxSpansPerTrace?: number;
	/** Sockets tracked (default 8192); the least recently used go first. */
	maxSockets?: number;
	/** Spans waiting for export (default 20000); the oldest go first. */
	maxQueueSpans?: number;
	/** Spans per export request (default 1000), and the longest a span waits (default 2000 ms). */
	batchSpans?: number;
	flushMs?: number;
	/** Guest ms a finished request waits for its children to end (default 250). */
	graceMs?: number;
	/** Every finished request (sampled or not), after its spans are built. */
	onTrace?: (t: KotelTrace) => void;
	/** Override the POST (tests). */
	post?: (url: string, body: string, headers: Record<string, string>) => Promise<number>;
	/** Unix ns of guest monotonic ns 0 (default: measured at the first record). */
	epochOffsetNs?: bigint;
	/** Now, in guest monotonic ns (Telemetry passes the kernel's clock). */
	guestNowNs?: () => number;
}

export interface KotelStats {
	requests: number;
	sampled: number;
	keptSlow: number;
	keptError: number;
	unsampled: number;
	spans: number;
	exportedSpans: number;
	exportRequests: number;
	exportFailures: number;
	droppedQueueSpans: number;
	droppedRequests: number;
	droppedSpans: number;
	sockets: number;
	openRequests: number;
	queries: number;
	lastError?: string;
}

type AttrV = string | number | boolean;

export interface KSpan {
	id: string;
	parent?: KSpan;
	name: string;
	kind: 1 | 2 | 3; // internal, server, client
	start: number;
	end: number;
	open: boolean;
	tgid: number;
	tid: number;
	attrs: Record<string, AttrV>;
	error?: string;
	cpuNs: number;
	samples: number;
	last: number;
	kids: number;
}

export interface KotelTrace {
	traceId: string;
	root: KSpan;
	spans: KSpan[];
	sampled: boolean;
	why: string;
	/** Share of the root's wall time its children cover (union), 0..1. */
	coverage: number;
	durMs: number;
	status?: number;
	queries: number;
}

interface Req {
	traceId: string;
	parentSpanId?: string;
	headSampled: boolean;
	root: KSpan;
	spans: KSpan[];
	dropped: number;
	ended: boolean;
	endAt: number;
	status?: number;
	queries: number;
	tracestate?: string;
	readReq?: KSpan;
	resp?: KSpan;
}

interface Bind { req: Req; span: KSpan }

interface Conn {
	sk: number;
	family: number;
	server: boolean;
	tgid: number;
	lport: number;
	rport: number;
	raddr: number;
	laddr: number;
	peer: number;
	holders: Set<number>;
	proto?: "http" | "fcgi" | "mysql" | "raw";
	/** What this end works for (a client's caller, a server end's server span or request). */
	bind?: Bind;
	/** A client end's span (the connection) and a server end's span (the work for the peer). */
	span?: KSpan;
	used: number;
	// HTTP server end
	req?: Req;
	head?: string;
	respStarted?: boolean;
	respBytes?: number;
	reqBytes?: number;
	lastWriteEnd?: number;
	acceptEnd?: number;
	nreq?: number;
	// HTTP client end
	creq?: KSpan;
	// MySQL client end
	db?: { system: string; version?: string; namespace?: string; q?: KSpan; qBytes?: number; lastReadEnd?: number; first?: boolean; stmts: Map<number, string>; pendingPrepare?: string; seq?: number };
	// FastCGI server end: params seen
	fcgiDone?: boolean;
}

interface Thread { tgid: number; bind?: Bind; swap?: KSpan; file?: KSpan }

const HDR = 16;
const S_ACCEPT = 1, S_CONNECT = 2, S_READ = 3, S_WRITE = 4, S_CLOSE = 5, S_SHUTDOWN = 6;
const AF_UNIX = 1, AF_INET = 2;
const T = { SAMPLE: 1, SWITCH: 2, EXEC: 3, SYS: 5, FAULT: 6, VM: 7, SOCK: 8, CLONE: 10, EXIT: 11, DATA: 14, PATH: 15, SAMPLE_REF: 101 };
const td = new TextDecoder("latin1");

/** arm64 system call names (the ones spans can name). */
export const SYSCALLS: Record<number, string> = { 17: "getcwd", 20: "epoll_create1", 21: "epoll_ctl", 22: "epoll_pwait", 23: "dup", 24: "dup3", 25: "fcntl", 29: "ioctl", 32: "flock", 34: "mkdirat", 35: "unlinkat", 46: "ftruncate", 47: "fallocate", 48: "faccessat", 53: "fchmodat", 56: "openat", 57: "close", 59: "pipe2", 61: "getdents64", 62: "lseek", 63: "read", 64: "write", 65: "readv", 66: "writev", 67: "pread64", 68: "pwrite64", 69: "preadv", 70: "pwritev", 71: "sendfile", 72: "pselect6", 73: "ppoll", 78: "readlinkat", 79: "newfstatat", 80: "fstat", 82: "fsync", 83: "fdatasync", 84: "sync_file_range", 88: "utimensat", 93: "exit", 94: "exit_group", 98: "futex", 101: "nanosleep", 115: "clock_nanosleep", 124: "sched_yield", 134: "rt_sigaction", 135: "rt_sigprocmask", 160: "uname", 167: "prctl", 172: "getpid", 178: "gettid", 198: "socket", 202: "accept", 203: "connect", 206: "sendto", 207: "recvfrom", 208: "setsockopt", 210: "shutdown", 211: "sendmsg", 212: "recvmsg", 214: "brk", 215: "munmap", 216: "mremap", 220: "clone", 221: "execve", 222: "mmap", 226: "mprotect", 233: "madvise", 242: "accept4", 260: "wait4", 261: "prlimit64", 276: "renameat2", 278: "getrandom", 285: "copy_file_range", 291: "statx", 435: "clone3", 441: "epoll_pwait2" };
/** Waits that a parent span already shows (event loops, accept, child waits): never slow-syscall spans. */
const WAIT_SYS = new Set([22, 441, 72, 73, 202, 242, 260, 124]);
/** File calls (with PATH when slow). */
const FILE_SYS = new Set([63, 64, 65, 66, 67, 68, 69, 70, 82, 83, 84, 61, 80, 46, 47, 32, 25, 71, 56, 79, 291]);
const SOCK_RW = new Set([63, 64, 65, 66, 206, 207, 211, 212, 71]);

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function randId(n: number): string {
	const b = new Uint8Array(n);
	crypto.getRandomValues(b);
	if (b.every((x) => x === 0)) b[0] = 1;
	return hex(b);
}
const ipv4 = (a: number) => `${a & 255}.${(a >>> 8) & 255}.${(a >>> 16) & 255}.${a >>> 24}`;
const isLoop = (a: number) => (a & 255) === 127;

// ---- protocol parsing ----------------------------------------------------------

const HTTP_REQ = /^([A-Z]{3,10}) (\S+) HTTP\/(1\.[01])\r\n/;

export interface HttpHead { method: string; target: string; version: string; headers: Map<string, string>; headLen: number }

/** A request head (headers lower-cased), if `s` holds one up to its blank line (or `partial`: as far as it goes). */
export function parseHttpRequest(s: string, partial = false): HttpHead | undefined {
	const m = HTTP_REQ.exec(s);
	if (!m) return undefined;
	let end = s.indexOf("\r\n\r\n");
	if (end < 0) { if (!partial) return undefined; end = s.length; }
	const headers = new Map<string, string>();
	for (const line of s.slice(m[0].length, end).split("\r\n")) {
		const i = line.indexOf(":");
		if (i > 0) headers.set(line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim());
	}
	return { method: m[1]!, target: m[2]!, version: m[3]!, headers, headLen: end + 4 };
}

/** W3C traceparent: version 00, trace and parent ids not all zero. */
export function parseTraceparent(v: string | undefined): { traceId: string; spanId: string; sampled: boolean } | undefined {
	const m = v && /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/.exec(v.trim().toLowerCase());
	if (!m || m[1] === "ff" || /^0+$/.test(m[2]!) || /^0+$/.test(m[3]!)) return undefined;
	return { traceId: m[2]!, spanId: m[3]!, sampled: (parseInt(m[4]!, 16) & 1) === 1 };
}

/** A low-cardinality route: no query, numeric and hex-id segments as {id}. */
export function routeOf(path: string): string {
	const p = path.split("?")[0]!.split("#")[0]!;
	return p.split("/").map((s) => (/^\d+$/.test(s) || /^[0-9a-f]{16,}$/i.test(s) || /^[0-9a-f-]{36}$/i.test(s) ? "{id}" : s)).join("/") || "/";
}

/**
 * SQL with its literals stripped (strings, numbers, hex, lists of them), comments dropped, whitespace
 * collapsed: what db.query.text carries (OTel: no literals unless the system parameterizes).
 */
export function normalizeSql(q: string): string {
	let out = "";
	for (let i = 0; i < q.length;) {
		const c = q[i]!;
		if (c === "'" || c === '"') {
			let j = i + 1;
			while (j < q.length) {
				if (q[j] === "\\") { j += 2; continue; }
				if (q[j] === c) { if (q[j + 1] === c) { j += 2; continue; } break; }
				j++;
			}
			out += "?";
			i = j + 1;
		} else if (c === "`") {
			const j = q.indexOf("`", i + 1);
			const e = j < 0 ? q.length : j + 1;
			out += q.slice(i, e);
			i = e;
		} else if (c === "/" && q[i + 1] === "*") {
			const j = q.indexOf("*/", i + 2);
			i = j < 0 ? q.length : j + 2;
			out += " ";
		} else if ((c === "-" && q[i + 1] === "-" && /\s/.test(q[i + 2] ?? " ")) || c === "#") {
			const j = q.indexOf("\n", i);
			i = j < 0 ? q.length : j + 1;
			out += " ";
		} else if (/[0-9]/.test(c) && !/[A-Za-z0-9_$.]/.test(out.at(-1) ?? " ")) {
			const m = /^(0x[0-9a-fA-F]+|\d+(\.\d+)?([eE][+-]?\d+)?)/.exec(q.slice(i, i + 64))!;
			out += "?";
			i += m[0].length;
		} else if (c === "-" && /[0-9]/.test(q[i + 1] ?? "") && /[\s(,=<>+*/]$/.test(out || " ")) {
			i++; // a negative number: the sign goes with it
		} else {
			out += c;
			i++;
		}
	}
	out = out.replace(/\s+/g, " ").trim();
	// IN (?, ?, ?) -> IN (?); VALUES (?, ?), (?, ?) -> VALUES (?, ?)
	out = out.replace(/\(\s*\?(\s*,\s*\?)+\s*\)/g, "(?)");
	out = out.replace(/(VALUES\s*\(\?\))(\s*,\s*\(\?\))+/gi, "$1");
	return out;
}

/** db.operation.name and db.collection.name of a (normalized) statement. */
export function sqlSummary(q: string): { op: string; table?: string } {
	const op = (/^\s*\(?\s*([A-Za-z]+)/.exec(q)?.[1] ?? "").toUpperCase();
	const id = String.raw`\`?([A-Za-z0-9_$.]+)\`?`;
	let m: RegExpExecArray | null = null;
	if (op === "SELECT" || op === "DELETE") m = new RegExp(String.raw`\bFROM\s+` + id, "i").exec(q);
	else if (op === "INSERT" || op === "REPLACE") m = new RegExp(String.raw`\bINTO\s+` + id, "i").exec(q);
	else if (op === "UPDATE") m = new RegExp(String.raw`^\s*UPDATE\s+(?:LOW_PRIORITY\s+|IGNORE\s+)*` + id, "i").exec(q);
	else if (op === "SHOW") m = /^\s*SHOW\s+(?:FULL\s+)?([A-Za-z]+)/i.exec(q);
	return { op, ...(m ? { table: m[1]!.replace(/`/g, "") } : {}) };
}

function lenenc(b: Uint8Array, o: number): [number, number] | undefined {
	if (o >= b.length) return undefined;
	const c = b[o]!;
	if (c < 0xfb) return [c, o + 1];
	if (c === 0xfc && o + 3 <= b.length) return [b[o + 1]! | (b[o + 2]! << 8), o + 3];
	if (c === 0xfd && o + 4 <= b.length) return [b[o + 1]! | (b[o + 2]! << 8) | (b[o + 3]! << 16), o + 4];
	if (c === 0xfe && o + 9 <= b.length) { let v = 0; for (let i = 7; i >= 0; i--) v = v * 256 + b[o + 1 + i]!; return [v, o + 9]; }
	return undefined;
}

/** Rows of a whole text result set in b (column count, definitions, [EOF], rows, EOF/OK), or undefined if b is not all of one. */
function countRows(b: Uint8Array): number | undefined {
	let o = 0, phase = 0, cols = 0, defs = 0, rows = 0;
	while (o + 4 <= b.length) {
		const len = b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16);
		const p = o + 4;
		if (p + len > b.length) return undefined;
		const first = b[p];
		if (phase === 0) { const v = lenenc(b, p); if (!v) return undefined; cols = v[0]; phase = 1; }
		else if (phase === 1) { if (first === 0xfe && len < 9) phase = 2; else if (++defs === cols) phase = 2; }
		else if (first === 0xfe && len < 0xffffff && len < 9 + 0x10000 && (len < 9 || defs === cols && first === 0xfe && rows >= 0 && len < 0x20)) {
			if (defs === cols && phase === 2 && rows === 0 && b.length > p + len) { phase = 3; o = p + len; continue; } // EOF after the definitions
			return rows;
		} else if (first === 0xff) return undefined;
		else { rows++; phase = 3; }
		o = p + len;
	}
	return undefined;
}

// ---- the assembler -------------------------------------------------------------

export class Kotel {
	o: Required<Pick<KotelOptions, "sampleRatio" | "slowMs" | "slowSyscallMs" | "fileIoMs" | "dataCap" | "maxOpenRequests" | "maxSpansPerTrace" | "maxSockets" | "maxQueueSpans" | "batchSpans" | "flushMs" | "graceMs">> & KotelOptions;
	conns = new Map<number, Conn>();
	byPorts = new Map<string, Conn>();
	byHolder = new Map<number, Set<Conn>>();
	threads = new Map<number, Thread>();
	comm = new Map<number, string>();
	exe = new Map<number, string>();
	open = new Set<Req>();
	ending: Req[] = [];
	/**
	 * Sockets whose last known holder closed them, and when: they end once nothing used them for a moment
	 * (a dup'ed fd, as an inetd-style or forking server makes, keeps the socket open past one close).
	 */
	closing = new Map<Conn, number>();
	running = 0;
	runSince = 0;
	lastTs = 0;
	/** The SOCK read or write a DATA record follows, per tid. */
	pendingRw = new Map<number, { ts: number; dur: number; ret: number; op: number; sk: number }>();
	lastSys = new Map<number, KSpan>();
	queue: { span: KSpan; trace: string; parentId?: string }[] = [];
	flushTimer: ReturnType<typeof setTimeout> | undefined;
	inflight = false;
	epochOffset: bigint | undefined;
	st: KotelStats = { requests: 0, sampled: 0, keptSlow: 0, keptError: 0, unsampled: 0, spans: 0, exportedSpans: 0, exportRequests: 0, exportFailures: 0, droppedQueueSpans: 0, droppedRequests: 0, droppedSpans: 0, sockets: 0, openRequests: 0, queries: 0 };
	url: string | undefined;

	constructor(opts: KotelOptions = {}) {
		this.o = {
			sampleRatio: 1, slowMs: 1000, slowSyscallMs: 10, fileIoMs: 1, dataCap: 1024, maxOpenRequests: 256, maxSpansPerTrace: 2000,
			maxSockets: 8192, maxQueueSpans: 20000, batchSpans: 1000, flushMs: 2000, graceMs: 250,
			...Object.fromEntries(Object.entries(opts).filter(([, v]) => v !== undefined)),
		} as Kotel["o"];
		const e = this.o.endpoint?.replace(/\/+$/, "");
		this.url = e ? (e.endsWith("/v1/traces") ? e : `${e}/v1/traces`) : undefined;
		this.epochOffset = opts.epochOffsetNs;
	}

	stats(): KotelStats { return { ...this.st, sockets: this.conns.size, openRequests: this.open.size }; }

	// ---- spans ----

	#span(req: Req, parent: KSpan | undefined, name: string, kind: 1 | 2 | 3, start: number, tid: number, tgid: number, attrs: Record<string, AttrV> = {}): KSpan | undefined {
		if (req.spans.length >= this.o.maxSpansPerTrace) { req.dropped++; this.st.droppedSpans++; return undefined; }
		const s: KSpan = { id: randId(8), parent, name, kind, start, end: start, open: true, tgid, tid, attrs, cpuNs: 0, samples: 0, last: start, kids: 0 };
		if (parent) parent.kids++;
		req.spans.push(s);
		return s;
	}

	#end(s: KSpan | undefined, at: number): void {
		if (!s || !s.open) return;
		s.open = false;
		s.end = Math.max(s.start, at);
	}

	#thread(tid: number, tgid?: number): Thread {
		let t = this.threads.get(tid);
		if (!t) this.threads.set(tid, t = { tgid: tgid ?? tid });
		else if (tgid) t.tgid = tgid;
		return t;
	}

	/** Charge the running thread's CPU so far to what it is bound to. */
	#charge(now: number): void {
		const t = this.threads.get(this.running);
		if (t?.bind && now > this.runSince && !t.bind.req.ended) t.bind.span.cpuNs += now - this.runSince;
		this.runSince = Math.max(this.runSince, now);
	}

	#bind(tid: number, tgid: number, b: Bind | undefined, now: number): void {
		const t = this.#thread(tid, tgid);
		if (t.bind?.span === b?.span) return;
		if (tid === this.running) this.#charge(now);
		t.bind = b;
		t.swap = undefined;
	}

	#procName(tgid: number): string {
		const c = this.comm.get(tgid) ?? "?";
		return c;
	}

	// ---- sockets ----

	#conn(sk: number): Conn | undefined {
		const c = this.conns.get(sk);
		if (c) { this.conns.delete(sk); this.conns.set(sk, c); }
		return c;
	}

	#addConn(c: Conn): void {
		const old = this.conns.get(c.sk);
		if (old) this.#dropConn(old, c.used);
		this.conns.set(c.sk, c);
		for (const h of c.holders) (this.byHolder.get(h) ?? this.byHolder.set(h, new Set()).get(h)!).add(c);
		if (c.family !== AF_UNIX && c.lport) this.byPorts.set(`${c.server ? "s" : "c"}${c.lport}:${c.rport}`, c);
		while (this.conns.size > this.o.maxSockets) {
			const first = this.conns.values().next().value as Conn;
			this.#dropConn(first, this.lastTs);
		}
	}

	#dropConn(c: Conn, at: number): void {
		this.closing.delete(c);
		this.conns.delete(c.sk);
		for (const h of c.holders) this.byHolder.get(h)?.delete(c);
		if (c.family !== AF_UNIX) { const k = `${c.server ? "s" : "c"}${c.lport}:${c.rport}`; if (this.byPorts.get(k) === c) this.byPorts.delete(k); }
		this.#closed(c, at);
	}

	/** The socket ended (its last holder closed it, or exited): end its spans and request. */
	#closed(c: Conn, at: number): void {
		if (c.db?.q) this.#endQuery(c, at);
		if (c.creq) this.#end(c.creq, at);
		if (c.span) { this.#end(c.span, at); }
		if (c.req) this.#endReq(c, at, true);
		for (const [tid, t] of this.threads) if (t.bind && (t.bind.span === c.span || (c.req && t.bind.req === c.req && t.bind.span === c.req.root))) this.#bind(tid, t.tgid, undefined, at);
	}

	/** The other end of c, inside the guest, if known. */
	#peerOf(c: Conn): Conn | undefined {
		if (c.family === AF_UNIX) return c.peer ? this.conns.get(c.peer) : undefined;
		if (!isLoop(c.raddr) && !isLoop(c.laddr)) return undefined;
		return this.byPorts.get(`${c.server ? "c" : "s"}${c.rport}:${c.lport}`);
	}

	// ---- requests ----

	#startReq(c: Conn, h: HttpHead, at: number, tid: number, tgid: number, readEnd: number): void {
		if (this.open.size >= this.o.maxOpenRequests) { this.st.droppedRequests++; return; }
		const tp = parseTraceparent(h.headers.get("traceparent"));
		const peer = this.#peerOf(c);
		const from = peer?.bind;
		const traceId = from?.req.traceId ?? tp?.traceId ?? randId(16);
		const headSampled = from ? from.req.headSampled : tp ? tp.sampled : this.#ratioKeep(traceId);
		const req: Req = { traceId, parentSpanId: from ? undefined : tp?.spanId, headSampled, root: undefined as unknown as KSpan, spans: [], dropped: 0, ended: false, endAt: 0, queries: 0, tracestate: h.headers.get("tracestate") };
		const route = routeOf(h.target);
		const [path, query] = h.target.split("?", 2) as [string, string | undefined];
		const xff = h.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
		const host = h.headers.get("host") ?? "";
		const attrs: Record<string, AttrV> = {
			"http.request.method": h.method, "url.path": path, "url.scheme": h.headers.get("x-forwarded-proto") ?? "http", "http.route": route,
			"network.protocol.version": h.version, "server.port": c.lport || 0,
			"client.address": xff ?? (c.family === AF_UNIX ? "unix" : ipv4(c.raddr)),
			"kotel.route.derived": true,
		};
		if (query !== undefined) attrs["url.query"] = query;
		if (host) attrs["server.address"] = host.replace(/:\d+$/, "");
		if (c.family !== AF_UNIX) { attrs["network.peer.address"] = ipv4(c.raddr); attrs["network.peer.port"] = c.rport; attrs["network.transport"] = "tcp"; }
		else attrs["network.transport"] = "unix";
		const ua = h.headers.get("user-agent");
		if (ua) attrs["user_agent.original"] = ua;
		const cl = Number(h.headers.get("content-length"));
		if (cl > 0) attrs["http.request.body.size"] = cl;
		const root = this.#span(req, peer?.creq ?? peer?.span ?? from?.span, `${h.method} ${route}`, 2, at, tid, tgid, attrs)!;
		req.root = root;
		c.req = req;
		c.respStarted = false;
		c.respBytes = 0;
		c.nreq = (c.nreq ?? 0) + 1;
		req.readReq = this.#span(req, root, "http.server.read_request", 1, at, tid, tgid);
		this.#end(req.readReq, readEnd);
		this.open.add(req);
		this.st.requests++;
		this.#bind(tid, tgid, { req, span: root }, readEnd);
	}

	#ratioKeep(traceId: string): boolean {
		const r = this.o.sampleRatio;
		if (r >= 1) return true;
		if (r <= 0) return false;
		// The trace id's last 8 bytes as a fraction (W3C random part), as TraceIdRatioBased does.
		return parseInt(traceId.slice(-13), 16) / 2 ** 52 < r;
	}

	#endReq(c: Conn, at: number, closed: boolean): void {
		const req = c.req;
		if (!req) return;
		c.req = undefined;
		const end = closed ? at : c.lastWriteEnd ?? at;
		this.#end(req.resp, c.lastWriteEnd ?? at);
		req.root.attrs["http.response.body.size"] = Math.max(0, (c.respBytes ?? 0) - Number(req.root.attrs["kotel.response.head.size"] ?? 0));
		this.#end(req.root, end);
		req.ended = true;
		req.endAt = end;
		this.ending.push(req);
	}

	// ---- records ----

	/** One kwtel record at p (its header first). */
	feed(dv: DataView, p: number): void {
		const type = dv.getUint16(p, true);
		const tid = dv.getUint32(p + 4, true);
		const ts = Number(dv.getBigUint64(p + 8, true));
		const b = p + HDR;
		if (ts > this.lastTs) this.lastTs = ts;
		if (this.epochOffset === undefined && ts) {
			const now = this.o.guestNowNs?.() ?? ts;
			this.epochOffset = BigInt(Date.now()) * 1_000_000n - BigInt(Math.round(now));
		}
		if (type !== T.DATA && this.pendingRw.size) { const pr = this.pendingRw.get(tid); if (pr && type === T.SOCK) { this.pendingRw.delete(tid); this.#rw(tid, pr, undefined); } }
		switch (type) {
		case T.SWITCH: {
			const next = dv.getUint32(b, true), ntgid = dv.getUint32(b + 4, true);
			this.#charge(ts);
			this.running = next;
			this.runSince = ts;
			this.#thread(next, ntgid);
			const comm = cstr(dv, b + 32, 16);
			if (next === ntgid || !this.comm.has(ntgid)) this.comm.set(ntgid, comm);
			break;
		}
		case T.EXEC: {
			const tgid = dv.getUint32(b, true), n = dv.getUint32(b + 4, true);
			this.comm.set(tgid, cstr(dv, b + 8, 16));
			this.exe.set(tgid, td.decode(new Uint8Array(dv.buffer, dv.byteOffset + b + 24, n)));
			break;
		}
		case T.CLONE: {
			const child = dv.getUint32(b, true), ctgid = dv.getUint32(b + 4, true), tgid = dv.getUint32(b + 16, true);
			this.#thread(child, ctgid);
			if (ctgid !== tgid) {
				this.comm.set(ctgid, this.comm.get(tgid) ?? "?");
				const ex = this.exe.get(tgid);
				if (ex) this.exe.set(ctgid, ex);
				// fork: the child holds every socket the parent holds
				const held = this.byHolder.get(tgid);
				if (held?.size) {
					const mine = new Set<Conn>();
					for (const c of held) { c.holders.add(ctgid); mine.add(c); }
					this.byHolder.set(ctgid, mine);
				}
			}
			break;
		}
		case T.EXIT: {
			const tgid = dv.getUint32(b, true);
			const t = this.threads.get(tid);
			if (t) this.#bind(tid, t.tgid, undefined, ts);
			this.threads.delete(tid);
			if (tid === tgid) {
				for (const c of this.byHolder.get(tgid) ?? []) { c.holders.delete(tgid); if (!c.holders.size && !this.closing.has(c)) this.closing.set(c, ts); }
				this.byHolder.delete(tgid);
			}
			break;
		}
		case T.SAMPLE: case T.SAMPLE_REF: {
			const t = this.threads.get(tid);
			if (t?.bind && !t.bind.req.ended) t.bind.span.samples++;
			break;
		}
		case T.SOCK: this.#sock(dv, b, tid, ts); break;
		case T.DATA: {
			const pr = this.pendingRw.get(tid);
			if (!pr) break;
			this.pendingRw.delete(tid);
			const n = dv.getUint16(b + 26, true);
			this.#rw(tid, pr, new Uint8Array(dv.buffer.slice(dv.byteOffset + b + 32, dv.byteOffset + b + 32 + n)));
			break;
		}
		case T.SYS: this.#sys(dv, b, tid, ts); break;
		case T.PATH: {
			const s = this.lastSys.get(tid);
			if (s && s.start === ts) {
				const n = dv.getUint32(b + 12, true);
				s.attrs["file.path"] = td.decode(new Uint8Array(dv.buffer, dv.byteOffset + b + 16, n));
				s.name = `${s.name} ${basename(String(s.attrs["file.path"]))}`;
			}
			this.lastSys.delete(tid);
			break;
		}
		case T.FAULT: {
			const flags = dv.getUint32(b + 24, true);
			if (!(flags & 0x10)) break;
			const t = this.threads.get(tid);
			if (!t?.bind || t.bind.req.ended) break;
			const dur = Number(dv.getBigUint64(b + 8, true));
			const sw = t.swap;
			if (sw && sw.parent === t.bind.span && ts - sw.end < 2e6) {
				sw.end = ts + dur;
				sw.attrs["kotel.faults"] = Number(sw.attrs["kotel.faults"]) + 1;
				sw.attrs["kotel.wait.ms"] = +(Number(sw.attrs["kotel.wait.ms"]) + dur / 1e6).toFixed(3);
			} else {
				const s = this.#span(t.bind.req, t.bind.span, "swap-in wait", 1, ts, tid, t.tgid, { "kotel.faults": 1, "kotel.wait.ms": +(dur / 1e6).toFixed(3), "thread.id": tid });
				if (s) { s.open = false; s.end = ts + dur; t.swap = s; }
			}
			break;
		}
		case T.VM: {
			const nr = dv.getInt32(b, true);
			const t = this.threads.get(tid);
			if (nr !== -1 || !t?.swap) break;
			const z = dv.getUint32(b + 16, true), d = dv.getUint32(b + 8, true);
			if (z) t.swap.attrs["kotel.zswap.loads"] = Number(t.swap.attrs["kotel.zswap.loads"] ?? 0) + z;
			if (d) t.swap.attrs["kotel.swap.disk_reads"] = Number(t.swap.attrs["kotel.swap.disk_reads"] ?? 0) + d;
			break;
		}
		}
	}

	#sock(dv: DataView, b: number, tid: number, ts: number): void {
		const op = dv.getUint16(b, true), family = dv.getUint16(b + 2, true);
		const ret = Number(dv.getBigInt64(b + 8, true)), dur = Number(dv.getBigUint64(b + 16, true));
		const sk = Number(dv.getBigUint64(b + 24, true)), peer = Number(dv.getBigUint64(b + 32, true));
		const laddr = dv.getUint32(b + 48, true), raddr = dv.getUint32(b + 52, true);
		const lport = dv.getUint16(b + 56, true), rport = dv.getUint16(b + 58, true), tgid = dv.getUint32(b + 60, true);
		const end = ts + dur;
		if (op === S_ACCEPT) {
			if (ret < 0) return;
			const c: Conn = { sk, family, server: true, tgid, lport, rport, raddr, laddr, peer, holders: new Set([tgid]), used: end, acceptEnd: end };
			this.#addConn(c);
			const pc = this.#peerOf(c);
			if (pc?.bind && !pc.bind.req.ended) {
				// a bound guest client's server end: the server's work is a span under the client's
				const name = pc.proto === "fcgi" ? `${this.#procName(tgid)} fastcgi` : `${this.#procName(tgid)} ${family === AF_UNIX ? "unix" : "tcp"} serve`;
				c.span = this.#span(pc.bind.req, pc.span ?? pc.bind.span, name, 2, end, tid, tgid, { "process.pid": tgid, "thread.id": tid, "process.executable.name": this.#procName(tgid) });
				if (c.span) c.bind = { req: pc.bind.req, span: c.span };
			}
		} else if (op === S_CONNECT) {
			if (ret < 0 && ret !== -115) return; // EINPROGRESS: under way
			const t = this.#thread(tid, tgid);
			const c: Conn = { sk, family, server: false, tgid, lport, rport, raddr, laddr, peer, holders: new Set([tgid]), used: end };
			if (t.bind && !t.bind.req.ended) {
				c.bind = t.bind;
				const where = family === AF_UNIX ? "unix" : `${ipv4(raddr)}:${rport}`;
				const attrs: Record<string, AttrV> = family === AF_UNIX ? { "network.transport": "unix" } : { "network.transport": "tcp", "server.address": ipv4(raddr), "server.port": rport, "network.peer.address": ipv4(raddr), "network.peer.port": rport };
				attrs["thread.id"] = tid;
				c.span = this.#span(t.bind.req, t.bind.span, `connect ${where}`, 3, ts, tid, tgid, attrs);
			}
			this.#addConn(c);
		} else if (op === S_CLOSE || op === S_SHUTDOWN) {
			const c = this.#conn(sk);
			if (!c) return;
			c.used = end;
			if (op === S_SHUTDOWN) { if (c.req && c.server) this.#endReq(c, end, true); return; }
			c.holders.delete(tgid);
			this.byHolder.get(tgid)?.delete(c);
			if (!c.holders.size) this.closing.set(c, end);
		} else if (op === S_READ || op === S_WRITE) {
			if (ret > 0 && this.o.dataCap > 0) this.pendingRw.set(tid, { ts, dur, ret, op, sk });
			else this.#rw(tid, { ts, dur, ret, op, sk }, undefined);
			const c = this.conns.get(sk);
			if (!c && ret >= 0 && family !== AF_UNIX && family !== AF_INET && family !== 10) return;
			if (!c && ret >= 0) {
				// a socket from before tracing (or from an untracked accept): track it from here
				this.#addConn({ sk, family, server: lport !== 0 && lport < 32768 && rport >= 32768, tgid, lport, rport, raddr, laddr, peer, holders: new Set([tgid]), used: end });
			}
		}
	}

	#rw(tid: number, r: { ts: number; dur: number; ret: number; op: number; sk: number }, data: Uint8Array | undefined): void {
		const c = this.#conn(r.sk);
		if (!c) return;
		const end = r.ts + r.dur;
		c.used = end;
		const t = this.#thread(tid);
		if (this.closing.delete(c) || !c.holders.has(t.tgid)) { c.holders.add(t.tgid); (this.byHolder.get(t.tgid) ?? this.byHolder.set(t.tgid, new Set()).get(t.tgid)!).add(c); }
		if (r.op === S_READ && r.ret === 0) {
			// EOF: the peer closed or shut down
			if (c.server && c.req && c.respStarted) this.#endReq(c, end, false);
			return;
		}
		if (r.ret <= 0) return;
		if (c.server) this.#serverRw(c, tid, t, r, end, data);
		else this.#clientRw(c, tid, t, r, end, data);
	}

	#serverRw(c: Conn, tid: number, t: Thread, r: { ts: number; dur: number; ret: number; op: number }, end: number, data: Uint8Array | undefined): void {
		if (r.op === S_READ) {
			if (!c.proto && data) c.proto = HTTP_REQ.test(td.decode(data.subarray(0, 64))) || /^[A-Z]{3,10} \S+ HTTP\/1/.test(td.decode(data.subarray(0, 64))) ? "http" : data[0] === 1 && data[1] === 1 ? "fcgi" : "raw";
			if (c.proto === "http") {
				if (c.req && c.respStarted) this.#endReq(c, r.ts, false); // keep-alive: the next request
				if (!c.req) {
					c.head = (c.head ?? "") + (data ? td.decode(data) : "");
					const h = parseHttpRequest(c.head) ?? (c.head.length >= 8192 || (data && r.ret > data.length) ? parseHttpRequest(c.head, true) : undefined);
					if (h) {
						const at = (c.nreq ?? 0) === 0 && c.acceptEnd ? Math.min(c.acceptEnd, r.ts) : r.ts;
						c.head = undefined;
						c.reqBytes = r.ret;
						this.#startReq(c, h, at, tid, t.tgid, end);
					} else if (c.head.length > 16384) c.head = undefined;
					return;
				}
				c.reqBytes = (c.reqBytes ?? 0) + r.ret;
				this.#bind(tid, t.tgid, { req: c.req, span: c.req.root }, r.ts);
				return;
			}
			const pc = this.#peerOf(c);
			if (c.proto === "fcgi" && c.span && data && !c.fcgiDone) this.#fcgiParams(c, data);
			// a guest server reading what a bound client sent: work for that client's current span
			if (pc?.db?.q && !pc.db.q.attrs["kotel.server.tid"]) pc.db.q.attrs["kotel.server.tid"] = tid;
			const b = pc?.db?.q && pc.bind ? { req: pc.bind.req, span: pc.db.q } : c.bind;
			if (b && !b.req.ended) this.#bind(tid, t.tgid, b, r.ts);
			return;
		}
		// write
		if (!c.proto && data && data.length >= 5 && data[3] === 0 && data[4] === 0x0a) c.proto = "mysql";
		if (c.proto === "http" && c.req) {
			const req = c.req;
			if (!c.respStarted) {
				c.respStarted = true;
				const s = data ? td.decode(data.subarray(0, Math.min(data.length, 4096))) : "";
				const m = /^HTTP\/1\.[01] (\d{3})/.exec(s);
				if (m) {
					req.status = Number(m[1]);
					req.root.attrs["http.response.status_code"] = req.status;
					const he = s.indexOf("\r\n\r\n");
					if (he >= 0) req.root.attrs["kotel.response.head.size"] = he + 4;
					if (req.status >= 500) { req.root.error = String(req.status); req.root.attrs["error.type"] = String(req.status); }
				}
				req.resp = this.#span(req, req.root, "http.server.write_response", 1, r.ts, tid, t.tgid);
			}
			c.respBytes = (c.respBytes ?? 0) + r.ret;
			c.lastWriteEnd = end;
			if (req.resp) req.resp.last = end;
		}
	}

	/** FastCGI records php-fpm read: the script and request from FCGI_PARAMS. */
	#fcgiParams(c: Conn, b: Uint8Array): void {
		for (let o = 0; o + 8 <= b.length;) {
			const type = b[o + 1]!, clen = (b[o + 4]! << 8) | b[o + 5]!, pad = b[o + 6]!;
			const body = o + 8;
			if (type === 4) {
				if (clen === 0) { c.fcgiDone = true; return; }
				for (let q = body; q < Math.min(body + clen, b.length);) {
					const rd = (): number => { const x = b[q]!; if (x < 128) { q += 1; return x; } const v = ((x & 0x7f) << 24) | (b[q + 1]! << 16) | (b[q + 2]! << 8) | b[q + 3]!; q += 4; return v; };
					const nl = rd(), vl = rd();
					if (q + nl + vl > b.length) return;
					const n = td.decode(b.subarray(q, q + nl)), v = td.decode(b.subarray(q + nl, q + nl + vl));
					q += nl + vl;
					if (n === "SCRIPT_FILENAME") { c.span!.attrs["code.filepath"] = v; }
					else if (n === "REQUEST_URI") c.span!.attrs["kotel.fcgi.request_uri"] = v;
				}
			} else if (type === 5) { c.fcgiDone = true; return; }
			o = body + clen + pad;
		}
	}

	#clientRw(c: Conn, tid: number, t: Thread, r: { ts: number; dur: number; ret: number; op: number }, end: number, data: Uint8Array | undefined): void {
		if (r.op === S_WRITE) {
			if (!c.proto && data) {
				const s = td.decode(data.subarray(0, 64));
				if (data[0] === 1 && data[1] === 1) {
					c.proto = "fcgi";
					if (c.span) { c.span.name = "fastcgi"; c.span.attrs["rpc.system"] = "fastcgi"; }
					const sp = this.#peerOf(c)?.span;
					if (sp) sp.name = `${this.#procName(sp.tgid)} fastcgi`;
				}
				else if (HTTP_REQ.test(s) || /^[A-Z]{3,10} \S+ HTTP\/1/.test(s)) c.proto = "http";
				else c.proto = "raw";
			}
			if (c.proto === "mysql" && c.db && data && data.length >= 5) this.#mysqlWrite(c, tid, t, r, data);
			else if (c.proto === "http" && c.bind && data) {
				const h = parseHttpRequest(td.decode(data), true);
				if (h && !c.creq) {
					const host = h.headers.get("host") ?? ipv4(c.raddr);
					c.creq = this.#span(c.bind.req, c.span ?? c.bind.span, h.method, 3, r.ts, tid, t.tgid, { "http.request.method": h.method, "url.full": `http://${host}${h.target}`, "server.address": host.replace(/:\d+$/, ""), "server.port": c.rport });
				}
			}
			return;
		}
		// read
		if (!c.proto && data && data.length >= 5 && data[3] === 0 && data[4] === 0x0a) {
			c.proto = "mysql";
			const z = data.indexOf(0, 5);
			const version = td.decode(data.subarray(5, z < 0 ? Math.min(data.length, 64) : z));
			c.db = { system: /mariadb/i.test(version) ? "mariadb" : "mysql", version, stmts: new Map(), first: true };
			if (c.span) { c.span.name = `${c.db.system} connect`; c.span.attrs["db.system.name"] = c.db.system; c.span.attrs["db.system"] = c.db.system; }
			const sp = this.#peerOf(c)?.span;
			if (sp) { sp.name = `${this.#procName(sp.tgid)} session`; sp.attrs["db.system.name"] = c.db.system; }
		}
		if (c.proto === "mysql" && c.db) {
			const q = c.db.q;
			if (q) {
				c.db.qBytes = (c.db.qBytes ?? 0) + r.ret;
				c.db.lastReadEnd = end;
				q.last = end;
				if (data && q.attrs["kotel.db.first_read"] === undefined) {
					q.attrs["kotel.db.first_read"] = 1;
					this.#mysqlResult(q, data, r.ret);
				}
			}
			return;
		}
		if (c.proto === "http" && c.creq && data && c.creq.attrs["http.response.status_code"] === undefined) {
			const m = /^HTTP\/1\.[01] (\d{3})/.exec(td.decode(data.subarray(0, 32)));
			if (m) { c.creq.attrs["http.response.status_code"] = Number(m[1]); if (Number(m[1]) >= 500) c.creq.error = m[1]; }
		}
		if (c.creq) c.creq.last = end;
	}

	#mysqlWrite(c: Conn, tid: number, t: Thread, r: { ts: number }, data: Uint8Array): void {
		const db = c.db!;
		const len = data[0]! | (data[1]! << 8) | (data[2]! << 16);
		const seq = data[3]!, cmd = data[4]!;
		if (seq === 1 && db.first) {
			// the handshake response: user, auth, database
			db.first = false;
			const caps = data[4]! | (data[5]! << 8) | (data[6]! << 16) | (data[7]! << 24);
			let o = 4 + 32;
			const zu = data.indexOf(0, o);
			if (zu < 0) return;
			if (c.span) c.span.attrs["db.user"] = td.decode(data.subarray(o, zu));
			o = zu + 1;
			if (caps & 0x200000) { const v = lenenc(data, o); if (!v) return; o = v[1] + v[0]; }
			else if (caps & 0x8000) o += 1 + data[o]!;
			else { const z = data.indexOf(0, o); o = z < 0 ? data.length : z + 1; }
			if (caps & 0x8) { const z = data.indexOf(0, o); if (z > o) db.namespace = td.decode(data.subarray(o, z)); }
			if (db.namespace && c.span) c.span.attrs["db.namespace"] = db.namespace;
			return;
		}
		if (seq !== 0) return;
		if (db.q) this.#endQuery(c, r.ts);
		if (c.span?.open) this.#end(c.span, r.ts); // the connect span ends at the first command
		db.first = false;
		const b = c.bind;
		if (!b || b.req.ended) return;
		const truncated = len + 4 > data.length;
		let text: string | undefined, opName: string | undefined;
		if (cmd === 0x03) text = td.decode(data.subarray(5, Math.min(data.length, 4 + len)));
		else if (cmd === 0x16) { text = td.decode(data.subarray(5, Math.min(data.length, 4 + len))); opName = "PREPARE"; db.pendingPrepare = text; }
		else if (cmd === 0x17) { const id = data[5]! | (data[6]! << 8) | (data[7]! << 16) | (data[8]! << 24); text = db.stmts.get(id); opName = "EXECUTE"; }
		else if (cmd === 0x02) { db.namespace = td.decode(data.subarray(5, Math.min(data.length, 4 + len))); opName = "USE"; }
		else if (cmd === 0x01) return; // COM_QUIT
		else if (cmd === 0x0e) opName = "PING";
		else opName = `COM_0x${cmd.toString(16)}`;
		const attrs: Record<string, AttrV> = { "db.system.name": db.system, "db.system": db.system, "network.transport": c.family === AF_UNIX ? "unix" : "tcp", "thread.id": tid };
		if (db.namespace) attrs["db.namespace"] = db.namespace;
		let name = opName ?? "query";
		if (text !== undefined) {
			const norm = normalizeSql(text);
			const sum = sqlSummary(norm);
			attrs["db.query.text"] = norm;
			if (sum.op) attrs["db.operation.name"] = opName === "EXECUTE" ? `EXECUTE ${sum.op}` : sum.op;
			if (sum.table) attrs["db.collection.name"] = sum.table;
			if (truncated && cmd === 0x03) { attrs["kotel.db.query.truncated"] = true; attrs["kotel.db.query.bytes"] = len - 1; }
			name = sum.table ? `${opName === "PREPARE" ? "PREPARE " : ""}${sum.op} ${sum.table}` : (opName ?? (sum.op || "query"));
		} else if (opName) attrs["db.operation.name"] = opName;
		db.q = this.#span(b.req, b.span, name, 3, r.ts, tid, t.tgid, attrs);
		db.qBytes = 0;
		db.lastReadEnd = undefined;
		db.seq = cmd;
		b.req.queries++;
		this.st.queries++;
	}

	#mysqlResult(q: KSpan, data: Uint8Array, total: number): void {
		if (data.length < 5) return;
		const first = data[4]!;
		const len = data[0]! | (data[1]! << 8) | (data[2]! << 16);
		if (first === 0x00 && len < 0xffffff) {
			const v = lenenc(data, 5);
			if (v) q.attrs["db.response.affected_rows"] = v[0];
			q.attrs["db.response.returned_rows"] = 0;
		} else if (first === 0xff) {
			const code = data[5]! | (data[6]! << 8);
			q.attrs["db.response.status_code"] = String(code);
			q.attrs["error.type"] = String(code);
			const msg = td.decode(data.subarray(data[7] === 0x23 ? 13 : 7, Math.min(data.length, 4 + len)));
			q.error = msg || String(code);
		} else if (total <= data.length) {
			const n = countRows(data);
			if (n !== undefined) q.attrs["db.response.returned_rows"] = n;
		}
	}

	#endQuery(c: Conn, at: number): void {
		const db = c.db!;
		const q = db.q!;
		db.q = undefined;
		q.attrs["kotel.db.response.bytes"] = db.qBytes ?? 0;
		delete q.attrs["kotel.db.first_read"];
		if (db.pendingPrepare !== undefined) db.pendingPrepare = undefined;
		this.#end(q, db.lastReadEnd ?? at);
	}

	#sys(dv: DataView, b: number, tid: number, ts: number): void {
		const nr = dv.getUint32(b, true);
		const t = this.threads.get(tid);
		if (!t?.bind || t.bind.req.ended) return;
		const dur = Number(dv.getBigUint64(b + 16, true));
		const ret = Number(dv.getBigInt64(b + 8, true));
		const fd = Number(dv.getBigUint64(b + 24, true));
		const isFile = FILE_SYS.has(nr) && dur >= this.o.fileIoMs * 1e6;
		if (!isFile && (dur < this.o.slowSyscallMs * 1e6 || WAIT_SYS.has(nr))) return;
		if (SOCK_RW.has(nr) && !isFile) return; // socket reads and writes: their protocol spans show them
		const name = SYSCALLS[nr] ?? `syscall ${nr}`;
		const kindName = isFile ? (nr === 82 || nr === 83 || nr === 84 ? "fsync" : nr === 56 ? "file open" : nr === 79 || nr === 291 || nr === 80 ? "file stat" : [64, 66, 68, 70, 71].includes(nr) ? "file write" : [63, 65, 67, 69, 61].includes(nr) ? "file read" : name) : `syscall ${name}`;
		const attrs: Record<string, AttrV> = { "kotel.syscall": name, "kotel.syscall.nr": nr, "thread.id": tid };
		if (ret < 0) attrs["kotel.syscall.errno"] = -ret;
		else if (isFile && [63, 64, 65, 66, 67, 68, 69, 70, 71].includes(nr)) attrs["kotel.io.bytes"] = ret;
		if (isFile && nr !== 56 && nr !== 79 && nr !== 291) attrs["kotel.fd"] = fd;
		const s = this.#span(t.bind.req, t.bind.span, kindName, 1, ts, tid, t.tgid, attrs);
		if (!s) return;
		s.open = false;
		s.end = ts + dur;
		if (isFile) this.lastSys.set(tid, s);
	}

	// ---- finishing and export ----

	/** After a drain: finish requests whose grace is over, and requests open far too long. */
	tick(): void {
		const now = this.lastTs;
		const grace = this.o.graceMs * 1e6;
		for (const [c, at] of this.closing) if (now - at > 20e6) { this.closing.delete(c); if (this.conns.get(c.sk) === c) this.#dropConn(c, at); }
		if (this.ending.length) {
			const keep: Req[] = [];
			for (const r of this.ending) {
				const busy = r.spans.some((s) => s.open);
				if ((busy && now - r.endAt < grace) || now - r.endAt < Math.min(grace, 50e6)) keep.push(r);
				else this.#finish(r);
			}
			this.ending = keep;
		}
		// a request open for 10 minutes (its socket never closed): finish it as it stands
		for (const r of this.open) if (!r.ended && now - r.root.start > 600e9) { r.ended = true; r.endAt = now; this.#end(r.root, r.root.last); this.#finish(r); }
		if (this.queue.length >= this.o.batchSpans) void this.flush();
		else if (this.queue.length && !this.flushTimer && this.url) {
			this.flushTimer = setTimeout(() => { this.flushTimer = undefined; void this.flush(); }, this.o.flushMs);
			(this.flushTimer as { unref?: () => void }).unref?.();
		}
	}

	#finish(r: Req): void {
		this.open.delete(r);
		const rootEnd = r.root.end;
		for (const s of r.spans) if (s.open) { s.open = false; s.end = Math.min(Math.max(s.start, s.last), Math.max(rootEnd, s.start)); s.attrs["kotel.unfinished"] = true; }
		// a child span never ends after the request it belongs to (a server end still closing): clip it
		for (const s of r.spans) {
			if (s.cpuNs) s.attrs["kotel.cpu.ms"] = +(s.cpuNs / 1e6).toFixed(3);
			if (s.samples) s.attrs["kotel.cpu.samples"] = s.samples;
		}
		if (r.dropped) r.root.attrs["kotel.spans.dropped"] = r.dropped;
		const cpu: Record<string, number> = {};
		for (const s of r.spans) if (s.cpuNs) { const k = this.#procName(s.tgid); cpu[k] = (cpu[k] ?? 0) + s.cpuNs; }
		for (const [k, v] of Object.entries(cpu)) r.root.attrs[`kotel.cpu.ms.${k}`] = +(v / 1e6).toFixed(3);
		r.root.attrs["kotel.db.queries"] = r.queries;
		const coverage = coverOf(r.root, r.spans);
		r.root.attrs["kotel.tree.coverage"] = +coverage.toFixed(4);
		const durMs = (r.root.end - r.root.start) / 1e6;
		const err = !!r.root.error || (r.status ?? 0) >= 500;
		const slow = durMs >= this.o.slowMs;
		const sampled = r.headSampled || err || slow;
		const why = r.headSampled ? "head" : err ? "error" : slow ? "slow" : "dropped";
		this.st.spans += r.spans.length;
		if (r.headSampled) this.st.sampled++; else if (err) this.st.keptError++; else if (slow) this.st.keptSlow++; else this.st.unsampled++;
		const trace: KotelTrace = { traceId: r.traceId, root: r.root, spans: r.spans, sampled, why, coverage, durMs, status: r.status, queries: r.queries };
		try { this.o.onTrace?.(trace); } catch { /* the caller's */ }
		if (sampled && this.url) {
			for (const s of r.spans) this.queue.push({ span: s, trace: r.traceId, parentId: s.parent ? s.parent.id : r.parentSpanId });
			const over = this.queue.length - this.o.maxQueueSpans;
			if (over > 0) { this.queue.splice(0, over); this.st.droppedQueueSpans += over; }
		}
	}

	/** Unix ns as the decimal string OTLP JSON wants. */
	#unix(ns: number): string { return String((this.epochOffset ?? 0n) + BigInt(Math.round(ns))); }

	/** OTLP JSON (ExportTraceServiceRequest) of spans: a resource per process (service.name: its command). */
	otlp(items: { span: KSpan; trace: string; parentId?: string }[]): string {
		const byProc = new Map<number, typeof items>();
		for (const it of items) (byProc.get(it.span.tgid) ?? byProc.set(it.span.tgid, []).get(it.span.tgid)!).push(it);
		const resourceSpans = [...byProc].map(([tgid, list]) => {
			const comm = this.#procName(tgid);
			const ra: Record<string, AttrV> = {
				"service.name": serviceOf(comm), "service.namespace": this.o.vm ?? "unkernel", "host.name": this.o.vm ?? "unkernel-guest",
				"process.pid": tgid, "process.executable.name": comm, "telemetry.sdk.name": "kotel", "telemetry.sdk.language": "kernel", "telemetry.sdk.version": "1",
				...(this.exe.get(tgid) ? { "process.executable.path": this.exe.get(tgid)! } : {}),
				...(this.o.resource ?? {}),
			};
			return {
				resource: { attributes: attrsOf(ra) },
				scopeSpans: [{
					scope: { name: "kotel", version: "1" },
					spans: list.map(({ span: s, trace, parentId }) => ({
						traceId: trace, spanId: s.id, ...(parentId ? { parentSpanId: parentId } : {}), name: s.name, kind: s.kind,
						startTimeUnixNano: this.#unix(s.start), endTimeUnixNano: this.#unix(s.end),
						attributes: attrsOf(s.attrs),
						status: s.error !== undefined ? { code: 2, message: s.error.slice(0, 256) } : { code: 0 },
					})),
				}],
			};
		});
		return JSON.stringify({ resourceSpans });
	}

	/** Send what is queued (one request in flight; a failure is retried once, then dropped and counted). */
	async flush(): Promise<void> {
		if (!this.url || this.inflight || !this.queue.length) return;
		this.inflight = true;
		try {
			while (this.queue.length) {
				const batch = this.queue.splice(0, this.o.batchSpans);
				const body = this.otlp(batch);
				const headers = { "content-type": "application/json", ...(this.o.headers ?? {}) };
				let ok = false;
				for (let a = 0; a < 2 && !ok; a++) {
					try {
						const status = this.o.post ? await this.o.post(this.url, body, headers) : await fetch(this.url, { method: "POST", headers, body, signal: AbortSignal.timeout(10_000) }).then(async (r) => { await r.arrayBuffer(); return r.status; });
						ok = status >= 200 && status < 300;
						if (!ok) this.st.lastError = `HTTP ${status}`;
						if (status >= 400 && status < 500 && status !== 429) break;
					} catch (e) { this.st.lastError = String((e as Error).message ?? e).slice(0, 200); }
				}
				this.st.exportRequests++;
				if (ok) this.st.exportedSpans += batch.length; else this.st.exportFailures++;
			}
		} finally { this.inflight = false; }
	}

	/** End everything (the kernel stopped) and send it. */
	async close(): Promise<void> {
		for (const c of [...this.conns.values()]) this.#dropConn(c, this.closing.get(c) ?? this.lastTs);
		this.closing.clear();
		for (const r of this.ending) this.#finish(r);
		this.ending = [];
		for (const r of [...this.open]) { r.ended = true; this.#end(r.root, r.root.last); this.#finish(r); }
		clearTimeout(this.flushTimer);
		this.flushTimer = undefined;
		await this.flush();
	}
}

function cstr(dv: DataView, at: number, n: number): string {
	const u = new Uint8Array(dv.buffer, dv.byteOffset + at, n);
	const z = u.indexOf(0);
	return td.decode(z < 0 ? u : u.subarray(0, z));
}

const basename = (p: string) => p.slice(p.lastIndexOf("/") + 1);

function serviceOf(comm: string): string {
	if (comm.startsWith("php-fpm")) return "php-fpm";
	if (comm.startsWith("mariadb") || comm === "mysqld") return "mariadb";
	return comm;
}

function attrsOf(a: Record<string, AttrV>): unknown[] {
	return Object.entries(a).map(([key, v]) => ({
		key,
		value: typeof v === "boolean" ? { boolValue: v } : typeof v === "number" ? (Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v }) : { stringValue: v },
	}));
}

/** Share of root's interval that its descendants cover (their union). */
export function coverOf(root: KSpan, spans: KSpan[]): number {
	const d = root.end - root.start;
	if (d <= 0) return 1;
	const iv = spans.filter((s) => s !== root && s.parent === root).map((s) => [Math.max(root.start, s.start), Math.min(root.end, s.end)] as [number, number]).filter(([a, z]) => z > a).sort((x, y) => x[0] - y[0]);
	let cov = 0, cs = -Infinity, ce = -Infinity;
	for (const [a, z] of iv) {
		if (a > ce) { if (ce > cs) cov += ce - cs; cs = a; ce = z; } else if (z > ce) ce = z;
	}
	if (ce > cs) cov += ce - cs;
	return Math.min(1, cov / d);
}

/** The span tree as text (ms from the root's start). */
export function traceText(t: KotelTrace, maxLines = 80, comm?: (tgid: number) => string): string {
	const kids = new Map<KSpan | undefined, KSpan[]>();
	for (const s of t.spans) (kids.get(s.parent) ?? kids.set(s.parent, []).get(s.parent)!).push(s);
	const t0 = t.root.start;
	const lines: string[] = [`trace ${t.traceId}  ${t.durMs.toFixed(1)} ms  status ${t.status ?? "-"}  spans ${t.spans.length}  queries ${t.queries}  coverage ${(100 * t.coverage).toFixed(1)}%  kept: ${t.why}`];
	const pick = ["http.response.status_code", "client.address", "db.query.text", "db.response.returned_rows", "db.response.affected_rows", "code.filepath", "file.path", "kotel.cpu.ms", "kotel.cpu.samples", "kotel.faults", "kotel.zswap.loads"];
	const walk = (s: KSpan, depth: number) => {
		if (lines.length >= maxLines) return;
		const a = pick.filter((k) => s.attrs[k] !== undefined).map((k) => `${k.replace(/^kotel\./, "")}=${String(s.attrs[k]).slice(0, 90)}`).join(" ");
		lines.push(`${"  ".repeat(depth)}${((s.start - t0) / 1e6).toFixed(1).padStart(8)} +${((s.end - s.start) / 1e6).toFixed(1).padStart(7)} ms  ${s.name}${comm ? ` [${comm(s.tgid)}]` : ""}${a ? "  " + a : ""}${s.error ? `  ERROR ${s.error.slice(0, 60)}` : ""}`);
		const ks = (kids.get(s) ?? []).sort((x, y) => x.start - y.start);
		for (const k of ks) walk(k, depth + 1);
	};
	walk(t.root, 0);
	if (lines.length >= maxLines) lines.push(`... (${t.spans.length} spans)`);
	return lines.join("\n");
}
