// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Ivar Vong
// Host side of kwemu's bundled AOT tier (src/emu/aot.zig): a module that
// imports env.memory and exports enter(id, x, cpu, irqp, jl) -> i64.
// Instantiated on the kernel's memory at boot; enter is passed through as
// a wasm-to-wasm import (not a JS wrapper) so the hot path does not cross
// into JavaScript. workerd compiles the bundled module at isolate start;
// this file never constructs a WebAssembly.Module from bytes.

export interface AotOptions {
	module: WebAssembly.Module;
	/** Default true. false: caps() is 0 and the kernel never calls enter. */
	enabled?: boolean;
}

export interface AotStats {
	enabled: boolean;
	instantiated: boolean;
	instantiateMs: number;
	bytes: number;
	/** Intra-module successor hops since last resetHops (AOT export "hops"). */
	hops: number;
}

type AotEnter = (id: bigint, x: bigint, cpu: bigint, irqp: bigint, jl: bigint) => bigint;

export class AotHost {
	readonly opts: AotOptions;
	#enter: AotEnter | undefined;
	#hops: WebAssembly.Global | undefined;
	#instMs = 0;
	stats: AotStats;

	constructor(opts: AotOptions) {
		this.opts = opts;
		this.stats = { enabled: opts.enabled !== false, instantiated: false, instantiateMs: 0, bytes: 0, hops: 0 };
	}

	/** Instantiate (or re-instantiate) on this kernel memory. */
	attach(memory: WebAssembly.Memory): void {
		this.stats.enabled = this.opts.enabled !== false;
		if (!this.stats.enabled) {
			this.#enter = undefined;
			this.#hops = undefined;
			this.stats.instantiated = false;
			this.stats.hops = 0;
			return;
		}
		const t0 = Date.now();
		const inst = new WebAssembly.Instance(this.opts.module, { env: { memory } });
		const enter = inst.exports.enter;
		if (typeof enter !== "function") throw new Error("aot module exports no enter");
		this.#enter = enter as AotEnter;
		this.#hops = inst.exports.hops as WebAssembly.Global | undefined;
		if (this.#hops && this.#hops.value !== undefined) this.#hops.value = 0n;
		this.#instMs = Date.now() - t0;
		this.stats.instantiateMs = this.#instMs;
		this.stats.instantiated = true;
		this.stats.bytes = WebAssembly.Module.exports(this.opts.module).length;
		this.stats.hops = 0;
	}

	snapHops(): number {
		try {
			const v = this.#hops?.value;
			this.stats.hops = v == null ? 0 : Number(v);
			return this.stats.hops;
		} catch {
			return 0;
		}
	}

	resetHops(): void {
		if (this.#hops && this.#hops.value !== undefined) this.#hops.value = 0n;
		this.stats.hops = 0;
	}

	imports(): Record<string, unknown> {
		const self = this;
		return {
			kw_aot_caps: (): number => (self.stats.enabled && self.#enter ? 1 : 0),
			// The wasm function itself (when attached): a JS stub only if unused.
			kw_aot_enter: self.#enter ?? ((_id: bigint, _x: bigint, _cpu: bigint, _irqp: bigint, _jl: bigint) => {
				throw new Error("kw_aot_enter called with AOT disabled");
			}),
		};
	}
}
