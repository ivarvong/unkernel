// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ivar Vong
// Forced telemetry attach on a snapshot restore: keep the guest ring, skip
// unread records from the previous incarnation, do not re-allocate.
//
//   node --test test/telemetry.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { Telemetry, telemetryOff, telAddr, TEL } from "../js/core/telemetry.ts";

const KW_TEL_VERSION = 1, KW_TEL_ON = 1;
const T_FLAGS = 4, T_PERIOD = 8, T_RING = 16, T_SIZE = 20, T_HEAD = 24, T_TAIL = 28, T_DROPPED = 32, T_ARMED = 36;
const STRUCT = 0x1000;
const RING = 0x2000;
const SIZE = 4096;
const HDR = 16;

function fakeKernel(init: { armed?: boolean; head?: number; tail?: number; dropped?: number; flags?: number; period?: bigint } = {}) {
	const memory = new WebAssembly.Memory({ initial: 2 });
	const dv = new DataView(memory.buffer);
	dv.setUint32(STRUCT, KW_TEL_VERSION, true);
	dv.setUint32(STRUCT + T_FLAGS, init.flags ?? 0, true);
	dv.setBigUint64(STRUCT + T_PERIOD, init.period ?? 0n, true);
	dv.setUint32(STRUCT + T_RING, init.armed ? RING : 0, true);
	dv.setUint32(STRUCT + T_SIZE, init.armed ? SIZE : 0, true);
	dv.setUint32(STRUCT + T_HEAD, init.head ?? 0, true);
	dv.setUint32(STRUCT + T_TAIL, init.tail ?? 0, true);
	dv.setUint32(STRUCT + T_DROPPED, init.dropped ?? 0, true);
	dv.setUint32(STRUCT + T_ARMED, init.armed ? 1 : 0, true);
	const logs: string[] = [];
	const k = {
		memory,
		exports: { kw_tel: new WebAssembly.Global({ value: "i32", mutable: false }, STRUCT) },
		log: (m: string) => logs.push(m),
	};
	return { k, dv, logs };
}

test("telAddr reads the versioned kw_tel export", () => {
	const { k } = fakeKernel();
	assert.deepEqual(telAddr(k), { addr: STRUCT, version: KW_TEL_VERSION });
});

test("attach before boot sets KW_TEL_ON and the period, and does not invent a ring", () => {
	const { k, dv } = fakeKernel();
	const t = new Telemetry({ period: 250000 });
	assert.equal(t.attach(k), true);
	t.stop();
	assert.equal(dv.getUint32(STRUCT + T_FLAGS, true), KW_TEL_ON);
	assert.equal(dv.getBigUint64(STRUCT + T_PERIOD, true), 250000n);
	assert.equal(dv.getUint32(STRUCT + T_RING, true), 0);
	assert.equal(dv.getUint32(STRUCT + T_ARMED, true), 0);
});

test("attach on restore without an armed ring fails and leaves the struct alone", () => {
	const { k, dv, logs } = fakeKernel({ armed: false, flags: 0 });
	const t = new Telemetry({ period: 100000 });
	assert.equal(t.attach(k, true), false);
	assert.ok(logs.some((l) => l.includes("no kwtel ring")), logs.join("\n"));
	assert.equal(dv.getUint32(STRUCT + T_FLAGS, true), 0);
	assert.equal(dv.getUint32(STRUCT + T_ARMED, true), 0);
	assert.equal(dv.getUint32(STRUCT + T_RING, true), 0);
});

test("attach on restore keeps the ring, skips leftover records, and counts dropped from a baseline", () => {
	// One leftover SYS record (16-byte header + 4-byte nr) the previous hop had not drained.
	const recLen = HDR + 4;
	const { k, dv } = fakeKernel({ armed: true, flags: KW_TEL_ON, period: 100000n, head: recLen, tail: 0, dropped: 7 });
	dv.setUint16(RING, TEL.SYS, true);
	dv.setUint16(RING + 2, recLen, true);
	dv.setUint32(RING + HDR, 113, true); // clock_gettime, would be counted if drained
	const t = new Telemetry({ period: 250000 });
	assert.equal(t.attach(k, true), true);
	// Ring allocation is unchanged; unread bytes are skipped; flags/period refreshed.
	assert.equal(dv.getUint32(STRUCT + T_RING, true), RING);
	assert.equal(dv.getUint32(STRUCT + T_SIZE, true), SIZE);
	assert.equal(dv.getUint32(STRUCT + T_ARMED, true), 1);
	assert.equal(dv.getUint32(STRUCT + T_TAIL, true), recLen);
	assert.equal(dv.getUint32(STRUCT + T_HEAD, true), recLen);
	assert.equal(dv.getUint32(STRUCT + T_FLAGS, true), KW_TEL_ON);
	assert.equal(dv.getBigUint64(STRUCT + T_PERIOD, true), 250000n);
	t.drain();
	const st = t.stats();
	assert.equal(st.records, 0, "leftover records were not replayed into the new host log");
	assert.equal(st.dropped, 0, "dropped is relative to the restore baseline");
	// A later kernel drop is visible.
	dv.setUint32(STRUCT + T_DROPPED, 9, true);
	t.drain();
	assert.equal(t.stats().dropped, 2);
	t.stop();
});

test("telemetryOff clears KW_TEL_ON on a restored snapshot", () => {
	const { k, dv } = fakeKernel({ armed: true, flags: KW_TEL_ON });
	telemetryOff(k);
	assert.equal(dv.getUint32(STRUCT + T_FLAGS, true), 0);
	assert.equal(dv.getUint32(STRUCT + T_ARMED, true), 1, "the ring stays; only recording is paused");
});
