import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { exports } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import type { LogRecord } from "../src/index.ts";

const ORIGIN = "https://receiver.example";
const KEY = "test-key";
// SHA-256 of KEY.
let keyHash: string;
let run: string;
let runs = 0;

beforeEach(async () => {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(KEY));
	keyHash = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
	run = `run-${++runs}`;
});

const fetchPath = (path: string, init?: RequestInit) =>
	exports.default.fetch(ORIGIN + path, { redirect: "manual", ...init });
const deliver = (script: string, label = "task", init: RequestInit = { method: "POST" }) =>
	fetchPath(`/r/${run}/${keyHash}/${script}/${label}`, init);
const readLog = (init: RequestInit = { headers: { authorization: `Bearer ${KEY}` } }) =>
	fetchPath(`/log/${run}/${keyHash}`, init);
const clearLog = (headers: Record<string, string> = { authorization: `Bearer ${KEY}` }) =>
	readLog({ method: "DELETE", headers });
const records = async () => (await (await readLog()).json<{ records: LogRecord[] }>()).records;
const stub = () => exports.RunLog.getByName(`${run}/${keyHash}`);

const alarmAt = () => runInDurableObject(stub(), (_, state) => state.storage.getAlarm());
const tables = () =>
	runInDurableObject(stub(), (_, state) =>
		state.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'arrivals'").toArray(),
	);

async function expectAlarmOneHourAfter(first: LogRecord) {
	// The alarm is set just before the record gets its time, so the two can differ by a few ms.
	const lead = first.received_at_ms + 60 * 60 * 1000 - (await alarmAt())!;
	expect(lead).toBeGreaterThanOrEqual(0);
	expect(lead).toBeLessThan(1000);
}

async function expectEmpty404(response: Response) {
	expect(response.status).toBe(404);
	expect(await response.text()).toBe("");
}

describe("ingest", () => {
	it("answers by script, repeating the last entry, per script and label", async () => {
		const statuses = [];
		for (let i = 0; i < 4; i++) statuses.push((await deliver("503.429.200")).status);
		expect(statuses).toEqual([503, 429, 200, 200]);
		expect((await deliver("503.429.200", "other")).status).toBe(503);
		expect((await deliver("500.200")).status).toBe(500);
	});

	it("records what arrived", async () => {
		const before = Date.now();
		await deliver("500.200", "task-a", {
			method: "PUT",
			headers: { "x-cloudtasks-taskretrycount": "0", "content-type": "text/plain", "x-other": "dropped" },
			body: "hello",
		});
		const [record, ...rest] = await records();
		expect(rest).toEqual([]);
		expect(record).toEqual({
			seq: 1,
			label: "task-a",
			script: "500.200",
			attempt: 0,
			method: "PUT",
			received_at_ms: expect.any(Number),
			headers: { "x-cloudtasks-taskretrycount": "0", "content-type": "text/plain" },
			body_base64: btoa("hello"),
			body_truncated: false,
		});
		expect(record!.received_at_ms).toBeGreaterThanOrEqual(before);
	});

	it("truncates a large body", async () => {
		await deliver("200", "task", { method: "POST", body: "x".repeat(20_000) });
		const [record] = await records();
		expect(atob(record!.body_base64)).toBe("x".repeat(8192));
		expect(record!.body_truncated).toBe(true);
	});

	it("gives concurrent deliveries distinct attempts", async () => {
		await Promise.all(Array.from({ length: 20 }, () => deliver("500.200")));
		const attempts = (await records()).map((r) => r.attempt);
		expect(attempts).toEqual(Array.from({ length: 20 }, (_, i) => i));
	});

	it("stores at most 50 records and still answers", async () => {
		await Promise.all(Array.from({ length: 50 }, () => deliver("500.200")));
		expect((await deliver("500.200")).status).toBe(200);
		expect((await deliver("429.200", "late")).status).toBe(429);
		expect(await records()).toHaveLength(50);
	});

	it("reflects nothing from the request", async () => {
		const marker = "reflect-me";
		for (const method of ["GET", "POST", "PUT", "DELETE", "OPTIONS"]) {
			const response = await fetchPath(`/r/${run}/${keyHash}/200/${marker}?next=https://${marker}.example`, {
				method,
				headers: { "x-cloudtasks-queuename": marker, "content-type": marker, origin: `https://${marker}.example` },
				...(method === "GET" ? {} : { body: marker }),
			});
			expect(response.status).toBe(200);
			expect(await response.text()).toBe("");
			expect([...response.headers]).toEqual([]);
		}
	});
});

describe("read-back", () => {
	it("returns records in order and keeps them", async () => {
		await deliver("500.200", "a");
		await deliver("200", "b");
		await deliver("500.200", "a");
		const response = await readLog();
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toBe("application/json");
		expect(response.headers.get("cache-control")).toBe("no-store");
		expect(response.headers.get("x-content-type-options")).toBe("nosniff");
		const { records: got } = await response.json<{ records: LogRecord[] }>();
		expect(got.map(({ seq, label, attempt }) => [seq, label, attempt])).toEqual([
			[1, "a", 0],
			[2, "b", 0],
			[3, "a", 1],
		]);

		expect(await records()).toEqual(got);
	});

	it("does not reset the attempt index", async () => {
		for (const [i, status] of [500, 500, 200, 200].entries()) {
			expect((await deliver("500.500.200")).status).toBe(status);
			expect(await records()).toHaveLength(i + 1);
			expect((await records()).at(-1)!.attempt).toBe(i);
		}
	});

	it("stores nothing for a run without arrivals", async () => {
		expect(await records()).toEqual([]);
		expect(await tables()).toEqual([]);
		expect(await alarmAt()).toBeNull();
	});

	it("hides the log without the right key, and keeps it", async () => {
		await deliver("200");
		await expectEmpty404(await readLog({}));
		await expectEmpty404(await readLog({ headers: { authorization: "Bearer wrong" } }));
		await expectEmpty404(await readLog({ headers: { authorization: KEY } }));
		for (const method of ["HEAD", "POST", "PUT", "OPTIONS"]) {
			await expectEmpty404(await readLog({ method, headers: { authorization: `Bearer ${KEY}` } }));
		}
		expect(await records()).toHaveLength(1);
	});

	it("does not mix runs", async () => {
		await deliver("200");
		const first = run;
		run = `${first}-other`;
		expect(await records()).toEqual([]);
		run = first;
		expect(await records()).toHaveLength(1);
	});
});

describe("delete", () => {
	it("forgets the records and starts over", async () => {
		await deliver("500.200");
		await deliver("500.200");
		const response = await clearLog();
		expect(response.status).toBe(204);
		expect(await response.text()).toBe("");
		expect(await tables()).toEqual([]);
		expect(await records()).toEqual([]);

		expect((await deliver("500.200")).status).toBe(500);
		expect((await records()).map(({ seq, attempt }) => [seq, attempt])).toEqual([[1, 0]]);
	});

	it("answers 204 when there is nothing to delete", async () => {
		expect((await clearLog()).status).toBe(204);
	});

	it("needs the right key", async () => {
		await deliver("200");
		for (const headers of [{}, { authorization: "Bearer wrong" }, { authorization: KEY }]) {
			await expectEmpty404(await clearLog(headers as Record<string, string>));
		}
		expect(await records()).toHaveLength(1);
	});
});

describe("expiry", () => {

	it("is one hour after the first record and deletes everything", async () => {
		await deliver("500.200");
		const first = await alarmAt();
		await deliver("500.200");
		expect(await alarmAt()).toBe(first);

		expect(await runDurableObjectAlarm(stub())).toBe(true);
		expect(await tables()).toEqual([]);

		expect((await deliver("500.200")).status).toBe(500);
		const [record] = await runInDurableObject(stub(), (_, state) =>
			state.storage.sql.exec<{ record: string }>("SELECT record FROM arrivals").toArray(),
		);
		await expectAlarmOneHourAfter(JSON.parse(record!.record));
	});

	it("is unaffected by read-back", async () => {
		await deliver("200");
		const before = await alarmAt();
		expect(before).not.toBeNull();
		await records();
		expect(await alarmAt()).toBe(before);
	});

	it("is cancelled by delete and set again by the next arrival", async () => {
		await deliver("200");
		await clearLog();
		expect(await alarmAt()).toBeNull();

		await deliver("200");
		const [record] = await records();
		await expectAlarmOneHourAfter(record!);
	});
});

it("answers 404 with an empty body everywhere else", async () => {
	for (const path of ["/", "/r", "/log", "/index.html", `/r/${run}/${keyHash}/302/task`, `/r/${run}/${keyHash}/200/task/`]) {
		const response = await fetchPath(path);
		expect([...response.headers]).toEqual([]);
		await expectEmpty404(response);
	}
});
