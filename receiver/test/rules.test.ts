import { describe, expect, it } from "vitest";
import { keepHeaders, keyMatches, parsePath, rawPath, readBody, statusFor } from "../src/rules.ts";
import vectors from "../testdata/vectors.json";

describe("shared vectors", () => {
	it.each(vectors.valid)("$path after $arrivals_before", ({ path, arrivals_before, want_status }) => {
		const route = parsePath(path);
		if (route?.kind !== "ingest") throw new Error("not an ingest path");
		expect(statusFor(route.script, arrivals_before)).toBe(want_status);
	});

	it.each(vectors.invalid)("rejects %s", (path) => {
		expect(parsePath(path)).toBeNull();
	});
});

describe("parsePath", () => {
	it("rejects a raw newline after a valid segment", () => {
		expect(parsePath(`/r/run/${"a".repeat(64)}/200/label\n`)).toBeNull();
		expect(parsePath(`/log/run/${"a".repeat(64)}\n`)).toBeNull();
	});

	it("validates log paths", () => {
		const keyHash = "a".repeat(64);
		expect(parsePath(`/log/run/${keyHash}`)).toEqual({ kind: "log", run: "run", keyHash });
		for (const path of [`/log/run/${keyHash}/`, `/log/-run/${keyHash}`, `/log/run/${"A".repeat(64)}`, "/log/run"]) {
			expect(parsePath(path)).toBeNull();
		}
	});
});

describe("rawPath", () => {
	const keyHash = "a".repeat(64);
	const parse = (path: string) => parsePath(rawPath(`https://receiver.example${path}`));

	it("ignores the query and keeps the rest", () => {
		expect(rawPath("https://receiver.example:8443/a/b?next=/../")).toBe("/a/b");
		expect(parse(`/r/run/${keyHash}/200/task?x=/./`)?.kind).toBe("ingest");
		expect(parse(`/log/run/${keyHash}`)?.kind).toBe("log");
	});

	it.each([
		`/./r/run/${keyHash}/200/task`,
		`/x/../r/run/${keyHash}/200/task`,
		`/r/run/${keyHash}/%2e/200/task`,
		`/r/run/${keyHash}/x/%2E%2e/200/task`,
		`/r/run/${keyHash}/200\\task`,
		`/log/./run/${keyHash}`,
		`/log\\run/${keyHash}`,
	])("rejects %s, which URL would resolve to a valid path", (path) => {
		expect(parsePath(new URL(path, "https://receiver.example").pathname)).not.toBeNull();
		expect(parse(path)).toBeNull();
	});
});

it("keeps only allow-listed headers and caps their values", () => {
	const headers = new Headers({
		"X-CloudTasks-TaskName": "t".repeat(300),
		"Content-Type": "text/plain",
		"User-Agent": "Google-Cloud-Tasks",
		"X-CloudTasks": "no trailing dash",
		Authorization: "Bearer token",
		Cookie: "a=b",
	});
	expect(keepHeaders(headers)).toEqual({
		"x-cloudtasks-taskname": "t".repeat(256),
		"content-type": "text/plain",
		"user-agent": "Google-Cloud-Tasks",
	});
});

it("keeps at most 32 headers and skips names longer than 64 characters", () => {
	const headers = new Headers();
	for (let i = 0; i < 40; i++) headers.set(`x-cloudtasks-h${i}`, "v");
	headers.set(`x-cloudtasks-${"n".repeat(60)}`, "v");
	const kept = keepHeaders(headers);
	expect(Object.keys(kept)).toHaveLength(32);
	expect(Object.keys(kept).every((name) => name.length <= 64)).toBe(true);
});

describe("readBody", () => {
	const streamOf = (...sizes: number[]) => {
		const chunks = sizes.map((size) => new Uint8Array(size).fill(0xff));
		return new ReadableStream<Uint8Array>({
			pull(controller) {
				const chunk = chunks.shift();
				if (chunk) controller.enqueue(chunk);
				else controller.close();
			},
		});
	};

	it.each([
		{ sizes: [], length: 0, truncated: false },
		{ sizes: [8192], length: 8192, truncated: false },
		{ sizes: [8193], length: 8192, truncated: true },
		{ sizes: [5000, 3192], length: 8192, truncated: false },
		{ sizes: [8192, 1], length: 8192, truncated: true },
	])("reads chunks of $sizes", async ({ sizes, length, truncated }) => {
		const body = await readBody(streamOf(...sizes));
		expect(atob(body.base64)).toBe("\xff".repeat(length));
		expect(body.truncated).toBe(truncated);
	});

	it("accepts a missing body", async () => {
		expect(await readBody(null)).toEqual({ base64: "", truncated: false });
	});
});

it("matches the key against a known SHA-256 digest", async () => {
	// SHA-256("abc"), FIPS 180-2 appendix B.1.
	const hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
	expect(await keyMatches("Bearer abc", hash)).toBe(true);
	for (const header of [null, "", "Bearer ", "Bearer abd", "abc", "Basic abc", `Bearer ${hash}`]) {
		expect(await keyMatches(header, hash)).toBe(false);
	}
});
