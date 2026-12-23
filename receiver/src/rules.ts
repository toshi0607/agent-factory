export const MAX_BODY_BYTES = 8 * 1024;
export const MAX_HEADER_CHARS = 256;
export const MAX_HEADER_NAME_CHARS = 64;
export const MAX_HEADERS = 32;
export const MAX_METHOD_CHARS = 16;

const RUN = /^[a-z0-9][a-z0-9-]{0,62}$/;
const KEY_HASH = /^[0-9a-f]{64}$/;
const SCRIPT = /^(?:200|404|429|500|503)(?:\.(?:200|404|429|500|503)){0,9}$/;
const LABEL = /^[a-z0-9-]{1,40}$/;

export type Route =
	| { kind: "ingest"; run: string; keyHash: string; script: string; label: string }
	| { kind: "log"; run: string; keyHash: string };

/**
 * The path as it was sent. URL.pathname would resolve "/./", "/../", "%2e" and
 * "\" into a path that parsePath accepts; unresolved, parsePath rejects them.
 */
export function rawPath(url: string): string {
	return /^[^:]+:\/\/[^/?#]*([^?#]*)/.exec(url)?.[1] ?? "";
}

export function parsePath(pathname: string): Route | null {
	const [root, kind, run, keyHash, ...rest] = pathname.split("/");
	if (root !== "" || run === undefined || keyHash === undefined) return null;
	if (!RUN.test(run) || !KEY_HASH.test(keyHash)) return null;

	if (kind === "log" && rest.length === 0) return { kind, run, keyHash };

	const [script, label] = rest;
	if (kind !== "r" || rest.length !== 2 || script === undefined || label === undefined) return null;
	if (!SCRIPT.test(script) || !LABEL.test(label)) return null;
	return { kind: "ingest", run, keyHash, script, label };
}

/** The status for the given 0-based attempt. The last entry repeats. */
export function statusFor(script: string, attempt: number): number {
	const statuses = script.split(".");
	return Number(statuses[Math.min(attempt, statuses.length - 1)]);
}

export function keepHeaders(headers: Headers): Record<string, string> {
	const kept: Record<string, string> = {};
	let count = 0;
	for (const [rawName, value] of headers) {
		const name = rawName.toLowerCase();
		if (name.length > MAX_HEADER_NAME_CHARS || count >= MAX_HEADERS) continue;
		if (name.startsWith("x-cloudtasks-") || name === "content-type" || name === "user-agent") {
			kept[name] = value.slice(0, MAX_HEADER_CHARS);
			count++;
		}
	}
	return kept;
}

/** Reads at most MAX_BODY_BYTES and cancels the rest, so a large body is never buffered. */
export async function readBody(
	body: ReadableStream<Uint8Array> | null,
): Promise<{ base64: string; truncated: boolean }> {
	const kept = new Uint8Array(MAX_BODY_BYTES);
	let length = 0;
	let truncated = false;
	if (body !== null) {
		const reader = body.getReader();
		while (!truncated) {
			const { done, value } = await reader.read();
			if (done) break;
			const part = value.subarray(0, MAX_BODY_BYTES - length);
			kept.set(part, length);
			length += part.length;
			truncated = part.length < value.length;
		}
		if (truncated) await reader.cancel();
	}
	return { base64: btoa(String.fromCharCode(...kept.subarray(0, length))), truncated };
}

export async function keyMatches(authorization: string | null, keyHash: string): Promise<boolean> {
	const key = /^Bearer (.+)$/.exec(authorization ?? "")?.[1];
	if (key === undefined) return false;
	const encoder = new TextEncoder();
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(key)));
	const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
	// Both sides are 64 ASCII characters: parsePath has checked keyHash.
	return crypto.subtle.timingSafeEqual(encoder.encode(hex), encoder.encode(keyHash));
}
