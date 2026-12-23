import { DurableObject } from "cloudflare:workers";
import { MAX_METHOD_CHARS, keepHeaders, keyMatches, parsePath, rawPath, readBody, statusFor } from "./rules.ts";

const MAX_RECORDS = 50;
const LIFETIME_MS = 60 * 60 * 1000;

export type Arrival = {
	label: string;
	script: string;
	method: string;
	headers: Record<string, string>;
	body_base64: string;
	body_truncated: boolean;
};

export type LogRecord = Arrival & { seq: number; attempt: number; received_at_ms: number };

/** Holds the arrivals of one <run>/<h>. */
export class RunLog extends DurableObject {
	/** Stores the arrival if there is room and returns its 0-based attempt index. */
	async record(arrival: Arrival): Promise<number> {
		this.createTable();
		const { sql } = this.ctx.storage;
		// Set the expiry before storing anything, so a record never exists without one.
		if ((await this.ctx.storage.getAlarm()) === null) {
			await this.ctx.storage.setAlarm(Date.now() + LIFETIME_MS);
		}
		// No await between the counts and the insert: concurrent deliveries must not share an index.
		const { total, attempt } = sql
			.exec<{ total: number; attempt: number }>(
				"SELECT COUNT(*) AS total, COUNT(CASE WHEN script = ? AND label = ? THEN 1 END) AS attempt FROM arrivals",
				arrival.script,
				arrival.label,
			)
			.one();
		if (total >= MAX_RECORDS) return attempt;

		const now = Date.now();
		const record = { ...arrival, attempt, received_at_ms: now };
		sql.exec(
			"INSERT INTO arrivals (script, label, record) VALUES (?, ?, ?)",
			arrival.script,
			arrival.label,
			JSON.stringify(record),
		);
		return attempt;
	}

	/** Returns every record and changes nothing. */
	async read(): Promise<LogRecord[]> {
		const { sql } = this.ctx.storage;
		// Do not create the table here: without an arrival no alarm would ever delete it.
		if (sql.exec("SELECT 1 FROM sqlite_master WHERE name = 'arrivals'").toArray().length === 0) return [];
		return sql
			.exec<{ seq: number; record: string }>("SELECT seq, record FROM arrivals ORDER BY seq")
			.toArray()
			.map(({ seq, record }) => ({ seq, ...JSON.parse(record) }) as LogRecord);
	}

	/** Deletes every record and the expiry alarm. */
	async clear(): Promise<void> {
		await this.ctx.storage.deleteAll();
	}

	override async alarm(): Promise<void> {
		await this.ctx.storage.deleteAll();
	}

	// Called per arrival, not in the constructor: deleteAll() drops the table
	// while the object stays in memory.
	private createTable(): void {
		this.ctx.storage.sql.exec(
			"CREATE TABLE IF NOT EXISTS arrivals (seq INTEGER PRIMARY KEY, script TEXT NOT NULL, label TEXT NOT NULL, record TEXT NOT NULL)",
		);
	}
}

const empty = (status: number) => new Response(null, { status });

async function handle(request: Request, ctx: ExecutionContext): Promise<Response> {
	const route = parsePath(rawPath(request.url));
	if (route === null) return empty(404);
	const name = `${route.run}/${route.keyHash}`;

	if (route.kind === "log") {
		if (request.method !== "GET" && request.method !== "DELETE") return empty(404);
		if (!(await keyMatches(request.headers.get("authorization"), route.keyHash))) return empty(404);
		const log = ctx.exports.RunLog.getByName(name);
		if (request.method === "DELETE") {
			await log.clear();
			return empty(204);
		}
		return Response.json(
			{ records: await log.read() },
			{ headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" } },
		);
	}

	const { script, label } = route;
	const body = await readBody(request.body);
	const attempt = await ctx.exports.RunLog.getByName(name).record({
		label,
		script,
		method: request.method.slice(0, MAX_METHOD_CHARS),
		headers: keepHeaders(request.headers),
		body_base64: body.base64,
		body_truncated: body.truncated,
	});
	return empty(statusFor(script, attempt));
}

export default {
	async fetch(request, _env, ctx) {
		try {
			return await handle(request, ctx);
		} catch (error) {
			console.error(error);
			// 502 is not a scriptable status, so the recorder can tell a fault of
			// the receiver from a scripted answer.
			return empty(502);
		}
	},
} satisfies ExportedHandler;
