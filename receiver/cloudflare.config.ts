import { defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
	worker: {
		name: "gce-receiver",
		// 2026-02-24 or later is required: from then on deleteAll() also deletes the alarm.
		compatibilityDate: "2026-12-17",
		entrypoint,
		workersDev: true,
		previewUrls: false,
		// Logs would keep request data past the one-hour limit.
		observability: { enabled: false },
		exports: {
			RunLog: exports.durableObject({ storage: "sqlite" }),
		},
	},
});
