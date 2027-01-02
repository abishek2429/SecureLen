// Test-only reverse proxy for a prebuilt dashboard. Never inherit dev proxy rewrites.
import { readFileSync } from "node:fs";
import { preview } from "vite";

const [site, backendPort, cert, key] = process.argv.slice(2);
const server = await preview({
	configFile: false,
	envFile: false,
	logLevel: "silent",
	build: { outDir: site },
	preview: {
		host: "127.0.0.1",
		port: 0,
		cors: false,
		https: { cert: readFileSync(cert), key: readFileSync(key) },
		proxy: {
			"/api/v1/": {
				target: `http://127.0.0.1:${Number(backendPort)}`,
				changeOrigin: false,
			},
		},
	},
});
console.log(server.httpServer.address().port);
