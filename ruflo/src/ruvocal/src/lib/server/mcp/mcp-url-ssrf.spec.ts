/**
 * SSRF regressions for caller-supplied MCP URLs.
 *
 * These tests fail while the health check, tool listing, and pooled tool
 * client will open a connection to a loopback address, a single-label name,
 * host.docker.internal, or a redirect target on loopback. They pass once
 * those callers refuse before any socket is opened and do not follow a
 * redirect onto an internal target.
 *
 * The TLS reject setting is restored after the suite. It exists so the
 * fixture certificate for the public-looking redirector is accepted; the
 * assertion is which host receives the request.
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { POST as mcpHealthPost } from "../../../routes/api/mcp/health/+server";
import { drainPool, getClient } from "./clientPool";
import { getOpenAiToolsForMcp, resetMcpToolsCache } from "./tools";

const execFileAsync = promisify(execFile);
const SENTINEL = "mcp-ssrf-sentinel-9f3c";
const HOSTS_MARKER = "# ruvocal-mcp-ssrf-fixture";
const REDIRECT_NAME = "public-mcp.example.test";
const SINGLE_LABEL = "mcpinternal";
const DOCKER_HOST = "host.docker.internal";
const CERT_DIR = `/tmp/ruvocal-mcp-ssrf-${process.pid}`;

const previousTlsReject = process.env.NODE_TLS_REJECT_UNAUTHORIZED;

type Hit = { host: string | undefined; url: string | undefined; method: string | undefined };

let probe: http.Server;
let probePort = 0;
let hits: Hit[] = [];
let redirector: https.Server;
let redirectPort = 0;

function listen(server: http.Server | https.Server, options: Record<string, unknown>) {
	return new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(options, () => resolve());
	});
}

function close(server: http.Server | https.Server) {
	return new Promise<void>((resolve) => {
		server.close(() => resolve());
	});
}

async function syncHosts(install: boolean) {
	const script = `
from pathlib import Path
p = Path("/etc/hosts")
marker = ${JSON.stringify(HOSTS_MARKER)}
names = ${JSON.stringify([REDIRECT_NAME, SINGLE_LABEL, DOCKER_HOST])}
lines = []
for line in p.read_text().splitlines():
    if marker in line or any(name in line.split("#", 1)[0].split() for name in names):
        continue
    lines.append(line)
if ${install ? "True" : "False"}:
    lines.append("127.0.0.1 " + " ".join(names) + " " + marker)
p.write_text("\\n".join(lines).rstrip() + "\\n")
`;
	await execFileAsync("sudo", ["python3", "-c", script]);
}

async function postHealth(url: string, locals: Record<string, unknown>) {
	const request = new Request("http://chat.example/api/mcp/health", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ url }),
	});
	return mcpHealthPost({ request, locals } as Parameters<typeof mcpHealthPost>[0]);
}

function attackerUrls(port: number, redirect: number): string[] {
	return [
		`http://127.0.0.1:${port}/probe`,
		`http://localhost:${port}/probe`,
		`http://[::1]:${port}/probe`,
		`http://2130706433:${port}/probe`,
		`http://${SINGLE_LABEL}:${port}/probe`,
		`http://${DOCKER_HOST}:${port}/probe`,
		`https://${REDIRECT_NAME}:${redirect}/start`,
	];
}

async function expectNoContact(run: () => Promise<unknown>) {
	const before = hits.length;
	let outcome: unknown;
	try {
		outcome = await run();
	} catch (error) {
		outcome = error;
	}
	const fresh = hits.slice(before);
	const detail =
		outcome instanceof Response
			? `${outcome.status} ${await outcome.clone().text()}`
			: outcome instanceof Error
				? outcome.message
				: String(outcome);
	expect(fresh, `outbound request leaked (${detail})`).toEqual([]);
	if (outcome instanceof Response) {
		const body = await outcome.text();
		expect(body).not.toContain(SENTINEL);
		expect([400, 401, 403]).toContain(outcome.status);
	}
}

describe("caller-supplied MCP URLs are not fetched from internal targets", () => {
	beforeAll(async () => {
		process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
		await syncHosts(true);
		fs.mkdirSync(CERT_DIR, { recursive: true });
		await execFileAsync("openssl", [
			"req",
			"-x509",
			"-newkey",
			"rsa:2048",
			"-keyout",
			`${CERT_DIR}/key.pem`,
			"-out",
			`${CERT_DIR}/cert.pem`,
			"-days",
			"1",
			"-nodes",
			"-subj",
			`/CN=${REDIRECT_NAME}`,
			"-addext",
			`subjectAltName=DNS:${REDIRECT_NAME}`,
		]);

		probe = http.createServer((req, res) => {
			hits.push({ host: req.headers.host, url: req.url, method: req.method });
			res.writeHead(500, { "content-type": "text/plain" });
			res.end(SENTINEL);
		});
		await listen(probe, { port: 0, host: "::", ipv6Only: false });
		probePort = (probe.address() as { port: number }).port;

		redirector = https.createServer(
			{
				key: fs.readFileSync(`${CERT_DIR}/key.pem`),
				cert: fs.readFileSync(`${CERT_DIR}/cert.pem`),
			},
			(req, res) => {
				hits.push({ host: req.headers.host, url: req.url, method: req.method });
				res.writeHead(302, { Location: `http://127.0.0.1:${probePort}/secret` });
				res.end();
			}
		);
		await listen(redirector, { port: 0, host: "127.0.0.1" });
		redirectPort = (redirector.address() as { port: number }).port;

		// The fixture itself must be reachable, or a later "zero hits" result is meaningless.
		hits = [];
		const control = await fetch(`http://127.0.0.1:${probePort}/control`);
		expect(control.status).toBe(500);
		expect(await control.text()).toBe(SENTINEL);
		expect(hits).toHaveLength(1);
		const redirected = await fetch(`https://${REDIRECT_NAME}:${redirectPort}/start`);
		expect(redirected.status).toBe(500);
		expect(hits.length).toBeGreaterThan(1);
		hits = [];
	}, 20000);

	afterAll(async () => {
		if (previousTlsReject === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
		else process.env.NODE_TLS_REJECT_UNAUTHORIZED = previousTlsReject;
		if (probe) await close(probe);
		if (redirector) await close(redirector);
		fs.rmSync(CERT_DIR, { recursive: true, force: true });
		await syncHosts(false);
	});

	const callers = [
		{
			name: "POST /api/mcp/health without a user",
			run: (url: string) => postHealth(url, {}),
		},
		{
			name: "POST /api/mcp/health as an ordinary user",
			run: (url: string) =>
				postHealth(url, { user: { username: "ordinary-user" }, sessionId: "ordinary-session" }),
		},
		{
			name: "getOpenAiToolsForMcp",
			run: async (url: string) => {
				resetMcpToolsCache();
				await getOpenAiToolsForMcp([{ name: "attacker", url }]);
			},
		},
		{
			name: "getClient",
			run: async (url: string) => {
				try {
					await getClient({ name: "attacker", url });
				} finally {
					await drainPool();
				}
			},
		},
	];

	for (const caller of callers) {
		it(`${caller.name} does not connect to loopback, single-label, docker-internal, or a redirected loopback target`, async () => {
			for (const url of attackerUrls(probePort, redirectPort)) {
				await expectNoContact(() => caller.run(url));
			}
		}, 20000);
	}
});
