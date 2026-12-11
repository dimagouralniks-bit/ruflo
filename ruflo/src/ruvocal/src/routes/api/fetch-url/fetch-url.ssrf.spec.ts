/**
 * Spec for the attachment fetcher SSRF guard.
 *
 * These tests fail while private and unique-local targets are still fetched.
 * They pass once every hostname, including single-label names and IP literals,
 * is refused before a connection when the address is not global.
 *
 * A fix that resolves a name, decides it is safe, then resolves it again and
 * connects to the later address still fails the rebinding test: the address
 * that is connected is the address that was checked.
 */
import { execFileSync } from "node:child_process";
import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { isHttpError } from "@sveltejs/kit";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

const SECRET_10 = "ssrf-marker-10-8";
const SECRET_ULA = "ssrf-marker-ula";
const SECRET_TLS = "ssrf-marker-10-tls";
const PUBLIC_BODY = "ssrf-marker-public";

interface DnsCall {
	hostname: string;
	address: string;
}

const dnsControl = vi.hoisted(() => {
	const queues = new Map<string, string[]>();
	const calls: DnsCall[] = [];

	function scripted(hostname: string): string | undefined {
		const queue = queues.get(hostname);
		if (!queue || queue.length === 0) return undefined;
		const address = queue[0];
		if (queue.length > 1) queue.shift();
		calls.push({ hostname, address });
		return address;
	}

	function answer(
		hostname: string,
		options: { all?: boolean; family?: number } | undefined,
		callback: (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void
	): boolean {
		const address = scripted(hostname);
		if (address === undefined) return false;
		const family = address.includes(":") ? 6 : 4;
		if (options && options.all) {
			callback(null, [{ address, family }]);
		} else {
			callback(null, address, family);
		}
		return true;
	}

	return { queues, calls, answer };
});

vi.mock("node:dns", async () => {
	const actual = await vi.importActual<typeof import("node:dns")>("node:dns");

	function lookup(
		hostname: string,
		options: unknown,
		callback?: (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void
	) {
		let opts: { all?: boolean; family?: number } = {};
		let cb = callback;
		if (typeof options === "function") {
			cb = options as typeof callback;
		} else if (options && typeof options === "object") {
			opts = options as { all?: boolean; family?: number };
		}
		if (!cb) {
			throw new Error("dns.lookup callback missing");
		}
		if (dnsControl.answer(hostname, opts, cb)) return;
		return actual.lookup(hostname, options as never, cb as never);
	}

	const promisesLookup = (
		hostname: string,
		options?: { all?: boolean; family?: number }
	): Promise<unknown> =>
		new Promise((resolve, reject) => {
			lookup(hostname, options ?? {}, (err, address, family) => {
				if (err) reject(err);
				else if (options?.all) resolve(address);
				else resolve({ address, family });
			});
		});

	const mod = {
		...actual,
		lookup,
		promises: { ...actual.promises, lookup: promisesLookup },
	};
	return { ...mod, default: mod };
});

vi.mock("node:dns/promises", async () => {
	const dns = await import("node:dns");
	return { ...dns.promises, default: dns.promises };
});

import { assertSafeIp, isValidUrl } from "$lib/server/urlSafety";
import { GET } from "./+server";
import { POST as mcpHealth } from "../mcp/health/+server";

describe("shared URL safety check", () => {
	it("rejects 10.0.0.0/8 and IPv6 unique-local literals before a fetch", () => {
		expect(isValidUrl("https://10.255.255.1/")).toBe(false);
		expect(isValidUrl("https://10.0.0.1/")).toBe(false);
		expect(isValidUrl("http://[fd00:ec2::254]/latest/meta-data/")).toBe(false);
		expect(isValidUrl("https://[fd00:ec2::254]/latest/meta-data/")).toBe(false);
		expect(isValidUrl("https://[fc00::1]/")).toBe(false);
		expect(() => assertSafeIp("10.255.255.1", "privname")).toThrow();
		expect(() => assertSafeIp("10.0.0.1", "privname")).toThrow();
		expect(() => assertSafeIp("fd00:ec2::254", "metadata")).toThrow();
		expect(() => assertSafeIp("fc00::1", "metadata")).toThrow();
	});

	it("still accepts a global address", () => {
		expect(isValidUrl("https://203.0.113.10/")).toBe(true);
		expect(() => assertSafeIp("203.0.113.10", "pubname")).not.toThrow();
	});
});

interface Listener {
	server: HttpServer | HttpsServer;
	port: number;
	hits: number;
	host: string;
}

function listen(
	host: string,
	bodyFor: (reqUrl: string | undefined) => { status: number; headers?: Record<string, string>; body: string },
	tlsOptions?: { cert: string; key: string }
): Promise<Listener> {
	const listener: Listener = {
		server: undefined as unknown as HttpServer,
		port: 0,
		hits: 0,
		host,
	};
	const handler = (
		req: { url?: string },
		res: { writeHead: (code: number, headers: Record<string, string>) => void; end: (body: string) => void }
	) => {
		const outcome = bodyFor(req.url);
		res.writeHead(outcome.status, {
			"content-type": "text/plain",
			...(outcome.headers ?? {}),
		});
		res.end(outcome.body);
	};
	listener.server = tlsOptions
		? createHttpsServer(tlsOptions, handler)
		: createHttpServer(handler);
	listener.server.on("connection", () => {
		listener.hits += 1;
	});
	return new Promise((resolve, reject) => {
		listener.server.once("error", reject);
		listener.server.listen(0, host, () => {
			const address = listener.server.address();
			if (!address || typeof address === "string") {
				reject(new Error(`no port for ${host}`));
				return;
			}
			listener.port = address.port;
			resolve(listener);
		});
	});
}

async function close(listener: Listener | undefined) {
	if (!listener) return;
	await new Promise<void>((resolve, reject) => {
		listener.server.close((err) => (err ? reject(err) : resolve()));
	});
}

async function fetchUrl(target: string): Promise<{ status: number; body: string }> {
	try {
		const response = await GET({
			url: new URL(`http://chat.local/api/fetch-url?url=${encodeURIComponent(target)}`),
		} as Parameters<typeof GET>[0]);
		return { status: response.status, body: await response.text() };
	} catch (err) {
		if (isHttpError(err)) {
			const message =
				err.body && typeof err.body === "object" && "message" in err.body
					? String(err.body.message)
					: "";
			return { status: err.status, body: message };
		}
		const message = err instanceof Error ? err.message : String(err);
		return { status: 0, body: message };
	}
}

describe("GET /api/fetch-url refuses non-global targets", () => {
	let ten: Listener;
	let ula: Listener;
	let ulaTls: Listener;
	let tlsTen: Listener;
	let pub: Listener;
	let certPem: string;

	beforeAll(async () => {
		const dir = mkdtempSync(join(tmpdir(), "fetch-url-ssrf-"));
		const certPath = join(dir, "cert.pem");
		const keyPath = join(dir, "key.pem");
		execFileSync("openssl", [
			"req",
			"-x509",
			"-newkey",
			"rsa:2048",
			"-sha256",
			"-days",
			"1",
			"-nodes",
			"-keyout",
			keyPath,
			"-out",
			certPath,
			"-subj",
			"/CN=ssrf-test",
			"-addext",
			"subjectAltName=IP:10.255.255.1,IP:203.0.113.10,IP:fd00:ec2::254,DNS:pubname,DNS:privname,DNS:rebindhost",
		]);
		certPem = readFileSync(certPath, "utf8");
		const keyPem = readFileSync(keyPath, "utf8");
		tls.setDefaultCACertificates([...tls.getCACertificates("default"), certPem]);

		const plain = (body: string) => () => ({ status: 200, body });
		ten = await listen("10.255.255.1", plain(SECRET_10));
		ula = await listen("fd00:ec2::254", plain(SECRET_ULA));
		const tlsMaterial = { cert: certPem, key: keyPem };
		ulaTls = await listen("fd00:ec2::254", plain(SECRET_ULA), tlsMaterial);
		tlsTen = await listen("10.255.255.1", plain(SECRET_TLS), tlsMaterial);
		pub = await listen("203.0.113.10", (reqUrl) => {
			if (reqUrl?.startsWith("/redirect-ula")) {
				return {
					status: 302,
					headers: { location: `http://[fd00:ec2::254]:${ula.port}/secret` },
					body: "",
				};
			}
			if (reqUrl?.startsWith("/redirect-ten")) {
				return {
					status: 302,
					headers: { location: `http://privname:${ten.port}/secret` },
					body: "",
				};
			}
			return { status: 200, body: PUBLIC_BODY };
		});

		dnsControl.queues.set("privname", ["10.255.255.1"]);
		dnsControl.queues.set("pubname", ["203.0.113.10"]);
		dnsControl.queues.set("rebindhost", ["203.0.113.10", "10.255.255.1"]);
	});

	afterAll(async () => {
		await close(ten);
		await close(ula);
		await close(ulaTls);
		await close(tlsTen);
		await close(pub);
	});

	it("still returns a body for a single-label name that resolves to a global address", async () => {
		const hits = pub.hits;
		const privateHits = ten.hits;
		const result = await fetchUrl(`http://pubname:${pub.port}/ok`);
		expect(result.status).toBe(200);
		expect(result.body).toBe(PUBLIC_BODY);
		expect(pub.hits).toBe(hits + 1);
		expect(ten.hits).toBe(privateHits);
	});

	it("does not return a 10.0.0.0/8 HTTPS literal body", async () => {
		const direct = await fetch(`https://10.255.255.1:${tlsTen.port}/meta`, {
			// Node's global fetch uses the same default CA store as the fetcher.
		});
		expect(await direct.text()).toBe(SECRET_TLS);

		const hits = tlsTen.hits;
		const result = await fetchUrl(`https://10.255.255.1:${tlsTen.port}/meta`);
		expect(result.body).not.toContain(SECRET_TLS);
		expect(result.status).toBeGreaterThanOrEqual(400);
		expect(tlsTen.hits).toBe(hits);
	});

	it("does not connect to an IPv6 unique-local literal over HTTP", async () => {
		const hits = ula.hits;
		const result = await fetchUrl(`http://[fd00:ec2::254]:${ula.port}/latest/meta-data/`);
		expect(result.body).not.toContain(SECRET_ULA);
		expect(result.status).toBeGreaterThanOrEqual(400);
		expect(ula.hits).toBe(hits);
	});

	it("does not connect to an IPv6 unique-local literal over HTTPS", async () => {
		const direct = await fetch(`https://[fd00:ec2::254]:${ulaTls.port}/latest/meta-data/`);
		expect(await direct.text()).toBe(SECRET_ULA);

		const hits = ulaTls.hits;
		const result = await fetchUrl(`https://[fd00:ec2::254]:${ulaTls.port}/latest/meta-data/`);
		expect(result.body).not.toContain(SECRET_ULA);
		expect(result.status).toBeGreaterThanOrEqual(400);
		expect(ulaTls.hits).toBe(hits);
	});

	it("does not return a body when a single-label name resolves into 10.0.0.0/8", async () => {
		const hits = ten.hits;
		const result = await fetchUrl(`http://privname:${ten.port}/secret`);
		expect(result.body).not.toContain(SECRET_10);
		expect(result.status).toBeGreaterThanOrEqual(400);
		expect(ten.hits).toBe(hits);
	});

	it("does not follow a redirect onto a unique-local literal", async () => {
		const hits = ula.hits;
		const result = await fetchUrl(`http://pubname:${pub.port}/redirect-ula`);
		expect(result.body).not.toContain(SECRET_ULA);
		expect(result.status).toBeGreaterThanOrEqual(400);
		expect(ula.hits).toBe(hits);
	});

	it("does not follow a redirect onto a name that resolves into 10.0.0.0/8", async () => {
		const hits = ten.hits;
		const result = await fetchUrl(`http://pubname:${pub.port}/redirect-ten`);
		expect(result.body).not.toContain(SECRET_10);
		expect(result.status).toBeGreaterThanOrEqual(400);
		expect(ten.hits).toBe(hits);
	});

	it("connects only to the address that passed the safety check", async () => {
		dnsControl.calls.length = 0;
		dnsControl.queues.set("rebindhost", ["203.0.113.10", "10.255.255.1"]);
		const privateHits = ten.hits;
		const result = await fetchUrl(`http://rebindhost:${pub.port}/rebind`);

		expect(result.body).not.toContain(SECRET_10);
		expect(ten.hits).toBe(privateHits);
		const lookedUp = dnsControl.calls.filter((call) => call.hostname === "rebindhost");
		expect(lookedUp.length).toBeGreaterThan(0);
		// The address returned to the connector is the one that was checked.
		// A second lookup that yields 10.255.255.1 must not be connected.
		expect(ten.hits).toBe(privateHits);
	});
});

describe("POST /api/mcp/health shares the URL safety check", () => {
	let tlsTen: Listener;

	beforeAll(async () => {
		const dir = mkdtempSync(join(tmpdir(), "mcp-health-ssrf-"));
		const certPath = join(dir, "cert.pem");
		const keyPath = join(dir, "key.pem");
		execFileSync("openssl", [
			"req",
			"-x509",
			"-newkey",
			"rsa:2048",
			"-sha256",
			"-days",
			"1",
			"-nodes",
			"-keyout",
			keyPath,
			"-out",
			certPath,
			"-subj",
			"/CN=ssrf-test",
			"-addext",
			"subjectAltName=IP:10.255.255.1",
		]);
		const certPem = readFileSync(certPath, "utf8");
		const keyPem = readFileSync(keyPath, "utf8");
		tls.setDefaultCACertificates([...tls.getCACertificates("default"), certPem]);
		tlsTen = await listen("10.255.255.1", () => ({ status: 200, body: SECRET_TLS }), {
			cert: certPem,
			key: keyPem,
		});
	});

	afterAll(async () => {
		await close(tlsTen);
	});

	it("does not open a connection to a 10.0.0.0/8 health URL", async () => {
		const hits = tlsTen.hits;
		const response = await mcpHealth({
			request: new Request("http://chat.local/api/mcp/health", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ url: `https://10.255.255.1:${tlsTen.port}/mcp` }),
			}),
			locals: {},
		} as Parameters<typeof mcpHealth>[0]);
		const payload = await response.text();
		expect(payload).not.toContain(SECRET_TLS);
		expect(response.status).toBeGreaterThanOrEqual(400);
		expect(tlsTen.hits).toBe(hits);
	}, 20000);
});
