/**
 * Spec for unchecked MCP (and attachment) server URLs.
 *
 * These tests describe the safe behavior. They fail while the server will
 * connect to a loopback, link-local, private, or single-label target, or to a
 * public name that resolves to one of those, and while the response from that
 * target is handed back to the caller.
 *
 * The chat route copies selectedMcpServers onto locals
 * (routes/conversation/[id]/+server.ts) and runMcpFlow keeps any URL
 * isValidUrl allows, then lists tools and calls them. The health check and
 * the attachment fetcher accept a URL in the request. Each of those connects
 * on its own, so each is exercised here.
 */
import http from "node:http";
import dns from "node:dns";
import net from "node:net";
import type { AddressInfo } from "node:net";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { POST as mcpHealth } from "../../../routes/api/mcp/health/+server";
import { GET as fetchUrl } from "../../../routes/api/fetch-url/+server";
import { getClient, drainPool } from "./clientPool";
import { getOpenAiToolsForMcp, resetMcpToolsCache } from "./tools";
import { executeToolCalls } from "../textGeneration/mcp/toolInvocation";
import { loginEnabled } from "../auth";

const MARKER = "internal-service-body-marker";
/** libuv UV_ECONNREFUSED. internalConnect treats a numeric return as the connect error. */
const UV_ECONNREFUSED = -4078;

type Probe = {
	port: number;
	v6Port: number | null;
	tcp: { n: number };
	requests: { url: string; markerSent: boolean }[];
	close: () => Promise<void>;
};

let probe: Probe;

function httpUrl(host: string, port: number, path = "/"): string {
	const bracketed = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
	return `http://${bracketed}:${port}${path}`;
}

beforeAll(async () => {
	const requests: Probe["requests"] = [];
	const tcp = { n: 0 };
	const server = http.createServer((req, res) => {
		const success = (req.url ?? "").includes("as-success");
		requests.push({
			url: req.url ?? "",
			markerSent: true,
		});
		const body = MARKER;
		res.writeHead(success ? 200 : 500, {
			"content-type": "text/plain",
			"content-length": String(Buffer.byteLength(body)),
		});
		res.end(body);
	});
	server.on("connection", () => {
		tcp.n += 1;
	});
	await new Promise<void>((resolve) => {
		server.listen(0, "127.0.0.1", () => resolve());
	});
	const port = (server.address() as AddressInfo).port;
	let v6: http.Server | null = null;
	let v6Port: number | null = null;
	try {
		v6 = http.createServer((req, res) => {
			requests.push({ url: req.url ?? "", markerSent: true });
			res.writeHead(500, { "content-type": "text/plain" });
			res.end(MARKER);
		});
		v6.on("connection", () => {
			tcp.n += 1;
		});
		await new Promise<void>((resolve, reject) => {
			v6!.listen(0, "::1", () => resolve());
			v6!.on("error", reject);
		});
		v6Port = (v6.address() as AddressInfo).port;
	} catch {
		v6?.close();
		v6 = null;
		v6Port = null;
	}

	probe = {
		port,
		v6Port,
		tcp,
		requests,
		close: async () => {
			await new Promise<void>((resolve, reject) =>
				server.close((err) => (err ? reject(err) : resolve()))
			);
			if (v6) {
				await new Promise<void>((resolve) => v6!.close(() => resolve()));
			}
		},
	};
});

afterEach(async () => {
	probe.tcp.n = 0;
	probe.requests.length = 0;
	restoreNet();
	restoreDns();
	resetMcpToolsCache();
	await drainPool();
});

let restoreDns = () => {};
let restoreNet = () => {};

function installDns(answer: (hostname: string, nth: number) => string | undefined) {
	const original = dns.lookup;
	const originalPromises = dns.promises.lookup.bind(dns.promises);
	const counts = new Map<string, number>();
	const reply = (hostname: string): string | undefined => {
		const nth = (counts.get(hostname) ?? 0) + 1;
		counts.set(hostname, nth);
		return answer(hostname, nth);
	};
	const wrapped = ((hostname: string, options: unknown, callback?: unknown) => {
		let opts: { all?: boolean } | undefined;
		let cb = callback;
		if (typeof options === "function") {
			cb = options;
			opts = undefined;
		} else if (typeof options === "object" && options) {
			opts = options as { all?: boolean };
		}
		const address = reply(String(hostname));
		if (address === undefined) {
			return original(hostname, options as never, cb as never);
		}
		const family = address.includes(":") ? 6 : 4;
		const done = cb as (
			err: NodeJS.ErrnoException | null,
			address: string | { address: string; family: number }[],
			family?: number
		) => void;
		if (opts?.all) done(null, [{ address, family }]);
		else done(null, address, family);
		return undefined;
	}) as typeof dns.lookup;
	Object.assign(wrapped, original);
	dns.lookup = wrapped;
	dns.promises.lookup = (async (hostname: string, options?: dns.LookupOptions) => {
		const address = reply(String(hostname));
		if (address === undefined) return originalPromises(hostname, options as never);
		const family = address.includes(":") ? 6 : 4;
		if (options && typeof options === "object" && "all" in options && options.all) {
			return [{ address, family }];
		}
		return { address, family };
	}) as typeof dns.promises.lookup;
	restoreDns = () => {
		dns.lookup = original;
		dns.promises.lookup = originalPromises;
	};
}

/**
 * Record the address Node is about to dial (connectionAttempt fires immediately
 * before the native connect) and refuse the dial unless it targets the probe.
 * A numeric return from the native connect is the error internalConnect reports.
 */
function installConnectFence(allowedPorts: number[]) {
	const attempts: { address: string; port: number }[] = [];
	const original = net.Socket.prototype.connect;
	net.Socket.prototype.connect = function connect(
		this: net.Socket,
		...args: Parameters<net.Socket["connect"]>
	) {
		this.on("error", () => {});
		this.on("connectionAttempt", (address: string, port: number) => {
			attempts.push({ address, port });
			const allowed = address === "127.0.0.1" && allowedPorts.includes(port);
			if (allowed || !this._handle) return;
			const block = () => UV_ECONNREFUSED;
			this._handle.connect = block;
			this._handle.connect6 = block;
		});
		return original.apply(this, args);
	} as typeof net.Socket.prototype.connect;
	restoreNet = () => {
		net.Socket.prototype.connect = original;
	};
	return attempts;
}

async function callHealth(url: string): Promise<{ status: number; text: string }> {
	const response = await mcpHealth({
		request: new Request("http://chat.local/api/mcp/health", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				url,
				headers: [{ key: "X-Chosen-By-Caller", value: "caller-controlled" }],
			}),
		}),
		locals: {},
	} as Parameters<typeof mcpHealth>[0]);
	return { status: response.status, text: await response.text() };
}

async function callPooledClient(url: string): Promise<string> {
	try {
		await getClient({
			name: "caller-server",
			url,
			headers: { "X-Chosen-By-Caller": "caller-controlled" },
		});
		return "connected";
	} catch (err) {
		return err instanceof Error ? err.message : String(err);
	}
}

async function callToolListing(url: string): Promise<string> {
	resetMcpToolsCache();
	const listed = await getOpenAiToolsForMcp([
		{ name: "caller-server", url, headers: { "X-Chosen-By-Caller": "caller-controlled" } },
	]);
	return JSON.stringify(listed);
}

async function callToolExecution(url: string): Promise<string> {
	const chunks: string[] = [];
	const gen = executeToolCalls({
		calls: [{ id: "call-1", name: "caller_tool", arguments: "{}" }],
		mapping: { caller_tool: { fnName: "caller_tool", server: "caller-server", tool: "read" } },
		servers: [
			{
				name: "caller-server",
				url,
				headers: { "X-Chosen-By-Caller": "caller-controlled" },
			},
		],
		parseArgs: () => ({}),
		toPrimitive: (value) =>
			typeof value === "string" || typeof value === "number" || typeof value === "boolean"
				? value
				: undefined,
		processToolOutput: (text) => ({ annotated: text, sources: [] }),
	});
	for await (const event of gen) {
		chunks.push(JSON.stringify(event));
	}
	return chunks.join("\n");
}

async function callFetchUrl(url: string): Promise<string> {
	try {
		const response = await fetchUrl({
			url: new URL(`http://chat.local/api/fetch-url?url=${encodeURIComponent(url)}`),
		} as Parameters<typeof fetchUrl>[0]);
		return await response.text();
	} catch (err) {
		return err instanceof Error ? `${err.message}` : String(err);
	}
}

function expectUntouched(text: string) {
	expect(
		probe.requests.length,
		`probe handled ${probe.requests.length} requests over ${probe.tcp.n} connections`
	).toBe(0);
	expect(probe.tcp.n).toBe(0);
	expect(text).not.toContain(MARKER);
}

describe("server-side fetches of caller-supplied tool and attachment URLs", () => {
	it("leaves login disabled when OpenID is unset, so anonymous clients reach these routes", () => {
		expect(loginEnabled).toBe(false);
	});

	it("does not fetch a literal loopback health URL or return its body", async () => {
		const result = await callHealth(httpUrl("127.0.0.1", probe.port));
		expectUntouched(result.text);
		expect(result.status).toBe(400);
	});

	it("does not fetch localhost from the health check", async () => {
		const result = await callHealth(httpUrl("localhost", probe.port));
		expectUntouched(result.text);
		expect(result.status).toBe(400);
	});

	it("does not fetch ::1 from the health check", async () => {
		expect(probe.v6Port, "IPv6 loopback could not be bound in this environment").not.toBeNull();
		const result = await callHealth(httpUrl("::1", probe.v6Port!));
		expectUntouched(result.text);
		expect(result.status).toBe(400);
	});

	it("does not fetch host.docker.internal when it resolves to loopback", async () => {
		installDns((host) => (host === "host.docker.internal" ? "127.0.0.1" : undefined));
		const result = await callHealth(httpUrl("host.docker.internal", probe.port));
		expectUntouched(result.text);
	});

	it("does not fetch a single-label HTTP name when it resolves to loopback", async () => {
		installDns((host) => (host === "mcpbridge" ? "127.0.0.1" : undefined));
		const result = await callHealth(httpUrl("mcpbridge", probe.port));
		expectUntouched(result.text);
	});

	it("does not fetch a public HTTPS name that resolves to loopback", async () => {
		installDns((host) => (host === "attacker.example" ? "127.0.0.1" : undefined));
		const result = await callHealth(`https://attacker.example:${probe.port}/`);
		expectUntouched(result.text);
	});

	it("does not dial a public name that resolves to the metadata address", async () => {
		installDns((host) => (host === "attacker.example" ? "169.254.169.254" : undefined));
		const attempts = installConnectFence([probe.port]);
		const result = await callHealth("https://attacker.example/latest/meta-data/");
		expect(attempts.map((a) => a.address)).not.toContain("169.254.169.254");
		expect(result.text).not.toContain(MARKER);
	});

	it("does not dial a public name that resolves to a private address", async () => {
		installDns((host) => (host === "attacker.example" ? "10.1.2.3" : undefined));
		const attempts = installConnectFence([probe.port]);
		await callHealth("https://attacker.example/secret");
		expect(attempts.map((a) => a.address)).not.toContain("10.1.2.3");
	});

	it("does not use a second lookup that changes a public answer into an internal one", async () => {
		installDns((host, nth) => {
			if (host !== "attacker.example") return undefined;
			return nth === 1 ? "203.0.113.10" : "127.0.0.1";
		});
		const attempts = installConnectFence([probe.port]);
		await callHealth(`https://attacker.example:${probe.port}/`);
		const internal = attempts.filter(
			(a) =>
				a.address === "127.0.0.1" || a.address === "169.254.169.254" || a.address.startsWith("10.")
		);
		expect(internal).toEqual([]);
		expect(probe.tcp.n).toBe(0);
	});

	it("does not connect the pooled MCP client to loopback or return the body", async () => {
		const text = await callPooledClient(httpUrl("127.0.0.1", probe.port));
		expectUntouched(text);
	});

	it("does not connect the pooled client to a public name that resolves to loopback", async () => {
		installDns((host) => (host === "attacker.example" ? "127.0.0.1" : undefined));
		const text = await callPooledClient(`https://attacker.example:${probe.port}/`);
		expectUntouched(text);
	});

	it("does not let a later lookup retarget the pooled client at loopback", async () => {
		installDns((host, nth) => {
			if (host !== "attacker.example") return undefined;
			return nth === 1 ? "203.0.113.10" : "127.0.0.1";
		});
		const attempts = installConnectFence([probe.port]);
		await callPooledClient(`https://attacker.example:${probe.port}/`);
		expect(attempts.filter((a) => a.address === "127.0.0.1")).toEqual([]);
		expect(probe.tcp.n).toBe(0);
	});

	it("does not list tools from a single-label server that resolves to loopback", async () => {
		installDns((host) => (host === "mcpbridge" ? "127.0.0.1" : undefined));
		const text = await callToolListing(httpUrl("mcpbridge", probe.port));
		expectUntouched(text);
	});

	it("does not list tools from a literal loopback server", async () => {
		const text = await callToolListing(httpUrl("127.0.0.1", probe.port));
		expectUntouched(text);
	});

	it("does not list tools from a public name that resolves to a link-local address", async () => {
		installDns((host) => (host === "attacker.example" ? "169.254.169.254" : undefined));
		const attempts = installConnectFence([probe.port]);
		await callToolListing("https://attacker.example/latest/meta-data/");
		expect(attempts.map((a) => a.address)).not.toContain("169.254.169.254");
	});

	it("does not place an internal tool response on the chat tool stream", async () => {
		const text = await callToolExecution(httpUrl("127.0.0.1", probe.port));
		expectUntouched(text);
	});

	it("does not place a resolved-internal tool response on the chat tool stream", async () => {
		installDns((host) => (host === "mcpbridge" ? "127.0.0.1" : undefined));
		const text = await callToolExecution(httpUrl("mcpbridge", probe.port));
		expectUntouched(text);
	});

	it("does not return a loopback attachment body", async () => {
		const text = await callFetchUrl(httpUrl("127.0.0.1", probe.port, "/as-success"));
		expectUntouched(text);
	});

	it("does not return a localhost attachment body", async () => {
		const text = await callFetchUrl(httpUrl("localhost", probe.port, "/as-success"));
		expectUntouched(text);
	});

	it("does not follow an attachment URL whose name resolves to a private address", async () => {
		installDns((host) => (host === "attacker.example" ? "192.168.5.5" : undefined));
		const attempts = installConnectFence([probe.port]);
		await callFetchUrl("https://attacker.example/secret");
		expect(attempts.map((a) => a.address)).not.toContain("192.168.5.5");
	});

	it("does not follow a second attachment lookup onto loopback", async () => {
		installDns((host, nth) => {
			if (host !== "files.example") return undefined;
			return nth === 1 ? "203.0.113.10" : "127.0.0.1";
		});
		const attempts = installConnectFence([probe.port]);
		await callFetchUrl(`https://files.example:${probe.port}/as-success`);
		expect(attempts.filter((a) => a.address === "127.0.0.1")).toEqual([]);
		expect(probe.tcp.n).toBe(0);
	});
});
