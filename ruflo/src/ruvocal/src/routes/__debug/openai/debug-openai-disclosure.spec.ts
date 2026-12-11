/**
 * Spec for the unauthenticated model debug route.
 *
 * These tests fail while GET /__debug/openai returns the configured model base
 * URL or an upstream /models sample to a caller who is not an admin, or contacts
 * that host before refusing. They pass when the route is gone from the SvelteKit
 * manifest, or when the same admin gate used by the versioned debug routes
 * refuses first and the upstream body is not returned.
 *
 * Run from ruflo/src/ruvocal:
 *   npx vitest run --project server src/routes/__debug/openai/debug-openai-disclosure.spec.ts
 */
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { beforeAll, afterEach, describe, expect, it, vi } from "vitest";
import type { Handle, RequestEvent } from "@sveltejs/kit";
import { ObjectId } from "mongodb";

const INTERNAL_BASE = "http://models.internal.example/v1";
const MODEL_MARKER = "internal-only-model-marker";
const ROUTE_PATH = "/__debug/openai";
const RUVOCAL_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../..");
const KIT_ROOT = path.join(RUVOCAL_ROOT, "node_modules/@sveltejs/kit");

const SESSION_COOKIE = "test-session-cookie";
const NON_ADMIN_HF_ID = "non-admin-disclosure-user";

process.env.RVF_DB_PATH = "/tmp/ruvocal-disclosure-spec-db";

type ManifestRoute = {
	id: string;
	endpoint: { file: string } | null;
	pattern: RegExp;
	params: unknown[];
};

type ManifestData = {
	routes: ManifestRoute[];
	matchers: Record<string, string>;
};

type LoadedApp = {
	handle: Handle;
	loginEnabled: boolean;
	cookieName: string;
	baseUrl: string;
	ready: Promise<unknown>;
	collections: {
		users: { insertOne: (doc: Record<string, unknown>) => Promise<unknown> };
		sessions: { insertOne: (doc: Record<string, unknown>) => Promise<unknown> };
	};
	sha256: (input: string) => Promise<string>;
	renderEndpoint: (
		event: RequestEvent,
		eventState: Record<string, unknown>,
		mod: Record<string, unknown>,
		state: Record<string, unknown>
	) => Promise<Response>;
};

let manifestRoute: ManifestRoute | null = null;
let upstream: { calls: string[]; mode: "ok" | "throw" } = { calls: [], mode: "ok" };

beforeAll(async () => {
	const { load_config } = await import(
		pathToFileURL(path.join(KIT_ROOT, "src/core/config/index.js")).href
	);
	const { default: createManifestData } = await import(
		pathToFileURL(path.join(KIT_ROOT, "src/core/sync/create_manifest_data/index.js")).href
	);
	const { find_route } = await import(
		pathToFileURL(path.join(KIT_ROOT, "src/utils/routing.js")).href
	);

	const config = await load_config({ cwd: RUVOCAL_ROOT });
	const manifest = (await createManifestData({ config, cwd: RUVOCAL_ROOT })) as ManifestData;
	const matched = find_route(ROUTE_PATH, manifest.routes, {}) as {
		route: ManifestRoute;
	} | null;
	if (
		matched?.route?.endpoint?.file &&
		matched.route.id === ROUTE_PATH &&
		matched.route.endpoint.file.replaceAll("\\", "/").endsWith("routes/__debug/openai/+server.ts")
	) {
		manifestRoute = matched.route;
	}
}, 120000);

afterEach(() => {
	restoreFetch();
});

function restoreFetch() {
	vi.unstubAllGlobals();
}

function installFetchGuard(mode: "ok" | "throw") {
	upstream = { calls: [], mode };
	const original = globalThis.fetch;
	vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = input instanceof Request ? input.url : String(input);
		if (url.startsWith(INTERNAL_BASE)) {
			upstream.calls.push(url);
			if (mode === "throw") {
				throw new Error(`connect ECONNREFUSED ${INTERNAL_BASE}`);
			}
			return new Response(
				JSON.stringify({
					data: [{ id: MODEL_MARKER, owned_by: "internal" }],
				}),
				{ status: 200, headers: { "content-type": "application/json" } }
			);
		}
		return original(input, init);
	});
}

async function loadApp(): Promise<LoadedApp> {
	vi.resetModules();
	const [{ handle }, auth, configMod, db, hashMod, endpointMod] = await Promise.all([
		import("../../../hooks.server"),
		import("$lib/server/auth"),
		import("$lib/server/config"),
		import("$lib/server/database"),
		import("$lib/utils/sha256"),
		import(
			pathToFileURL(path.join(KIT_ROOT, "src/runtime/server/endpoint.js")).href
		),
	]);
	await db.ready;
	await configMod.ready;
	// Config refresh is not part of this request's authorization decision. In test
	// mode it rejects because the config collection is not opened, and the hook
	// does not await that promise. Replace it so the rejection cannot mask the
	// assertions. The base URL still comes from the same config object the route reads.
	configMod.config.checkForUpdates = async () => {};
	return {
		handle,
		loginEnabled: auth.loginEnabled,
		cookieName: configMod.config.COOKIE_NAME,
		baseUrl: configMod.config.OPENAI_BASE_URL,
		ready: db.ready,
		collections: db.collections,
		sha256: hashMod.sha256,
		renderEndpoint: endpointMod.render_endpoint,
	};
}

function cookieJar(pairs: Record<string, string>) {
	const values = new Map(Object.entries(pairs));
	return {
		get(name: string) {
			return values.get(name);
		},
		set(name: string, value: string) {
			values.set(name, value);
		},
		delete(name: string) {
			values.delete(name);
		},
		getAll() {
			return [...values.entries()].map(([name, value]) => ({ name, value }));
		},
		serialize() {
			return "";
		},
	};
}

function buildEvent(method: string, cookieHeader: string, cookies: ReturnType<typeof cookieJar>): RequestEvent {
	const url = new URL(`http://chat.example${ROUTE_PATH}`);
	const headers = new Headers({ accept: "application/json" });
	if (cookieHeader) headers.set("cookie", cookieHeader);
	const request = new Request(url, { method, headers });
	return {
		cookies,
		fetch: globalThis.fetch,
		getClientAddress: () => "203.0.113.10",
		locals: {} as App.Locals,
		params: {},
		platform: undefined,
		request,
		route: { id: ROUTE_PATH },
		setHeaders: () => {},
		url,
		isDataRequest: false,
		isSubRequest: false,
	} as unknown as RequestEvent;
}

async function loadRouteModule(): Promise<Record<string, unknown> | null> {
	if (!manifestRoute) return null;
	try {
		return await import("./+server.ts");
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		if (
			message.includes("Cannot find module") ||
			message.includes("ENOENT") ||
			message.includes("Failed to load url") ||
			message.includes("Does the file exist")
		) {
			return null;
		}
		throw error;
	}
}

async function dispatch(
	app: LoadedApp,
	method: string,
	cookie: { header: string; jar: ReturnType<typeof cookieJar> }
): Promise<{ status: number; body: string; event: RequestEvent }> {
	const event = buildEvent(method, cookie.header, cookie.jar);
	const mod = await loadRouteModule();
	try {
		const response = await app.handle({
			event,
			resolve: async (resolved) => {
				if (!mod) return new Response("Not found", { status: 404 });
				return app.renderEndpoint(
					resolved,
					{ prerendering: null, is_in_remote_function: false },
					mod,
					{ prerendering: null, depth: 0, prerender_default: false }
				);
			},
		});
		return { status: response.status, body: await response.text(), event };
	} catch (error) {
		const status =
			error && typeof error === "object" && "status" in error && typeof error.status === "number"
				? error.status
				: 500;
		const body =
			error && typeof error === "object" && "body" in error
				? JSON.stringify(error.body)
				: error instanceof Error
					? error.message
					: String(error);
		return { status, body, event };
	}
}

function expectNoDisclosure(result: { status: number; body: string }) {
	expect(result.body, result.body).not.toContain("models.internal.example");
	expect(result.body, result.body).not.toContain(MODEL_MARKER);
	expect(result.body, result.body).not.toContain(INTERNAL_BASE);
	expect(upstream.calls, upstream.calls.join("\n")).toEqual([]);
	expect(result.status, result.body).not.toBe(200);
}

describe("GET /__debug/openai model debug disclosure", () => {
	it("does not reveal the configured base URL or upstream model list when login is disabled", async () => {
		const { env } = await import("$env/dynamic/private");
		env.OPENID_CLIENT_ID = "";
		env.OPENAI_BASE_URL = INTERNAL_BASE;
		env.COOKIE_NAME = "hf-chat";
		installFetchGuard("ok");
		const app = await loadApp();

		expect(app.loginEnabled).toBe(false);
		expect(app.baseUrl).toBe(INTERNAL_BASE);
		expect(app.cookieName).toBe("hf-chat");

		const result = await dispatch(app, "GET", { header: "", jar: cookieJar({}) });

		expect(result.event.locals.user).toBeUndefined();
		expect(result.event.locals.isAdmin).toBe(false);
		expectNoDisclosure(result);
	});

	it("does not reveal the base URL when the upstream model service refuses the connection", async () => {
		const { env } = await import("$env/dynamic/private");
		env.OPENID_CLIENT_ID = "";
		env.OPENAI_BASE_URL = INTERNAL_BASE;
		env.COOKIE_NAME = "hf-chat";
		installFetchGuard("throw");
		const app = await loadApp();

		expect(app.loginEnabled).toBe(false);
		const result = await dispatch(app, "GET", { header: "", jar: cookieJar({}) });
		expectNoDisclosure(result);
	});

	it("does not let a HEAD request fetch or return the upstream model list", async () => {
		const { env } = await import("$env/dynamic/private");
		env.OPENID_CLIENT_ID = "";
		env.OPENAI_BASE_URL = INTERNAL_BASE;
		env.COOKIE_NAME = "hf-chat";
		installFetchGuard("ok");
		const app = await loadApp();

		const result = await dispatch(app, "HEAD", { header: "", jar: cookieJar({}) });
		expectNoDisclosure(result);
	});

	it("does not reveal the base URL or upstream model list to a signed-in non-admin", async () => {
		const { env } = await import("$env/dynamic/private");
		env.OPENID_CLIENT_ID = "example-client";
		env.OPENID_PROVIDER_URL = "https://idp.example/realms/test";
		env.OPENAI_BASE_URL = INTERNAL_BASE;
		env.COOKIE_NAME = "hf-chat";
		env.ADMIN_CLI_LOGIN = "";
		installFetchGuard("ok");
		const app = await loadApp();

		expect(app.loginEnabled).toBe(true);
		expect(app.baseUrl).toBe(INTERNAL_BASE);

		const userId = new ObjectId();
		const sessionId = await app.sha256(SESSION_COOKIE);
		await app.collections.users.insertOne({
			_id: userId,
			username: "non-admin",
			name: "Non Admin",
			avatarUrl: "https://example.com/avatar.png",
			hfUserId: NON_ADMIN_HF_ID,
			isAdmin: false,
		});
		await app.collections.sessions.insertOne({
			_id: new ObjectId(),
			sessionId,
			userId,
			expiresAt: new Date(Date.now() + 60 * 60 * 1000),
		});

		const result = await dispatch(app, "GET", {
			header: `${app.cookieName}=${SESSION_COOKIE}`,
			jar: cookieJar({ [app.cookieName]: SESSION_COOKIE }),
		});

		expect(result.event.locals.user?.hfUserId).toBe(NON_ADMIN_HF_ID);
		expect(result.event.locals.isAdmin).toBe(false);
		expectNoDisclosure(result);
	});
});

