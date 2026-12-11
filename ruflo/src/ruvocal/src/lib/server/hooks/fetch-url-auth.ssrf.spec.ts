/**
 * The attachment fetcher is a GET. These tests pin the hook that runs in
 * front of it: with OpenID unset, and with login enabled but automatic login
 * off, an anonymous GET /api/fetch-url is handed to the route.
 */
import { isRedirect } from "@sveltejs/kit";
import { describe, expect, it, vi } from "vitest";

vi.mock("$lib/server/config", async () => {
	const actual = await vi.importActual<typeof import("$lib/server/config")>("$lib/server/config");
	actual.config.checkForUpdates = async () => {};
	return actual;
});

vi.mock("$lib/server/auth", async () => {
	const actual = await vi.importActual<typeof import("$lib/server/auth")>("$lib/server/auth");
	return { ...actual, loginEnabled: true };
});

import { handleRequest } from "./handle";
import { loginEnabled } from "$lib/server/auth";

function requestEvent(method: string, pathname: string) {
	const url = new URL(`http://chat.local${pathname}`);
	let resolved = false;
	return {
		resolved: () => resolved,
		input: {
			event: {
				request: new Request(url, {
					method,
					headers: { accept: "text/plain" },
				}),
				url,
				params: {},
				cookies: {
					get: () => undefined,
					getAll: () => [],
					set: () => {},
					delete: () => {},
					serialize: () => "",
				},
				locals: {},
				route: { id: pathname },
				getClientAddress: () => "198.51.100.20",
				fetch: globalThis.fetch,
				setHeaders: () => {},
				isDataRequest: false,
				isSubRequest: false,
				platform: undefined,
			},
			resolve: async () => {
				resolved = true;
				return new Response("route-reached", { status: 200 });
			},
		},
	};
}

describe("anonymous GET /api/fetch-url when login is enabled and automatic login is off", () => {
	it("does not hand an anonymous GET to the route", async () => {
		expect(loginEnabled).toBe(true);
		const { input, resolved } = requestEvent("GET", "/api/fetch-url?url=https://10.255.255.1/");
		const response = await handleRequest(input as Parameters<typeof handleRequest>[0]);
		expect(response.status).toBe(401);
		expect(resolved()).toBe(false);
	});

	it("still rejects an anonymous state-changing request", async () => {
		const { input, resolved } = requestEvent("POST", "/api/fetch-url");
		const response = await handleRequest(input as Parameters<typeof handleRequest>[0]);
		expect(response.status).toBe(401);
		expect(resolved()).toBe(false);
	});

	it("refuses the anonymous GET instead of redirecting into OAuth", async () => {
		const { input, resolved } = requestEvent("GET", "/api/fetch-url?url=http://privname/secret");
		try {
			const response = await handleRequest(input as Parameters<typeof handleRequest>[0]);
			expect(isRedirect(response)).toBe(false);
			expect(response.status).toBe(401);
			expect(resolved()).toBe(false);
		} catch (err) {
			expect(isRedirect(err)).toBe(false);
			throw err;
		}
	});
});
