/**
 * Default configuration leaves OpenID unset, so login is off. An anonymous
 * GET /api/fetch-url is handed to the route.
 */
import { describe, expect, it, vi } from "vitest";

vi.mock("$lib/server/config", async () => {
	const actual = await vi.importActual<typeof import("$lib/server/config")>("$lib/server/config");
	actual.config.checkForUpdates = async () => {};
	return actual;
});

import { handleRequest } from "./handle";
import { loginEnabled } from "$lib/server/auth";

function requestEvent(pathname: string) {
	const url = new URL(`http://chat.local${pathname}`);
	let resolved = false;
	return {
		resolved: () => resolved,
		input: {
			event: {
				request: new Request(url, {
					method: "GET",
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
				getClientAddress: () => "198.51.100.21",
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

describe("anonymous GET /api/fetch-url when OpenID is unset", () => {
	it("does not hand an anonymous GET to the route", async () => {
		expect(loginEnabled).toBe(false);
		const { input, resolved } = requestEvent("/api/fetch-url?url=https://10.255.255.1/latest");
		const response = await handleRequest(input as Parameters<typeof handleRequest>[0]);
		expect(response.status).toBe(401);
		expect(resolved()).toBe(false);
	});
});
