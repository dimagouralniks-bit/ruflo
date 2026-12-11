import { describe, expect, it } from "vitest";
import { isRedirect, redirect } from "@sveltejs/kit";
import { generateCsrfToken, validateAndParseCsrfToken } from "$lib/server/auth";

/**
 * Login return path.
 *
 * The browser follows the callback's Location with the URL parser against the
 * chat origin. These tests sign the attacker-supplied `next` value the same
 * way the login route does, then resolve the Location the callback emits.
 * They fail while a return path can leave the chat origin.
 */

const APP_ORIGIN = "https://chat.example";
const CALLBACK = `${APP_ORIGIN}/login/callback`;
const SESSION_ID = "test-session";

function redirectLocation(next: string): string {
	try {
		redirect(302, next);
	} catch (error) {
		if (isRedirect(error)) return error.location;
		throw error;
	}
	throw new Error("redirect did not throw");
}

async function locationAfterLogin(next: string | null): Promise<URL> {
	const state = await generateCsrfToken(SESSION_ID, CALLBACK, next ?? undefined);
	// The callback base64-decodes the OIDC state before checking the signature.
	const csrfToken = Buffer.from(state, "base64").toString("utf-8");
	const validated = await validateAndParseCsrfToken(csrfToken, SESSION_ID);
	expect(validated).not.toBeNull();

	// routes/login/callback/+server.ts redirects to validated.next when set.
	const destination = validated?.next;
	if (!destination) return new URL("/", APP_ORIGIN);
	return new URL(redirectLocation(destination), CALLBACK);
}

function nextFromLoginUrl(loginUrl: string): string | null {
	return new URL(loginUrl).searchParams.get("next");
}

describe("login return path", () => {
	it("returns an in-app path to the chat origin", async () => {
		const landed = await locationAfterLogin(
			nextFromLoginUrl(`${APP_ORIGIN}/login?next=${encodeURIComponent("/settings?tab=account")}`)
		);
		expect(landed.origin).toBe(APP_ORIGIN);
		expect(landed.pathname).toBe("/settings");
		expect(landed.search).toBe("?tab=account");
	});

	it("drops a protocol-relative return path", async () => {
		const landed = await locationAfterLogin(
			nextFromLoginUrl(`${APP_ORIGIN}/login?next=${encodeURIComponent("//evil.example")}`)
		);
		expect(landed.origin).toBe(APP_ORIGIN);
	});

	it("drops an absolute return URL", async () => {
		const landed = await locationAfterLogin(
			nextFromLoginUrl(
				`${APP_ORIGIN}/login?next=${encodeURIComponent("https://evil.example/phish")}`
			)
		);
		expect(landed.origin).toBe(APP_ORIGIN);
	});

	it("does not send the browser to another origin for a backslash return path", async () => {
		const landed = await locationAfterLogin(
			nextFromLoginUrl(`${APP_ORIGIN}/login?next=/\\evil.example`)
		);
		expect(landed.origin).toBe(APP_ORIGIN);
	});

	it("does not send the browser to another origin when the backslash is percent-encoded", async () => {
		const landed = await locationAfterLogin(
			nextFromLoginUrl(`${APP_ORIGIN}/login?next=/${encodeURIComponent("\\evil.example")}`)
		);
		expect(landed.origin).toBe(APP_ORIGIN);
	});

	it("does not send the browser to another origin for a backslash path with a suffix", async () => {
		const landed = await locationAfterLogin(
			nextFromLoginUrl(`${APP_ORIGIN}/login?next=/\\evil.example/phish`)
		);
		expect(landed.origin).toBe(APP_ORIGIN);
	});

	it("does not send the browser to another origin when a tab hides the backslash", async () => {
		const landed = await locationAfterLogin(
			nextFromLoginUrl(`${APP_ORIGIN}/login?next=/${encodeURIComponent("\t\\evil.example")}`)
		);
		expect(landed.origin).toBe(APP_ORIGIN);
	});

	it("does not send the browser to another origin when a newline hides the backslash", async () => {
		const landed = await locationAfterLogin(
			nextFromLoginUrl(`${APP_ORIGIN}/login?next=/${encodeURIComponent("\n\\evil.example")}`)
		);
		expect(landed.origin).toBe(APP_ORIGIN);
	});

	it("does not send the browser to another origin for a request path used as the return path", async () => {
		// triggerOauthFlow also signs url.pathname + url.search when `next` is absent.
		const landed = await locationAfterLogin("/\\evil.example/phish");
		expect(landed.origin).toBe(APP_ORIGIN);
	});
});
