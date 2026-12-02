type OriginResolution =
	| { ok: true; origin: URL }
	| { ok: false; reason: string };

function resolveOrigin(raw: string | undefined, requestUrl: URL): OriginResolution {
	if (!raw) return { ok: false, reason: "API origin is not configured" };
	let origin: URL;
	try {
		origin = new URL(raw);
	} catch {
		return { ok: false, reason: "API origin is invalid" };
	}
	if (origin.protocol !== "https:" && origin.protocol !== "http:") {
		return { ok: false, reason: "API origin must use http or https" };
	}
	if (origin.host === requestUrl.host) {
		return { ok: false, reason: "API origin cannot target the gateway host" };
	}
	return { ok: true, origin };
}

export default {
	fetch(request: Request, env: GatewayEnv): Promise<Response> {
		const url = new URL(request.url);
		const resolved = resolveOrigin(env.API_ORIGIN, url);
		if (!resolved.ok) {
			return Promise.resolve(
				new Response(resolved.reason, {
					status: 503,
					headers: { "cache-control": "no-store" },
				}),
			);
		}
		url.protocol = resolved.origin.protocol;
		url.host = resolved.origin.host;
		const forwarded = new Request(url, request);
		forwarded.headers.set("Host", resolved.origin.host);
		return fetch(forwarded, { redirect: "manual" });
	},
};
