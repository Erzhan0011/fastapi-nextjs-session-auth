/**
 * Tell the API who the browser really is, in a way only this portal can.
 *
 * Browser calls reach the API through `/api` on this portal's own origin, so
 * the cookie stays first-party. The cost is that the API sees *this server's*
 * egress address at the end of X-Forwarded-For — one address for every user.
 * Keyed on that, a login rate limit is shared by the whole organisation.
 *
 * So the proxy forwards the real address in `X-Client-IP`, with an HMAC over
 * it keyed by PORTAL_PROXY_SECRET, which the backend shares. Without a valid,
 * fresh signature the backend ignores the header, so a browser setting it
 * gains nothing — and it is stripped here anyway, so a client's copy is never
 * relayed.
 *
 * Server-only: the secret is a runtime env var with no NEXT_PUBLIC_ prefix, so
 * it never reaches a bundle. Must stay byte-compatible with `sign_client_ip`
 * in backend/app/client_ip.py — `verify-hmac.mjs` checks that it is.
 */

export const CLIENT_IP_HEADER = "x-client-ip";
export const CLIENT_IP_SIGNATURE_HEADER = "x-client-ip-signature";
export const EDGE_AUTH_HEADER = "x-edge-auth";
export const EDGE_CLIENT_IP_HEADER = "x-edge-client-ip";

/** Equal-length byte comparison with no early exit (never `===` on a secret). */
export function constantTimeEqual(a: string, b: string): boolean {
    const encoder = new TextEncoder();
    const x = encoder.encode(a);
    const y = encoder.encode(b);
    let diff = x.length ^ y.length;
    const len = Math.max(x.length, y.length);
    for (let i = 0; i < len; i++) {
        diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
    }
    return diff === 0;
}

const IPV4 =
    /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function isIp(value: string): boolean {
    if (IPV4.test(value)) return true;
    // IPv6: let the URL parser validate it rather than hand-rolling the grammar.
    if (!/^[0-9a-fA-F:.]+$/.test(value) || !value.includes(":")) return false;
    try {
        new URL(`http://[${value}]/`);
        return true;
    } catch {
        return false;
    }
}

/** The client's address as the edge reported it, or null. */
export function edgeClientIp(incoming: Headers, secret: string | undefined): string | null {
    if (!secret) return null;
    const provided = incoming.get(EDGE_AUTH_HEADER);
    if (!provided || !constantTimeEqual(provided, secret)) return null;
    const claimed = incoming.get(EDGE_CLIENT_IP_HEADER)?.trim();
    return claimed && isIp(claimed) ? claimed : null;
}

/**
 * The browser's address as your own front end recorded it.
 *
 * Each proxy appends the address it received from, so the entry `trustedHops`
 * from the right is the last one you control. Anything further left is
 * caller-supplied — which is why `xff.split(",")[0]` is a spoofable identity.
 */
export function clientIpFromForwardedFor(
    forwardedFor: string | null,
    trustedHops: number,
): string | null {
    if (!forwardedFor || !(trustedHops > 0)) return null;
    const hops = forwardedFor
        .split(",")
        .map((h) => h.trim())
        .filter(Boolean);
    if (hops.length === 0) return null;
    const hop = hops[Math.max(0, hops.length - trustedHops)];
    return hop && isIp(hop) ? hop : null;
}

/** `t=<unix seconds>,v1=<hex HMAC-SHA256 over "<t>.<ip>">`. */
export async function signClientIp(
    secret: string,
    ip: string,
    timestamp: number,
): Promise<string> {
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(`${timestamp}.${ip}`));
    const hex = Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, "0")).join("");
    return `t=${timestamp},v1=${hex}`;
}

/**
 * The headers to relay: the incoming ones, minus anything a client could have
 * forged, plus a signed address when this deployment is configured for it.
 */
export async function withClientIpHeaders(
    incoming: Headers,
    env: Record<string, string | undefined> = process.env,
    now: number = Date.now(),
): Promise<Headers> {
    const headers = new Headers(incoming);
    // The address is computed from `incoming`; the deletions below apply to the
    // copy only. The relayed call may go back out through the edge, so edge
    // headers from the first leg must not ride along into the second.
    headers.delete(CLIENT_IP_HEADER);
    headers.delete(CLIENT_IP_SIGNATURE_HEADER);
    headers.delete(EDGE_AUTH_HEADER);
    headers.delete("true-client-ip");

    const secret = env.PORTAL_PROXY_SECRET?.trim();
    const ip =
        edgeClientIp(incoming, env.EDGE_AUTH_SECRET?.trim()) ??
        clientIpFromForwardedFor(
            incoming.get("x-forwarded-for"),
            Number.parseInt(env.TRUSTED_PROXY_HOPS ?? "0", 10),
        );
    if (!secret || !ip) return headers;

    headers.set(CLIENT_IP_HEADER, ip);
    headers.set(CLIENT_IP_SIGNATURE_HEADER, await signClientIp(secret, ip, Math.floor(now / 1000)));
    return headers;
}
