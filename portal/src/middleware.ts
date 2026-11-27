import { NextResponse, type NextRequest } from "next/server";
import { withClientIpHeaders } from "./clientIpHeaders";

/**
 * The portal this app is. One portal per deployment; this constant is what
 * decides which cookie pair the backend will read.
 */
const PORTAL = process.env.NEXT_PUBLIC_PORTAL ?? "admin";

/**
 * Pin `x-portal` on every relayed API call, and attach the signed address.
 *
 * Pinning it server-side — rather than letting the client send it — does two
 * things. A relayed call that carries no header of its own (an `<img src=
 * "/api/...">`, a form post) still picks the right session cookie. And a
 * client cannot name a portal other than this one, so it cannot ask the
 * backend to read a different portal's cookie out of the jar.
 */
export async function middleware(request: NextRequest) {
    if (request.nextUrl.pathname.startsWith("/api/")) {
        const headers = await withClientIpHeaders(request.headers);
        headers.set("x-portal", PORTAL);
        return NextResponse.next({ request: { headers } });
    }
    return NextResponse.next();
}

export const config = {
    matcher: ["/api/:path*"],
};
