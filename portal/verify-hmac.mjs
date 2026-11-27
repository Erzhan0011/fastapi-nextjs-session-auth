#!/usr/bin/env node
/**
 * The portal signs with WebCrypto, the backend verifies with Python's hmac.
 * Nothing in either language's type system says those agree, and a mismatch
 * fails open: the backend quietly ignores the header and every user shares one
 * rate-limit bucket again. So it is checked.
 *
 *   node verify-hmac.mjs
 */
import { execFileSync } from "node:child_process";

const SECRET = "shared-portal-secret";
const CASES = [
    ["203.0.113.7", 1764200000],
    ["2001:db8::1", 1764200001],
    ["127.0.0.1", 0],
];

async function signClientIp(secret, ip, timestamp) {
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

const python = process.env.PYTHON ?? "python3";
let failures = 0;

for (const [ip, ts] of CASES) {
    const ours = await signClientIp(SECRET, ip, ts);
    const theirs = execFileSync(
        python,
        [
            "-c",
            [
                "import sys, hashlib, hmac",
                "secret, ip, ts = sys.argv[1], sys.argv[2], int(sys.argv[3])",
                'mac = hmac.new(secret.encode(), f"{ts}.{ip}".encode(), hashlib.sha256)',
                'print(f"t={ts},v1={mac.hexdigest()}", end="")',
            ].join("\n"),
            SECRET,
            ip,
            String(ts),
        ],
        { encoding: "utf8" },
    );
    const ok = ours === theirs;
    if (!ok) failures++;
    console.log(`${ok ? "ok  " : "FAIL"}  ${ip} @ ${ts}`);
    if (!ok) {
        console.log(`        node:   ${ours}`);
        console.log(`        python: ${theirs}`);
    }
}

console.log(failures === 0 ? "\nnode and python agree" : `\n${failures} mismatch(es)`);
process.exit(failures === 0 ? 0 : 1);
