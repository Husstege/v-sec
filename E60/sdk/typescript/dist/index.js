import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, verify, diffieHellman, hkdfSync, createDecipheriv } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
const hex = (s) => Buffer.from(s, "hex");
const hash = (v) => createHash("sha256").update(v).digest("hex");
function check(b) { if (!b)
    throw Error("Inconsistent delivery"); }
function decrypt(key, info, nonce, ct, ad) {
    const k = Buffer.from(hkdfSync('sha256', key, Buffer.alloc(0), info, 32));
    const a = createDecipheriv("aes-256-gcm", k, nonce);
    a.setAAD(ad);
    a.setAuthTag(ct.subarray(-16));
    return Buffer.concat([a.update(ct.subarray(0, -16)), a.final()]);
}
export class VsecClient {
    cfg;
    port;
    pending = new Map();
    constructor(profile = process.env.VSEC_PROFILE, port = Number(process.env.VSEC_PORT || 8760)) {
        this.cfg = JSON.parse(readFileSync(profile, "utf8"));
        this.port = Number(port);
    }
    async call(path, payload) {
        const res = await fetch("http://127.0.0.1:" + this.port + "/v1/" + path, {
            redirect: "error", method: payload ? "POST" : "GET", headers: { authorization: "Bearer " + this.cfg.token, "content-type": "application/json" },
            body: payload ? JSON.stringify(payload) : undefined, signal: AbortSignal.timeout(310000)
        });
        if (!res.ok)
            throw Error("Local API: " + res.status);
        return await res.json();
    }
    health() { return this.call("health"); }
    async request(task) {
        const input = structuredClone(task);
        const r = await this.call("requests", input);
        if (["authorized", "pending_approval"].includes(r.status))
            this.pending.set(r.id, input);
        return r;
    }
    status(id) { return this.call("requests/" + id); }
    cancel(id) { return this.call("requests/" + id + "/cancel", {}); }
    async receipt(id) { return this.verify(await this.call("receipts/" + id)); }
    verify(proof) {
        const pk = createPublicKey({ key: hex("302a300506032b6570032100" + this.cfg.issuer), format: "der", type: "spki" });
        check(verify(null, Buffer.from("E60/v1/" + proof.body), pk, hex(proof.signature)));
        const t = JSON.parse(proof.body);
        for (const k of ["recipient", "store", "owner"])
            check(t[k] === this.cfg[k]);
        return t;
    }
    async receive(id) {
        const result = await this.call("requests/" + id + "/receive", {});
        if (result.status !== "delivered")
            return result;
        const t = this.verify(result.receipt), want = this.pending.get(id);
        check(t.id === id && result.id === id && t.status === result.status && hash(result.envelope) === t.delivery);
        check(want.task === t.task && want.record === t.record && isDeepStrictEqual(t.fields, want.fields));
        this.pending.delete(id);
        const sk = createPrivateKey({ key: hex("302e020100300506032b656e04220420" + this.cfg.private), format: "der", type: "pkcs8" });
        check(hash(createPublicKey(sk).export({ format: "der", type: "spki" })) === t.recipient);
        const reply = JSON.parse(result.envelope), data = {};
        for (const f of want.fields) {
            const combined = Buffer.alloc(32);
            for (const role of ["A", "B"]) {
                const w = reply.parts[role][f], ad = hex(w.ad);
                check(isDeepStrictEqual(JSON.parse(ad.toString()), [role, reply.task, f]));
                const pub = createPublicKey({ key: hex("302a300506032b656e032100" + w.eph), format: "der", type: "spki" });
                const shared = diffieHellman({ privateKey: sk, publicKey: pub });
                const piece = decrypt(shared, "vsec-release", hex(w.nonce), hex(w.ct), ad);
                check(piece.length === 32);
                for (let i = 0; i < 32; i++)
                    combined[i] ^= piece[i];
            }
            const name = "vsec-e55-finance-sales-v1.1/" + t.store + "/" + f + "/" + Number(t.record).toString().padStart(4, "0");
            const b = hex(reply.blocks[f]), raw = decrypt(combined, name, b.subarray(0, 12), b.subarray(12), Buffer.from(name));
            const n = raw.readUInt16LE();
            check(n > 0 && n <= raw.length - 2 && !raw.subarray(n + 2).some(Boolean));
            data[f] = raw.subarray(2, n + 2).toString();
        }
        return { ...result, data };
    }
    async waitAndReceive(r, seconds = 300) {
        const end = Date.now() + 1000 * seconds;
        while (r.status === "pending_approval") {
            if (Date.now() > end)
                throw Error("Timeout");
            await new Promise(resolve => setTimeout(resolve, 250));
            r = await this.status(r.id);
        }
        return r.status === "authorized" ? this.receive(r.id) : r;
    }
}
