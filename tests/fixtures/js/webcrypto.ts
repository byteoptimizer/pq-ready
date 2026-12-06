const subtle = globalThis.crypto.subtle;

export async function keys(): Promise<void> {
  const a = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]); // pq-expect: js.webcrypto=high
  const b = await subtle.generateKey("Ed25519", true, ["sign", "verify"]); // pq-expect: js.webcrypto=medium
  const c = await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 3072, publicExponent: e, hash: "SHA-256" }, true, ["encrypt"]); // pq-expect: any.jose-kt=high
  const d = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const m = await subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits"]); // pq-expect: any.pq-present=info
}
