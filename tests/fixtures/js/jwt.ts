import jwt from "jsonwebtoken";

export const token = jwt.sign(payload, privateKey, { algorithm: "ES256" }); // pq-expect: any.jose-sig=medium
export const hmac = jwt.sign(payload, secret, { algorithm: "HS256" });
