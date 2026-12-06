import jwt

# A list of algorithm names in code that analyses tokens is not a use.
ASYMMETRIC = ("RS256", "RS384", "ES256")


def classify(alg):
    if alg in ("RS256", "PS256"):
        return "rsa"
    return "other"


def verify(token, header, key):
    if header.get("alg") != "RS256":  # pq-expect: any.jose-sig=medium
        raise ValueError("unexpected algorithm")
    return jwt.decode(token, key, algorithms=["RS256"])  # pq-expect: any.jose-sig=medium
