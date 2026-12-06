import jwt

token = jwt.encode(claims, private_key, algorithm="RS256")  # pq-expect: any.jose-sig=medium
hs = jwt.encode(claims, secret, algorithm="HS256")
