import ssl

client = ssl.create_default_context()
client.maximum_version = ssl.TLSVersion.TLSv1_2  # pq-expect: py.tls-max12=high
client.minimum_version = ssl.TLSVersion.TLSv1_2

server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.set_ecdh_curve("prime256v1")  # pq-expect: py.tls-groups-pin=high
server.set_groups("X25519MLKEM768:X25519")  # pq-expect: any.pq-present=info
