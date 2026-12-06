#!/bin/sh
# java -Djdk.tls.client.protocols=TLSv1.2 in a comment does not count
exec java -Djdk.tls.client.protocols=TLSv1.2 -jar app.jar # pq-expect: cfg.jdk-protocols=high
