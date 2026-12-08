"""Lab / test stub: middleware in its exposed state. Tomcat AJP without a secret (8009, Tomcat 9.0.30), WebLogic T3 +
console (7001, 12.2.1.3), Java RMI registry with jmxrmi (1099), RabbitMQ AMQP (5672) and management (15672), ActiveMQ
OpenWire 5.15.9 (61616) and console (8161), anonymous Mosquitto (1883), Kafka without SASL (9092), ZooKeeper (2181),
NATS without auth (4222), Spring Boot Actuator + Jolokia (8080), Solr (8983), YARN (8088), GlassFish 4.1 (4848), JBoss 5
(9080) and Flink (8081). Canned answers only."""
import json
import socket
import struct
import threading


def recv_exact(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x:
            raise ConnectionError
        b += x
    return b


# -- HTTP --------------------------------------------------------------------------------
def http(routes, server="", headers=None, first=b""):
    def h(c, data=first):
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                return
            data += chunk
        method, target = data.split(b"\r\n", 1)[0].decode().split()[:2]
        res = routes.get("%s %s" % (method, target)) or routes.get(target) or routes.get(target.split("?")[0]) or (404, "<html>404 Not Found</html>", {})
        status, body, hdrs = res
        if not isinstance(body, (str, bytes)):
            body = json.dumps(body)
            hdrs = dict(hdrs, **{"Content-Type": "application/json"})
        body = body.encode("latin-1") if isinstance(body, str) else body
        head = "HTTP/1.1 %d X\r\nContent-Length: %d\r\nConnection: close\r\n" % (status, len(body))
        if server:
            head += "Server: %s\r\n" % server
        for k, v in dict(headers or {}, **hdrs).items():
            head += "%s: %s\r\n" % (k, v)
        c.sendall(head.encode() + b"\r\n" + (b"" if method == "HEAD" else body))
    return h


ACTUATOR = {"/actuator": (200, {"_links": {n: {"href": "http://x/actuator/" + n} for n in
                                          ("self", "health", "health-path", "info", "env", "heapdump", "jolokia", "shutdown", "mappings")}}, {}),
            "/actuator/env": (200, {"activeProfiles": ["prod"], "propertySources": [{"name": "application.yml", "properties": {
                "spring.datasource.password": {"value": "******"}}}]}, {}),
            "HEAD /actuator/heapdump": (200, "", {"Content-Type": "application/octet-stream"}),
            "/actuator/jolokia": (200, {"value": {"agent": "1.6.2"}}, {}),
            "/actuator/mappings": (200, {"contexts": {}}, {}),
            "/jolokia/version": (200, {"request": {"type": "version"}, "value": {"agent": "1.6.2", "protocol": "7.2",
                                                                              "info": {"product": "tomcat", "version": "9.0.30"}}, "status": 200}, {})}
SOLR = {"/solr/admin/info/system": (200, {"lucene": {"solr-spec-version": "8.2.0", "lucene-spec-version": "8.2.0"}, "mode": "std"}, {}),
        "/solr/admin/cores": (200, {"status": {"customers": {}, "tickets": {}}}, {})}
YARN = {"/ws/v1/cluster/info": (200, {"clusterInfo": {"state": "STARTED", "hadoopVersion": "2.7.3", "resourceManagerVersion": "2.7.3"}}, {})}
RABBIT = {"/api/overview": (401, {"error": "not_authorized", "reason": "Not_Authorized"}, {"WWW-Authenticate": 'Basic realm="RabbitMQ Management"'}),
          "/": (200, "<html><title>RabbitMQ Management</title></html>", {})}
AMQ_CONSOLE = {"/admin/": (401, "", {"WWW-Authenticate": 'basic realm="ActiveMQRealm"'})}
GLASSFISH = {"/common/index.jsf": (200, "<html><title>Login</title>GlassFish Server Administration Console</html>", {})}
JBOSS = {"/jmx-console/": (200, "<html><title>JBoss JMX Management Console</title><h1>JMX Agent View</h1></html>", {}),
         "/invoker/JMXInvokerServlet": (200, b"\xac\xed\x00\x05sr\x00$org.jboss.invocation.MarshalledValue", {"Content-Type": "application/x-java-serialized-object; class=org.jboss.invocation.MarshalledValue"}),
         "/web-console/": (401, "", {"WWW-Authenticate": 'Basic realm="Web Console"'})}
FLINK = {"/config": (200, {"refresh-interval": 3000, "flink-version": "1.11.2", "features": {"web-submit": True}}, {})}
SPARK_MASTER = {"/json/": (200, {"url": "spark://spark01:7077", "workers": [{"id": "w1"}], "status": "ALIVE"}, {})}
SPARK_REST = {"/v1/submissions/status/middlewareexposure": (400, {"action": "ErrorResponse", "serverSparkVersion": "2.4.5",
                                                                  "message": "Unknown submission"}, {})}
WEBLOGIC = {"/console/login/LoginForm.jsp": (200, "<html><title>Oracle WebLogic Server Administration Console</title>"
                                                  "WebLogic Server Version: 12.2.1.3.0</html>", {}),
            "/wls-wsat/CoordinatorPortType": (200, "<html>Web Services: CoordinatorPortType</html>", {})}


# -- binary protocols --------------------------------------------------------------------
def ajp(version="9.0.30", secret=False):
    def pkt(data):
        return b"AB" + struct.pack(">H", len(data)) + data

    def h(c):
        hdr = recv_exact(c, 4)
        data = recv_exact(c, struct.unpack(">H", hdr[2:])[0])
        if data == b"\x0a":
            c.sendall(b"AB\x00\x01\x09")
            return
        if secret:
            return  # Tomcat 9.0.31+: requests without the secret are dropped
        body = ("<html><h3>Apache Tomcat/%s</h3></html>" % version).encode()
        c.sendall(pkt(b"\x04" + struct.pack(">H", 404) + struct.pack(">H", 9) + b"Not Found\x00" + struct.pack(">H", 0)))
        c.sendall(pkt(b"\x03" + struct.pack(">H", len(body)) + body + b"\x00"))
        c.sendall(pkt(b"\x05\x01"))
    return h


def weblogic(c):
    first = c.recv(4096)
    if first.startswith(b"t3 "):
        c.sendall(b"HELO:12.2.1.3.0.false\nAS:2048\nHL:19\nMS:10000000\n\n")
        c.recv(16)
        return
    http(WEBLOGIC, server="WebLogic", first=first)(c)


def rmi(names=("jmxrmi", "FileService")):
    def h(c):
        if recv_exact(c, 7) != b"JRMI\x00\x02\x4b":
            return
        host = b"10.77.0.20"
        c.sendall(b"\x4e" + struct.pack(">H", len(host)) + host + struct.pack(">i", 51234))
        ln = struct.unpack(">H", recv_exact(c, 2))[0]
        recv_exact(c, ln + 4)
        call = c.recv(4096)
        if call[:1] != b"\x50":
            return
        arr = b"\x75\x72\x00\x13[Ljava.lang.String;\xad\xd2V\xe7\xe9\x1d{G\x02\x00\x00\x78\x70" + struct.pack(">i", len(names))
        for n in names:
            arr += b"\x74" + struct.pack(">H", len(n)) + n.encode()
        c.sendall(b"\x51\xac\xed\x00\x05\x77\x0f\x01" + b"\x00" * 14 + arr)
    return h


def amqp(mechanisms=b"PLAIN AMQPLAIN", product=b"RabbitMQ", version=b"3.8.9"):
    def h(c):
        if recv_exact(c, 8) != b"AMQP\x00\x00\x09\x01":
            return

        def field(k, v):
            return bytes([len(k)]) + k + b"S" + struct.pack(">I", len(v)) + v
        table = field(b"product", product) + field(b"version", version) + field(b"platform", b"Erlang/OTP 23.1")
        payload = b"\x00\x0a\x00\x0a\x00\x09" + struct.pack(">I", len(table)) + table + struct.pack(">I", len(mechanisms)) + \
            mechanisms + struct.pack(">I", 5) + b"en_US"
        c.sendall(b"\x01\x00\x00" + struct.pack(">I", len(payload)) + payload + b"\xce")
        c.recv(64)
    return h


def openwire(version=b"5.15.9"):
    def h(c):
        props = b"\x00\x00\x00\x02" + struct.pack(">H", 15) + b"ProviderVersion" + b"\x09" + struct.pack(">H", len(version)) + version \
            + struct.pack(">H", 12) + b"ProviderName" + b"\x09" + struct.pack(">H", 8) + b"ActiveMQ"
        body = b"\x01ActiveMQ" + struct.pack(">i", 12) + b"\x01" + struct.pack(">i", len(props)) + props
        c.sendall(struct.pack(">i", len(body)) + body)
        c.recv(64)
    return h


def mqtt(rc=0, version=b"mosquitto version 1.6.9"):
    def h(c):
        first = recv_exact(c, 2)
        recv_exact(c, first[1])
        c.sendall(b"\x20\x02\x00" + bytes([rc]))
        if rc:
            return
        sub = c.recv(256)
        if sub[:1] == b"\x82":
            c.sendall(b"\x90\x03\x00\x01\x00")
            topic = b"$SYS/broker/version"
            body = struct.pack(">H", len(topic)) + topic + version
            c.sendall(b"\x30" + bytes([len(body)]) + body)
        c.recv(16)
    return h


def kafka(sasl=False):
    def s16(x):
        return struct.pack(">h", len(x)) + x

    def h(c):
        while True:
            n = struct.unpack(">i", recv_exact(c, 4))[0]
            req = recv_exact(c, n)
            api, ver, corr = struct.unpack(">hhi", req[:8])
            if api == 18:
                body = struct.pack(">ih", corr, 0) + struct.pack(">i", 1) + struct.pack(">hhh", 3, 0, 9)
            elif api == 3:
                if sasl:
                    return  # SASL listener: the broker drops the unauthenticated request
                brokers = struct.pack(">i", 1) + struct.pack(">i", 1) + s16(b"kafka01.corp.local") + struct.pack(">i", 9092)
                part = struct.pack(">hii", 0, 0, 1) + struct.pack(">ii", 1, 1) + struct.pack(">ii", 1, 1)
                topics = struct.pack(">i", 3) + struct.pack(">h", 0) + s16(b"payments") + struct.pack(">i", 1) + part \
                    + struct.pack(">h", 0) + s16(b"audit-log") + struct.pack(">i", 0) \
                    + struct.pack(">h", 0) + s16(b"__consumer_offsets") + struct.pack(">i", 0)
                body = struct.pack(">i", corr) + brokers + topics
            else:
                return
            c.sendall(struct.pack(">i", len(body)) + body)
    return h


def zookeeper(children=("zookeeper", "kafka", "hbase"), fourlw=True):
    def h(c):
        first = recv_exact(c, 4)
        if first == b"srvr":
            c.sendall(b"Zookeeper version: 3.4.14-4c25d480e66aadd371de8bd2fd8da255ac140bcf, built on 03/06/2019 16:18 GMT\n"
                      b"Latency min/avg/max: 0/0/0\nMode: standalone\n" if fourlw else b"srvr is not executed because it is not in the whitelist.\n")
            return
        n = struct.unpack(">i", first)[0]
        recv_exact(c, n)
        resp = struct.pack(">iiqi", 0, 30000, 0x1234, 16) + b"\x00" * 16
        c.sendall(struct.pack(">i", len(resp)) + resp)
        n = struct.unpack(">i", recv_exact(c, 4))[0]
        req = recv_exact(c, n)
        xid = struct.unpack(">i", req[:4])[0]
        body = struct.pack(">iqi", xid, 5, 0) + struct.pack(">i", len(children))
        for ch in children:
            body += struct.pack(">i", len(ch)) + ch.encode()
        c.sendall(struct.pack(">i", len(body)) + body)
        c.recv(64)
    return h


def nats(auth=False):
    def h(c):
        info = {"server_id": "NBX2EXAMPLEID", "server_name": "nats-01", "version": "2.1.9", "go": "go1.14", "auth_required": auth,
                "max_payload": 1048576}
        c.sendall(b"INFO " + json.dumps(info).encode() + b"\r\n")
        c.recv(64)
    return h


def serve(port, handler, bind="0.0.0.0"):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.settimeout(5)

            def run(c=c):
                try:
                    handler(c)
                except (OSError, ValueError, ConnectionError, struct.error):
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


if __name__ == "__main__":
    serve(8009, ajp())
    serve(7001, weblogic)
    serve(1099, rmi())
    serve(5672, amqp())
    serve(15672, http(RABBIT, server="Cowboy"))
    serve(61616, openwire())
    serve(8161, http(AMQ_CONSOLE, server="Jetty(9.4.22)"))
    serve(1883, mqtt())
    serve(9092, kafka())
    serve(2181, zookeeper())
    serve(4222, nats())
    serve(8080, http(ACTUATOR))
    serve(8983, http(SOLR))
    serve(8088, http(YARN))
    serve(4848, http(GLASSFISH, server="GlassFish Server Open Source Edition  4.1"))
    serve(9080, http(JBOSS, headers={"X-Powered-By": "Servlet 2.5; JBoss-5.0/JBossWeb-2.1"}))
    serve(8081, http(FLINK))
    serve(6066, http(SPARK_REST))
    threading.Event().wait()
