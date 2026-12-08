import argparse
import socket

import fake_middleware as fm

from middlewareexposure import _core as core
from middlewareexposure import cli


def args(**kw):
    a = argparse.Namespace(timeout=3.0, connect_timeout=2.0, only=None, http_only=False, mq_channel="SYSTEM.DEF.SVRCONN")
    a.__dict__.update(kw)
    return a


def serve(handler):
    s = fm.serve(0, handler, "127.0.0.1")
    return s, s.getsockname()[1]


def tcp(handler, probe):
    s, port = serve(handler)
    try:
        o = probe("127.0.0.1", port, args())
        return o.out() if o else None
    finally:
        s.close()


def web(routes, probe=None, **kw):
    s, port = serve(fm.http(routes, **kw))
    try:
        if probe:
            o = probe(cli.Web("127.0.0.1", port, 3.0), args())
            return o.out() if o else None
        return cli.audit(core.Target("127.0.0.1", port), args())
    finally:
        s.close()


def checks(res):
    return {f.check: f for f in res[1]}


# -- binary protocols ---------------------------------------------------------------------
def test_ajp_open_ghostcat_confirmed():
    row, f = tcp(fm.ajp(), cli.t_ajp)
    c = {x.check: x for x in f}
    assert row["version"] == "9.0.30" and row["exposure"] == "AJP open"
    g = c["tomcat-cve-2020-1938"]
    assert g.severity == "critical" and "Condition confirmed" in g.detail
    assert "tomcat-ajp-open" in c and "tomcat-cve-2025-24813" not in c


def test_ajp_with_secret():
    row, f = tcp(fm.ajp(secret=True), cli.t_ajp)
    assert row["exposure"] == "AJP (secret required)" and not f


def test_weblogic_t3_and_console_dedup():
    s, port = serve(fm.weblogic)
    try:
        res = cli.audit(core.Target("127.0.0.1", port, "t3"), args())
    finally:
        s.close()
    comps = [r["component"] for r in res[0]]
    assert comps == ["WebLogic T3", "WebLogic console"]
    ids = [f.check for f in res[1]]
    assert len(ids) == len(set(ids)) and "weblogic-cve-2020-14882" in ids and "weblogic-wls-wsat" in ids
    assert {f.check: f for f in res[1]}["weblogic-cve-2020-14882"].severity == "high"  # patch level unknown


def test_rmi_registry_list():
    row, f = tcp(fm.rmi(), cli.t_rmi)
    assert row["detail"] == "bound: jmxrmi, FileService" and f[0].severity == "high"
    row, f = tcp(fm.rmi(("CalcService",)), cli.t_rmi)
    assert f[0].severity == "medium"


def test_amqp():
    row, f = tcp(fm.amqp(), cli.t_amqp)
    assert row["component"] == "RabbitMQ" and row["version"] == "3.8.9" and not f
    row, f = tcp(fm.amqp(b"PLAIN ANONYMOUS"), cli.t_amqp)
    assert f[0].check == "amqp-anonymous"


def test_openwire_cve():
    row, f = tcp(fm.openwire(), cli.t_openwire)
    c = {x.check: x for x in f}
    assert row["version"] == "5.15.9" and c["activemq-cve-2023-46604"].severity == "critical"
    row, f = tcp(fm.openwire(b"5.18.6"), cli.t_openwire)
    assert not any("cve" in x.check for x in f)


def test_mqtt():
    row, f = tcp(fm.mqtt(), cli.t_mqtt)
    assert row["version"] == "mosquitto version 1.6.9" and f[0].check == "mqtt-anonymous"
    row, f = tcp(fm.mqtt(rc=5), cli.t_mqtt)
    assert row["exposure"] == "not authorised" and not f


def test_kafka():
    row, f = tcp(fm.kafka(), cli.t_kafka)
    assert f[0].evidence["topics"] == ["payments", "audit-log"] and f[0].evidence["brokers"] == ["kafka01.corp.local:9092"]
    row, f = tcp(fm.kafka(sasl=True), cli.t_kafka)
    assert row["exposure"] == "SASL / TLS required" and not f


def test_zookeeper():
    row, f = tcp(fm.zookeeper(), cli.t_zookeeper)
    assert row["version"] == "3.4.14" and f[0].evidence["root"] == ["zookeeper", "kafka", "hbase"]
    row, f = tcp(fm.zookeeper(fourlw=False), cli.t_zookeeper)
    assert row["version"] == "" and f[0].check == "zookeeper-open"


def test_nats():
    row, f = tcp(fm.nats(), cli.t_nats)
    assert f[0].check == "nats-no-auth"
    row, f = tcp(fm.nats(auth=True), cli.t_nats)
    assert row["exposure"] == "auth required" and not f


def test_binary_probes_ignore_http():
    for probe in (cli.t_ajp, cli.t_weblogic_t3, cli.t_rmi, cli.t_amqp, cli.t_openwire, cli.t_mqtt, cli.t_kafka, cli.t_zookeeper, cli.t_nats):
        s, port = serve(fm.http(fm.SOLR))
        try:
            assert probe("127.0.0.1", port, args(timeout=1.0)) is None, probe.__name__
        finally:
            s.close()


# -- HTTP components ----------------------------------------------------------------------
def test_actuator_and_jolokia():
    res = web(fm.ACTUATOR)
    comps = [r["component"] for r in res[0]]
    assert comps == ["Spring Boot Actuator", "Jolokia"]
    c = checks(res)
    assert c["actuator-heapdump"].severity == "critical" and c["actuator-env"].severity == "high"
    assert "actuator-shutdown" in c and "actuator-health" not in c and c["jolokia-open"].severity == "critical"


def test_actuator_v1():
    v1 = {"/env": (200, {"profiles": ["prod"], "systemProperties": {}}, {}), "HEAD /heapdump": (200, "", {"Content-Type": "application/octet-stream"})}
    c = checks(web(v1))
    assert "actuator-env" in c and "actuator-heapdump" in c


def test_tomcat_manager_and_examples():
    r = {"/manager/html": (401, "", {"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'}),
         "/examples/servlets/servlet/SessionExample": (200, "<h3>Sessions Example</h3>", {})}
    s, port = serve(fm.http(r))
    try:
        o = cli.h_tomcat(cli.Web("127.0.0.1", port, 3.0), args())
    finally:
        s.close()
    c = {f.check: f for f in o.findings}
    assert "tomcat-manager-exposed" in c and "tomcat-examples" in c


def test_tomcat_version_from_404():
    page = "<html><h3>Apache Tomcat/7.0.94</h3></html>"

    def h(c):
        data = c.recv(4096)
        path = data.split()[1].decode()
        if path.startswith("/middlewareexposure-"):
            body = page.encode()
            c.sendall(b"HTTP/1.1 404 X\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        else:
            c.sendall(b"HTTP/1.1 404 X\r\nContent-Length: 0\r\n\r\n")
    s, port = serve(h)
    try:
        o = cli.h_tomcat(cli.Web("127.0.0.1", port, 3.0), args())
    finally:
        s.close()
    c = {f.check for f in o.findings}
    assert o.row["version"] == "7.0.94" and "tomcat-eol" in c and "tomcat-cve-2020-1938" not in c


def test_jboss():
    c = checks(web(fm.JBOSS, headers={"X-Powered-By": "Servlet 2.5; JBoss-5.0/JBossWeb-2.1"}))
    assert c["jboss-jmx-console"].severity == "critical" and "jboss-invoker-servlet" in c


def test_jboss_not_on_plain_403():
    plain = {"/jmx-console/": (403, "<html>Forbidden /jmx-console/</html>", {})}
    assert web(plain, cli.h_jboss) is None


def test_solr_yarn_flink_spark_glassfish():
    c = checks(web(fm.SOLR))
    assert "solr-no-auth" in c and c["solr-cve-2019-17558"].severity == "critical" and "solr-cve-2019-0193" not in c
    assert checks(web(fm.YARN))["yarn-rest-open"].severity == "critical"
    c = checks(web(fm.FLINK))
    assert c["flink-dashboard-open"].severity == "high" and "flink-cve-2020-17519" in c
    assert checks(web(fm.SPARK_MASTER))["spark-master-open"].severity == "high"
    assert checks(web(fm.SPARK_REST))["spark-rest-submission"].severity == "critical"
    c = checks(web(fm.GLASSFISH, server="GlassFish Server Open Source Edition  4.1"))
    assert c["glassfish-admin-console"].severity == "medium" and "glassfish-cve-2017-1000028" in c


def test_brokers_web():
    res = web(fm.RABBIT, server="Cowboy")
    assert res[0][0]["component"] == "RabbitMQ management" and res[0][0]["exposure"] == "login" and not res[1]
    open_ = {"/api/overview": (200, {"rabbitmq_version": "3.7.8", "management_version": "3.7.8"}, {})}
    assert "rabbitmq-mgmt-open" in checks(web(open_))
    res = web(fm.AMQ_CONSOLE)
    assert res[0][0]["exposure"] == "login" and not res[1]


def test_plain_site_and_closed_port():
    assert web({"/": (200, "<html>intranet</html>", {})}) is None
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args()) is None


# -- final pass: Hazelcast 5 JSON, Artemis console / Jolokia, IBM MQ initial data ----------
import struct as _struct


def test_hazelcast_5_rest():
    routes = {"/hazelcast/health": (200, {"nodeState": "ACTIVE", "clusterState": "ACTIVE"}, {}),
              "/hazelcast/rest/cluster": (200, {"members": [{"address": "[10.0.0.9]:5701", "memberVersion": "5.5.0"}]}, {}),
              "/hazelcast/rest/management/cluster/version": (200, {"status": "success", "version": "5.5"}, {})}
    rows, f = web(routes, cli.h_hazelcast)
    assert rows["version"] == "5.5" and "1 members" in rows["detail"] and f[0].check == "hazelcast-rest-open"
    rows, f = web({"/hazelcast/health": (200, {"nodeState": "ACTIVE"}, {})}, cli.h_hazelcast)
    assert rows["exposure"] == "health endpoint" and f[0].check == "hazelcast-exposed"


def test_artemis_login_and_open_jolokia():
    login = {"/console/": (302, "", {"Location": "http://127.0.0.1/console/auth/login"}),
             "/console/auth/login": (200, "<title>ActiveMQ Artemis Management Console</title>", {}),
             "/console/jolokia/version": (403, "", {"hawtio-forbidden-reason": "NONE"})}
    rows, f = web(login, cli.h_artemis)
    assert rows["exposure"] == "login (403)" and f == []
    broker = 'org.apache.activemq.artemis:broker="0.0.0.0"'
    open_ = dict(login, **{"/console/jolokia/version": (200, {"value": {"agent": "2.0.1"}}, {}),
                           "/console/jolokia/search/org.apache.activemq.artemis:broker=*": (200, {"value": [broker]}, {}),
                           "/console/jolokia/read/org.apache.activemq.artemis:broker=%220.0.0.0%22/Version": (200, {"value": "2.37.0"}, {})})
    rows, f = web(open_, cli.h_artemis)
    assert rows["version"] == "2.37.0" and f[0].check == "artemis-jolokia-open" and f[0].severity == "critical"


def mq_server(status=False):
    def h(c):
        req = fm.recv_exact(c, 28)
        n = _struct.unpack(">I", req[4:8])[0]
        fm.recv_exact(c, n - 28)
        if status:
            body = _struct.pack(">II", 8, 1)
            seg = 5
        else:
            body = (b"ID  " + bytes([6, 0x25, 0, 0x14]) + bytes(16) + b"SYSTEM.DEF.SVRCONN".ljust(20) + bytes(4)
                    + b"QM1".ljust(48) + bytes(6))
            seg = 1
        c.sendall(b"TSH " + _struct.pack(">IBBBB", 28 + len(body), 1, seg, 0x30, 0) + bytes(8) + _struct.pack(">IHH", 0x111, 819, 0) + body)
    return h


def test_ibmmq_initial_data():
    req = cli.mq_initial_data()
    assert req[:4] == b"TSH " and req[28:32] == b"ID  " and req[32] == 6 and b"SYSTEM.DEF.SVRCONN" in req
    assert _struct.unpack(">I", req[4:8])[0] == len(req)
    rows, f = tcp(mq_server(), cli.t_ibmmq)
    assert "queue manager QM1" in rows["detail"] and f[0].severity == "low"
    rows, f = tcp(mq_server(status=True), cli.t_ibmmq)
    assert "refused" in rows["exposure"] and f[0].severity == "info"
