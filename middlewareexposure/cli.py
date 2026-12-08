"""MiddlewareExposure — Java application servers, management endpoints and message brokers: Tomcat (manager, AJP /
Ghostcat), JBoss / WildFly (jmx-console, invoker servlets, management), WebLogic (T3, console), GlassFish, WebSphere,
Spring Boot Actuator and Jolokia, Java RMI registries, RabbitMQ, ActiveMQ (OpenWire), MQTT, Kafka, ZooKeeper, NATS,
Solr, Hadoop YARN, Spark and Flink. Handshakes, version and listing requests only: nothing is deployed, published,
consumed, submitted or changed."""
from __future__ import annotations

import functools
import http.client
import json
import os
import re
import socket
import ssl
import struct

from . import __version__
from . import _core as core
from . import _eol as eol

CONNECT_TIMEOUT = [2.0]


def is_ip(h: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in h else socket.AF_INET, h)
        return True
    except OSError:
        return False


def connect(host, port, timeout):
    s = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT[0])
    s.settimeout(timeout)
    return s


def recv_exact(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError("closed")
        buf += c
    return buf


def recv_some(s, limit=65536, idle=1.0) -> bytes:
    data = b""
    try:
        while len(data) < limit:
            c = s.recv(4096)
            if not c:
                break
            data += c
            s.settimeout(idle)
    except OSError:
        pass
    return data


# -- HTTP -----------------------------------------------------------------------------
def http_req(host, port, path, timeout, tls=False, method="GET"):
    try:
        raw = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT[0])
        raw.settimeout(timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=None if is_ip(host) else host)
        c = (http.client.HTTPSConnection if tls else http.client.HTTPConnection)(host, port, timeout=timeout)
        c.sock = raw
        c.request(method, path, headers={"Connection": "close", "User-Agent": "middlewareexposure/" + __version__})
        r = c.getresponse()
        data = b"" if method == "HEAD" else r.read(1 << 20)
        c.close()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data.decode("utf-8", "replace")
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return None


class Web:
    def __init__(self, host, port, timeout):
        self.host, self.port, self.timeout = host, port, timeout
        self.tls = None
        self.cache: dict = {}

    def req(self, path, method="GET"):
        key = (method, path)
        if key in self.cache:
            return self.cache[key]
        if self.tls is None:
            r = http_req(self.host, self.port, path, self.timeout, False, method)
            if r is not None and not (r[0] == 400 and ("https" in r[2].lower() or "tls" in r[2].lower())):
                self.tls = False
            else:
                r2 = http_req(self.host, self.port, path, self.timeout, True, method)
                self.tls = r2 is not None
                r = r2 if r2 is not None else r
        else:
            r = http_req(self.host, self.port, path, self.timeout, self.tls, method)
        self.cache[key] = r
        return r

    def json(self, path):
        r = self.req(path)
        if not r or r[0] != 200:
            return None
        try:
            return json.loads(r[2])
        except ValueError:
            return None


class Out:
    def __init__(self, host, port, component):
        self.host, self.port = host, port
        self.row = {"host": host, "port": port, "component": component, "version": "", "exposure": "", "detail": ""}
        self.findings: list[core.Finding] = []

    def add(self, check, sev, title, detail, ev, fix):
        self.findings.append(core.Finding(self.host, self.port, check, title, sev, detail, ev, fix))

    def versions(self, product, version, prefix, fix, verified=()):
        """verified: CVE ids whose precondition this tool has confirmed (kept at full severity)."""
        a = eol.assess(product, version)
        if not a:
            return
        for v in a.vulns:
            lowered = v.note and v.cve not in verified
            sev = v.severity if not lowered else {"critical": "high", "high": "medium", "medium": "low"}.get(v.severity, v.severity)
            cond = ""
            if v.note and v.cve in verified:
                cond = " Condition confirmed: " + v.note + "."
            elif v.note:
                cond = " Condition (not verified remotely, severity lowered one level): " + v.note + "."
            self.add(prefix + "-" + v.cve.lower(), sev, "%s %s: %s (%s)" % (product, version, v.title, v.cve),
                     "%s:%d runs %s %s.%s" % (self.host, self.port, product, version, cond), {"cve": v.cve, "version": version}, fix)
        if a.status == "end-of-life":
            self.add(prefix + "-eol", "medium", "End-of-life %s %s" % (product, version), a.reason + ".", {"version": version}, fix)

    def out(self):
        self.row["detail"] = self.row["detail"][:200]
        return self.row, self.findings


def at(o: Out) -> str:
    return "%s:%d" % (o.host, o.port)


# == HTTP components ===================================================================
def h_tomcat(w: Web, args):
    r404 = w.req("/middlewareexposure-%s" % os.urandom(3).hex())
    server = r404[1].get("server", "") if r404 else ""
    m = re.search(r"Apache Tomcat/(\d+\.\d+\.\d+)", r404[2] if r404 else "")
    mgr = w.req("/manager/html")
    realm = (mgr[1].get("www-authenticate", "") if mgr else "")
    if not m and "Tomcat Manager" not in realm and "Tomcat" not in (mgr[2] if mgr else ""):
        return None
    o = Out(w.host, w.port, "Apache Tomcat")
    ver = m.group(1) if m else ""
    o.row["version"] = ver
    exp = []
    for path, name in (("/manager/html", "manager"), ("/host-manager/html", "host-manager")):
        r = w.req(path)
        if r and r[0] == 401 and "Tomcat" in r[1].get("www-authenticate", ""):
            exp.append(name)
            o.add("tomcat-%s-exposed" % name, "medium", "Tomcat %s reachable from the network" % name, "%s%s asks for Tomcat "
                  "credentials from this host (HTTP 401, realm '%s'): it is not limited to localhost, and a valid manager-gui / "
                  "admin-gui account deploys a WAR (code execution). Default and weak passwords are common." % (at(o), path,
                                                                                                         r[1].get("www-authenticate", "")),
                  {"path": path}, "Keep the RemoteAddrValve in META-INF/context.xml (127.0.0.1 only) or remove the %s webapp." % name)
        elif r and r[0] == 200 and "Tomcat" in r[2] and ("Manager" in r[2] or "Host Manager" in r[2]):
            exp.append(name + " (open)")
            o.add("tomcat-%s-open" % name, "critical", "Tomcat %s without authentication" % name, "%s%s serves the %s without "
                  "credentials: anyone can deploy a WAR file (code execution as Tomcat)." % (at(o), path, name), {"path": path},
                  "Protect it with a strong account, restrict to localhost, or remove it.")
    ex = w.req("/examples/servlets/servlet/SessionExample")
    if ex and ex[0] == 200 and "Sessions Example" in ex[2]:
        exp.append("examples")
        o.add("tomcat-examples", "low", "Tomcat example applications deployed", "%s/examples/ is deployed; SessionExample lets "
              "anyone set arbitrary session attributes (session poisoning in applications that share the session) and the pages "
              "disclose the version." % at(o), {}, "Remove the examples (and docs) webapps from production.")
    o.row["exposure"] = ", ".join(exp)
    if ver:
        o.versions("Apache Tomcat", ver, "tomcat", "Update Tomcat to a supported release.")
        o.findings = [f for f in o.findings if f.check != "tomcat-cve-2020-1938"]  # judged on the AJP port itself
    return o


def h_jboss(w: Web, args):
    hits = {}
    for path in ("/jmx-console/", "/web-console/", "/invoker/JMXInvokerServlet", "/invoker/EJBInvokerServlet", "/admin-console/"):
        r = w.req(path)
        if r and r[0] in (200, 401, 403):
            hits[path] = r
    pw = " ".join(r[1].get("x-powered-by", "") for r in hits.values())

    def jboss_like(r):
        return (r[0] == 200 and (re.search(r"jboss|JMX Agent View|wildfly", r[2][:4000], re.I) or
                                 "java-serialized" in r[1].get("content-type", ""))) or \
            (r[0] == 401 and re.search(r"jboss|jmx", r[1].get("www-authenticate", ""), re.I)) or "jboss" in pw.lower()
    if not hits or not any(jboss_like(r) for r in hits.values()):
        return None
    o = Out(w.host, w.port, "JBoss / WildFly")
    m = re.search(r"JBoss[- ](?:AS[- ])?(\d+(?:\.\d+)*)", pw) or re.search(r"JBoss[^0-9<]{0,30}(\d+\.\d+(?:\.\d+)?)", " ".join(r[2][:3000] for r in hits.values()))
    o.row["version"] = m.group(1) if m else ""
    exp = []
    r = hits.get("/jmx-console/")
    if r and r[0] == 200 and "JMX" in r[2]:
        exp.append("jmx-console")
        o.add("jboss-jmx-console", "critical", "JBoss JMX console without authentication", "%s/jmx-console/ is open: MBean "
              "operations deploy an application from a URL (code execution)." % at(o), {}, "Remove jmx-console or secure it (and its HEAD/verb-tampering bypass, CVE-2010-0738).")
    elif r and r[0] == 401:
        exp.append("jmx-console (auth)")
    r = hits.get("/web-console/")
    if r and r[0] == 200:
        exp.append("web-console")
        o.add("jboss-web-console", "high", "JBoss web console without authentication", "%s/web-console/ is open (server status, "
              "MBean views; older versions also an invoker)." % at(o), {}, "Remove or secure web-console.")
    for path in ("/invoker/JMXInvokerServlet", "/invoker/EJBInvokerServlet"):
        r = hits.get(path)
        if r and r[0] == 200 and ("java-serialized" in r[1].get("content-type", "") or r[2].startswith("��\x00\x05") or "\xac\xed" in r[2][:4]):
            exp.append(path.rsplit("/", 1)[1])
            o.add("jboss-invoker-servlet", "critical", "JBoss %s reachable" % path.rsplit("/", 1)[1], "%s%s answers with a serialized "
                  "Java object: it deserialises whatever is posted to it (CVE-2015-7501 / CVE-2017-12149 family: unauthenticated "
                  "code execution with a gadget chain)." % (at(o), path), {"path": path},
                  "Remove the http-invoker service (deploy/http-invoker.sar) or restrict /invoker/*.")
    o.row["exposure"] = ", ".join(exp) or "login pages"
    return o


def h_weblogic_console(w: Web, args):
    r = w.req("/console/login/LoginForm.jsp")
    if not r or r[0] != 200 or "WebLogic" not in r[2]:
        return None
    o = Out(w.host, w.port, "WebLogic console")
    m = re.search(r"WebLogic Server Version:\s*([\d.]+)", r[2])
    o.row["version"] = m.group(1) if m else ""
    exp = ["console"]
    o.add("weblogic-console", "medium", "WebLogic administration console reachable", "%s/console/ serves the WebLogic admin login%s. "
          "The console is the target of CVE-2020-14882 / 14883 (unauthenticated RCE on unpatched servers) and of password "
          "guessing." % (at(o), " (version %s)" % o.row["version"] if o.row["version"] else ""), {},
          "Reach the console only from an admin network (connection filter / separate admin port), apply the CPUs.")
    ws = w.req("/wls-wsat/CoordinatorPortType")
    if ws and ws[0] == 200 and "CoordinatorPortType" in ws[2]:
        exp.append("wls-wsat")
        o.add("weblogic-wls-wsat", "high", "WebLogic wls-wsat component exposed", "%s/wls-wsat/CoordinatorPortType answers: the "
              "component behind CVE-2017-10271 / CVE-2019-2725 (XMLDecoder RCE) is deployed." % at(o), {},
              "Delete the wls-wsat and bea_wls9_async_response components or apply the CPUs.")
    o.row["exposure"] = ", ".join(exp)
    if o.row["version"]:
        o.versions("Oracle WebLogic", ".".join(o.row["version"].split(".")[:4]), "weblogic", "Apply the latest Critical Patch Update / move to 14.1.2.")
    return o


def h_glassfish(w: Web, args):
    r = w.req("/common/index.jsf")
    if not r or r[0] != 200:
        r = w.req("/")
    srv = (r[1].get("server", "") + " " + r[1].get("x-powered-by", "")) if r else ""
    body = r[2] if r else ""
    if "GlassFish" not in srv and "GlassFish" not in body:
        return None
    o = Out(w.host, w.port, "GlassFish / Payara")
    m = re.search(r"(?:GlassFish Server Open Source Edition|Payara Server)\s+([\d.]+)", srv + " " + body)
    o.row["version"] = m.group(1) if m else ""
    if r and r[0] == 200 and ("Administration Console" in body or "commonTask" in body):
        o.row["exposure"] = "admin console"
        o.add("glassfish-admin-console", "high" if "Common Tasks" in body else "medium", "GlassFish administration console reachable",
              "%s serves the GlassFish admin console%s (default: admin with an empty password; secure admin off means it works over "
              "plain HTTP)." % (at(o), " without a login" if "Common Tasks" in body else ""), {},
              "asadmin enable-secure-admin, set an admin password, restrict 4848.")
    else:
        o.row["exposure"] = "server"
    if o.row["version"].startswith("4.1") or o.row["version"] in ("4.0",):
        o.add("glassfish-cve-2017-1000028", "high", "GlassFish %s: path traversal (CVE-2017-1000028)" % o.row["version"], "%s runs "
              "GlassFish %s: unauthenticated file read through the admin listener." % (at(o), o.row["version"]),
              {"version": o.row["version"]}, "Upgrade (Eclipse GlassFish 7 / Payara).")
    return o


def h_websphere(w: Web, args):
    r = w.req("/ibm/console/logon.jsp")
    if not r or r[0] != 200 or "WebSphere" not in r[2]:
        return None
    o = Out(w.host, w.port, "WebSphere console")
    o.row["exposure"] = "admin console"
    o.add("websphere-console", "medium", "WebSphere administrative console reachable", "%s serves /ibm/console to this host." % at(o),
          {}, "Restrict the administrative ports (9060 / 9043) to an admin network.")
    return o


ACTUATOR_SENSITIVE = {"env": ("high", "environment and configuration properties (credentials unless masked)"),
                      "heapdump": ("critical", "a full JVM heap dump: passwords, tokens, session data in memory"),
                      "threaddump": ("low", "thread dumps"), "configprops": ("high", "configuration properties"),
                      "mappings": ("low", "every request mapping (attack surface)"), "trace": ("high", "recent HTTP requests with headers (cookies, Authorization)"),
                      "httptrace": ("high", "recent HTTP requests with headers (cookies, Authorization)"),
                      "jolokia": ("critical", "Jolokia JMX bridge (MBean operations: code execution with known chains)"),
                      "gateway": ("critical", "Spring Cloud Gateway routes (CVE-2022-22947 code injection on unpatched versions)"),
                      "logfile": ("medium", "the application log"), "shutdown": ("high", "an endpoint that stops the application"),
                      "loggers": ("medium", "log level changes (and with some appenders, more)"), "beans": ("low", "every Spring bean")}


def h_actuator(w: Web, args):
    found = {}
    base = None
    j = w.json("/actuator")
    if isinstance(j, dict) and "_links" in j:
        base = "/actuator"
        for name in j["_links"]:
            found[name] = "%s/%s" % (base, name)
    else:
        for name in ("env", "heapdump", "trace", "jolokia", "mappings"):  # Spring Boot 1.x root endpoints
            r = w.req("/" + name, "HEAD" if name == "heapdump" else "GET")
            if r and r[0] == 200 and (name == "heapdump" and "octet" in r[1].get("content-type", "") or
                                      name != "heapdump" and r[2].lstrip()[:1] in "{[" and ("profiles" in r[2] or name != "env")):
                found[name] = "/" + name
        if found:
            base = "/"
    if not found:
        return None
    o = Out(w.host, w.port, "Spring Boot Actuator")
    o.row["exposure"] = ", ".join(sorted(found))
    for name, path in sorted(found.items()):
        key = name.split("-")[0]
        if key not in ACTUATOR_SENSITIVE:
            continue
        sev, what = ACTUATOR_SENSITIVE[key]
        if key not in ("shutdown", "gateway"):  # listed is enough for these; shutdown is never called
            r = w.req(path, "HEAD" if key in ("heapdump", "logfile") else "GET")
            if not r or r[0] != 200:
                continue
        o.add("actuator-" + key, sev, "Spring Boot Actuator /%s exposed" % name, "%s%s is readable without authentication: %s." % (
            at(o), path, what), {"path": path}, "management.endpoints.web.exposure.include=health,info only; secure the rest "
            "with Spring Security; never expose heapdump / env / jolokia.")
    return o


def h_jolokia(w: Web, args):
    j = w.json("/jolokia/version")
    if not (isinstance(j, dict) and isinstance(j.get("value"), dict) and "agent" in j["value"]):
        return None
    v = j["value"]
    o = Out(w.host, w.port, "Jolokia")
    o.row.update(version=v.get("agent", ""), exposure="JMX over HTTP",
                 detail=str((v.get("info") or {}).get("product", "")) + " " + str((v.get("info") or {}).get("version", "")))
    o.add("jolokia-open", "critical", "Jolokia JMX-HTTP bridge without authentication", "%s/jolokia/ answers without credentials "
          "(agent %s): every MBean is readable and invocable — reading credentials, and code execution through known MBean "
          "chains (e.g. JNDI / logback reload)." % (at(o), v.get("agent")), v, "Remove Jolokia or protect it (authentication, "
          "jolokia-access.xml restricting to read on specific MBeans).")
    return o


def h_rabbitmq_mgmt(w: Web, args):
    r = w.req("/api/overview")
    if not r or not (r[0] in (200, 401) and ("rabbit" in r[2].lower() or "RabbitMQ" in r[1].get("www-authenticate", ""))):
        r0 = w.req("/")
        if not (r0 and "RabbitMQ Management" in r0[2]):
            return None
    o = Out(w.host, w.port, "RabbitMQ management")
    j = w.json("/api/overview")
    if isinstance(j, dict) and "rabbitmq_version" in j:
        o.row.update(version=j["rabbitmq_version"], exposure="API open")
        o.add("rabbitmq-mgmt-open", "critical", "RabbitMQ management API without authentication", "%s/api/ answers without credentials "
              "(RabbitMQ %s): queues, messages and users can be read and changed." % (at(o), j["rabbitmq_version"]), {},
              "Require authentication; remove the guest user.")
    else:
        o.row["exposure"] = "login"
    return o


def h_activemq_console(w: Web, args):
    r = w.req("/admin/")
    if not r or not (r[0] in (200, 401) and ("ActiveMQ" in r[2] or "activemq" in r[1].get("www-authenticate", "").lower())):
        return None
    o = Out(w.host, w.port, "ActiveMQ web console")
    if r[0] == 200 and "ActiveMQ" in r[2]:
        m = re.search(r"Version</td>\s*<td><b>([\d.]+)", r[2])
        o.row.update(version=m.group(1) if m else "", exposure="console open")
        o.add("activemq-console-open", "critical", "ActiveMQ web console without authentication", "%s/admin/ is open: queues, "
              "messages and broker configuration can be read and changed." % at(o), {}, "Enable console authentication (jetty-realm).")
        if o.row["version"]:
            o.versions("Apache ActiveMQ", o.row["version"], "activemq", "Update ActiveMQ.")
    else:
        o.row["exposure"] = "login"
    return o


def h_artemis(w: Web, args):
    r = w.req("/console/jolokia/version")
    page = w.req("/console/")
    if page and page[0] in (301, 302) and "/console/" in page[1].get("location", ""):
        page = w.req("/console/" + page[1]["location"].split("/console/", 1)[1])      # hawtio 4: /console/auth/login
    hawtio = bool(r) and "hawtio-forbidden-reason" in r[1]
    artemis = bool(page) and page[0] in (200, 401) and ("artemis" in page[2].lower() or hawtio)
    if not r or not (artemis or (r[0] == 200 and '"agent"' in r[2])):
        return None
    o = Out(w.host, w.port, "ActiveMQ Artemis console")
    if r[0] == 200 and '"agent"' in r[2]:
        ver = ""
        j = w.json('/console/jolokia/search/org.apache.activemq.artemis:broker=*')
        brokers = (j or {}).get("value") or []
        if brokers:
            v = w.json("/console/jolokia/read/%s/Version" % brokers[0].replace('"', "%22"))
            ver = str((v or {}).get("value") or "")
        o.row.update(version=ver, exposure="Jolokia open", detail="brokers: %s" % ", ".join(b.split("broker=")[-1] for b in brokers[:3]))
        o.add("artemis-jolokia-open", "critical", "ActiveMQ Artemis Jolokia without authentication", "%s/console/jolokia answers "
              "without credentials: every broker MBean can be read and invoked over HTTP (queues, messages, addresses, and "
              "operations that change the broker)." % at(o), {"brokers": brokers[:10], "version": ver},
              "Keep the hawtio / Jolokia login (artemis-users / JAAS) and restrict 8161 to management hosts.")
        if ver:
            o.versions("Apache ActiveMQ Artemis", ver, "artemis", "Update Artemis.")
    else:
        o.row["exposure"] = "login (%d)" % r[0]
    return o


def h_hazelcast(w: Web, args):
    """Hazelcast members answer HTTP on the member port when the REST / health endpoint groups are enabled."""
    h = w.json("/hazelcast/health")
    c = w.req("/hazelcast/rest/cluster")
    v = w.req("/hazelcast/rest/management/cluster/version")
    if not (isinstance(h, dict) and "nodeState" in h) and not (c and c[0] == 200 and ("Members" in c[2] or '"members"' in c[2])):
        return None
    o = Out(w.host, w.port, "Hazelcast member")
    ver = ""
    if v and v[0] == 200:
        try:
            ver = str(json.loads(v[2]).get("version", ""))               # 5.x: {"status":"success","version":"5.5"}
        except (ValueError, AttributeError):
            ver = v[2].strip() if re.match(r"^[0-9.]+$", v[2].strip()) else ""
    members = []
    if c and c[0] == 200:
        try:
            members = [m.get("address", "") for m in json.loads(c[2]).get("members", [])]          # 5.x JSON
        except (ValueError, AttributeError):
            members = re.findall(r"Member \[([^\]]+)\]", c[2])
    o.row.update(version=ver, exposure="REST open" if c and c[0] == 200 else "health endpoint",
                 detail=("state %s, %d members" % ((h or {}).get("nodeState", "?"), len(members))))
    if c and c[0] == 200:
        o.add("hazelcast-rest-open", "high", "Hazelcast REST API without authentication", "%s answers the Hazelcast REST API "
              "(cluster: %s): with the DATA group enabled, maps and queues can be read and written over HTTP, and the CLUSTER_WRITE "
              "group can change or shut down the cluster." % (at(o), ", ".join(members[:5]) or "?"), {"members": members[:20], "version": ver},
              "Disable the REST endpoint groups that are not needed (rest-api / endpoint-groups), use TLS and member / client "
              "authentication (Enterprise) or keep 5701 inside the cluster network.")
    else:
        o.add("hazelcast-exposed", "low", "Hazelcast member port reachable", "%s exposes a Hazelcast member (health endpoint: %s); "
              "clients reaching 5701 can join or connect unless a cluster password / TLS is set." % (at(o), (h or {}).get("nodeState", "?")),
              h or {}, "Restrict 5701-5703 to cluster members and application servers.")
    return o


def h_solr(w: Web, args):
    j = w.json("/solr/admin/info/system?wt=json")
    if not (isinstance(j, dict) and "lucene" in j):
        return None
    ver = (j.get("lucene") or {}).get("solr-spec-version", "")
    o = Out(w.host, w.port, "Apache Solr")
    cores = w.json("/solr/admin/cores?action=STATUS&wt=json") or {}
    names = list((cores.get("status") or {}).keys())
    o.row.update(version=ver, exposure="admin API open", detail="%d cores" % len(names))
    o.add("solr-no-auth", "high", "Apache Solr admin API without authentication", "%s answers the Solr admin API without credentials "
          "(Solr %s, cores: %s): every indexed document is searchable and the config API can change core settings." % (
              at(o), ver, ", ".join(names[:8]) or "-"), {"version": ver, "cores": names[:100]},
          "Enable the BasicAuth / Kerberos plugin (security.json) and restrict 8983.")
    o.versions("Apache Solr", ver, "solr", "Update Solr.", verified=())
    return o


def h_yarn(w: Web, args):
    j = w.json("/ws/v1/cluster/info")
    if not (isinstance(j, dict) and "clusterInfo" in j):
        return None
    ci = j["clusterInfo"]
    o = Out(w.host, w.port, "Hadoop YARN ResourceManager")
    o.row.update(version=str(ci.get("hadoopVersion", "")), exposure="REST API open", detail="state %s" % ci.get("state", "?"))
    o.add("yarn-rest-open", "critical", "YARN ResourceManager REST API without authentication", "%s answers /ws/v1/cluster without "
          "Kerberos (Hadoop %s): anyone can submit an application (new-application + apps POST) that runs a command on the "
          "cluster's NodeManagers." % (at(o), ci.get("hadoopVersion")), {"cluster": ci},
          "hadoop.security.authentication=kerberos and HTTP SPNEGO on the RM web UI; restrict 8088.")
    return o


def h_spark(w: Web, args):
    j = w.json("/json/")
    if isinstance(j, dict) and str(j.get("url", "")).startswith("spark://"):
        o = Out(w.host, w.port, "Spark master")
        o.row.update(exposure="web UI open", detail="%d workers, status %s" % (len(j.get("workers") or []), j.get("status")))
        o.add("spark-master-open", "high", "Spark standalone master UI without authentication", "%s shows the Spark master (%s) "
              "without authentication; the cluster's submission port (7077 / REST 6066) usually accepts jobs from anyone: code "
              "execution on the workers." % (at(o), j.get("url")), {"url": j.get("url")},
              "spark.authenticate=true, spark.ui ACLs / a proxy, and close 7077 / 6066 to clients that are not allowed to submit.")
        return o
    r = w.req("/v1/submissions/status/middlewareexposure")
    if r and "serverSparkVersion" in r[2]:
        m = re.search(r'"serverSparkVersion"\s*:\s*"([^"]+)"', r[2])
        o = Out(w.host, w.port, "Spark REST submission")
        o.row.update(version=m.group(1) if m else "", exposure="REST submission")
        o.add("spark-rest-submission", "critical", "Spark REST submission server reachable", "%s is the Spark standalone REST server "
              "(%s): it accepts CreateSubmissionRequest without authentication — code execution on the cluster." % (at(o), o.row["version"]),
              {}, "spark.master.rest.enabled=false or firewall 6066.")
        return o
    return None


def h_flink(w: Web, args):
    j = w.json("/config")
    if not (isinstance(j, dict) and "flink-version" in j):
        return None
    o = Out(w.host, w.port, "Apache Flink")
    ver = j.get("flink-version", "")
    upload = bool(j.get("features", {}).get("web-submit", True))
    o.row.update(version=ver, exposure="dashboard open" + (", jar upload" if upload else ""))
    o.add("flink-dashboard-open", "high" if upload else "medium", "Apache Flink dashboard without authentication", "%s serves the Flink "
          "REST API / dashboard without authentication (Flink %s)%s." % (at(o), ver, ": jars can be uploaded and run (code execution)" if upload else ""),
          {"version": ver, "web_submit": upload}, "web.submit.enable: false; put the dashboard behind authentication.")
    o.versions("Apache Flink", ver, "flink", "Update Flink.")
    return o


HTTP_PROBES = [("artemis", h_artemis), ("hazelcast", h_hazelcast), ("tomcat", h_tomcat), ("jboss", h_jboss), ("weblogic", h_weblogic_console), ("glassfish", h_glassfish),
               ("websphere", h_websphere), ("actuator", h_actuator), ("jolokia", h_jolokia), ("rabbitmq-mgmt", h_rabbitmq_mgmt),
               ("activemq-console", h_activemq_console), ("solr", h_solr), ("yarn", h_yarn), ("spark", h_spark), ("flink", h_flink)]


# == binary protocols =================================================================
def ajp_string(s: str) -> bytes:
    b = s.encode()
    return struct.pack(">H", len(b)) + b + b"\x00"


def ajp_forward(host: str, port: int, uri: str) -> bytes:
    body = b"\x02\x02" + ajp_string("HTTP/1.1") + ajp_string(uri) + ajp_string("127.0.0.1") + ajp_string("localhost") \
        + ajp_string(host) + struct.pack(">H", port) + b"\x00" + struct.pack(">H", 2) \
        + b"\xa0\x0b" + ajp_string(host) + b"\xa0\x0e" + ajp_string("middlewareexposure") + b"\xff"
    return b"\x12\x34" + struct.pack(">H", len(body)) + body


def ajp_read(s) -> tuple[int, str, str]:
    status, headers, body = 0, "", b""
    while True:
        hdr = recv_exact(s, 4)
        if hdr[:2] != b"AB":
            raise ValueError("not AJP")
        data = recv_exact(s, struct.unpack(">H", hdr[2:])[0])
        t = data[0]
        if t == 4:
            status = struct.unpack(">H", data[1:3])[0]
            headers = data[3:].decode("latin-1", "replace")
        elif t == 3:
            n = struct.unpack(">H", data[1:3])[0]
            body += data[3:3 + n]
        elif t == 5:
            return status, headers, body.decode("utf-8", "replace")
        if len(body) > 1 << 20:
            return status, headers, body.decode("utf-8", "replace")


def t_ajp(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        s.sendall(b"\x12\x34\x00\x01\x0a")
        pong = recv_exact(s, 5)
    except (OSError, ConnectionError):
        return None
    finally:
        s.close()
    if pong != b"AB\x00\x01\x09":
        return None
    o = Out(host, port, "Tomcat AJP")
    secret = False
    ver = ""
    try:
        s = connect(host, port, args.timeout)
        s.sendall(ajp_forward(host, port, "/middlewareexposure-%s" % os.urandom(3).hex()))
        status, headers, body = ajp_read(s)
        s.close()
        m = re.search(r"Apache Tomcat/(\d+\.\d+\.\d+)", body)
        ver = m.group(1) if m else ""
        secret = status == 403 and not ver
    except (OSError, ConnectionError, ValueError, struct.error):
        secret = True  # the connector dropped a request without the secret
    o.row.update(version=ver, exposure="AJP (secret required)" if secret else "AJP open")
    if not secret:
        o.add("tomcat-ajp-open", "high", "Tomcat AJP connector reachable without a secret", "%s answers AJP CPing and serves requests "
              "forwarded without a secret%s. AJP trusts the attributes the client sends (request attributes, remote user)." % (
                  f"{host}:{port}", " (Tomcat %s)" % ver if ver else ""), {"version": ver},
              "Disable the AJP connector, or bind it to localhost with secretRequired=true and a secret.")
        if ver:
            o.versions("Apache Tomcat", ver, "tomcat", "Update Tomcat; disable AJP or require a secret.", verified=("CVE-2020-1938",))
            o.findings = [f for f in o.findings if f.check != "tomcat-cve-2025-24813"]  # an HTTP-side issue
    return o


def t_weblogic_t3(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        s.sendall(b"t3 12.2.1\nAS:255\nHL:19\nMS:10000000\n\n")
        data = recv_some(s, 4096).decode("latin-1", "replace")
    finally:
        s.close()
    if not data.startswith("HELO") and "LGIN" not in data and "Connection rejected" not in data:
        return None
    o = Out(host, port, "WebLogic T3")
    m = re.match(r"HELO:(\d+(?:\.\d+)+)", data)
    ver = m.group(1).rstrip(".") if m else ""
    o.row.update(version=ver, exposure="T3 open" if data.startswith("HELO") else "T3 filtered")
    if data.startswith("HELO"):
        o.add("weblogic-t3-open", "medium", "WebLogic T3 protocol reachable", "%s:%d accepts the T3 handshake%s. T3 / IIOP carry "
              "serialized Java objects: the entry point of a long list of unauthenticated RCEs (CVE-2015-4852 ... CVE-2023-21839)." % (
                  host, port, " (WebLogic %s)" % ver if ver else ""), {"version": ver},
              "Block T3 / IIOP from untrusted networks with a connection filter (weblogic.security.net.ConnectionFilterImpl).")
        if ver:
            o.versions("Oracle WebLogic", ".".join(ver.split(".")[:4]), "weblogic", "Apply the latest CPU / move to 14.1.2.")
    return o


def java_strings(data: bytes) -> list[str]:
    out, i = [], 0
    while True:
        i = data.find(b"\x74", i)
        if i < 0 or i + 3 > len(data):
            return out
        n = struct.unpack(">H", data[i + 1:i + 3])[0]
        chunk = data[i + 3:i + 3 + n]
        if 0 < n < 256 and len(chunk) == n and all(32 <= c < 127 for c in chunk):
            out.append(chunk.decode())
            i += 3 + n
        else:
            i += 1


def t_rmi(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    names = []
    try:
        s.sendall(b"JRMI\x00\x02\x4b")
        try:
            if recv_exact(s, 1) != b"\x4e":
                return None
        except (OSError, ConnectionError):
            return None
        ln = struct.unpack(">H", recv_exact(s, 2))[0]
        recv_exact(s, ln + 4)
        me = b"0.0.0.0"
        s.sendall(struct.pack(">H", len(me)) + me + struct.pack(">i", 0))
        call = b"\x50\xac\xed\x00\x05\x77\x22" + b"\x00" * 22 + struct.pack(">i", 1) + struct.pack(">q", 0x44154DC9D4E63BDF)
        s.sendall(call)
        data = recv_some(s, 65536)
        if data[:1] == b"\x51":
            names = [x for x in java_strings(data) if not x.startswith(("java.", "[L"))]
    except (OSError, ConnectionError, struct.error):
        pass  # the registry answered the handshake; the list() call is a bonus
    finally:
        s.close()
    o = Out(host, port, "Java RMI registry")
    o.row.update(exposure="registry", detail="bound: " + ", ".join(names[:10]) if names else "")
    jmx = [n for n in names if "jmx" in n.lower()]
    o.add("rmi-registry", "high" if jmx else "medium", "Java RMI registry reachable", "%s:%d is a Java RMI registry%s. RMI endpoints "
          "deserialise arguments (gadget chains on old JDKs / libraries)%s." % (
              host, port, " listing %s" % ", ".join(names[:10]) if names else "",
              "; 'jmxrmi' is a JMX connector — without authentication it allows MBean deployment (code execution)" if jmx else ""),
          {"bound": names[:100]}, "Restrict RMI / JMX ports; enable JMX authentication and SSL (com.sun.management.jmxremote.authenticate=true).")
    return o


def amqp_table(data: bytes) -> dict:
    out, i = {}, 0
    while i < len(data):
        kl = data[i]
        key = data[i + 1:i + 1 + kl].decode("latin-1")
        i += 1 + kl
        t = data[i:i + 1]
        i += 1
        if t == b"S":
            n = struct.unpack(">I", data[i:i + 4])[0]
            out[key] = data[i + 4:i + 4 + n].decode("utf-8", "replace")
            i += 4 + n
        elif t == b"F":
            n = struct.unpack(">I", data[i:i + 4])[0]
            out[key] = amqp_table(data[i + 4:i + 4 + n])
            i += 4 + n
        elif t == b"t":
            out[key] = bool(data[i])
            i += 1
        elif t in (b"I", b"i"):
            i += 4
        elif t in (b"l", b"L", b"T"):
            i += 8
        else:
            break
    return out


def t_amqp(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        s.sendall(b"AMQP\x00\x00\x09\x01")
        hdr = recv_exact(s, 7)
        if hdr[0] != 1:
            return None
        size = struct.unpack(">I", hdr[3:7])[0]
        frame = recv_exact(s, size)
    except (OSError, ConnectionError, struct.error):
        return None
    finally:
        s.close()
    if frame[:4] != b"\x00\x0a\x00\x0a":
        return None
    tl = struct.unpack(">I", frame[6:10])[0]
    props = amqp_table(frame[10:10 + tl])
    p = 10 + tl
    mech = frame[p + 4:p + 4 + struct.unpack(">I", frame[p:p + 4])[0]].decode("latin-1")
    o = Out(host, port, props.get("product", "AMQP broker"))
    o.row.update(version=props.get("version", ""), exposure="AMQP 0-9-1", detail="mechanisms " + mech)
    if "ANONYMOUS" in mech.split():
        o.add("amqp-anonymous", "high", "AMQP broker accepts anonymous logins", "%s:%d offers the ANONYMOUS SASL mechanism (%s %s): "
              "clients connect without credentials as the anonymous_login_user." % (host, port, o.row["component"], o.row["version"]),
              {"mechanisms": mech}, "Remove ANONYMOUS from auth_mechanisms / unset anonymous_login_user.")
    return o


def t_openwire(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        data = recv_some(s, 8192)
    finally:
        s.close()
    if b"ActiveMQ" not in data[:20]:
        return None
    m = re.search(rb"ProviderVersion.{1,4}?(\d+\.\d+\.\d+)", data, re.S)
    ver = m.group(1).decode() if m else ""
    o = Out(host, port, "ActiveMQ OpenWire")
    o.row.update(version=ver, exposure="OpenWire")
    o.add("activemq-openwire", "info" if not ver else "low", "ActiveMQ OpenWire port reachable", "%s:%d is an ActiveMQ broker's OpenWire "
          "listener%s." % (host, port, " (ActiveMQ %s)" % ver if ver else ""), {"version": ver},
          "Restrict 61616 to the applications that use the broker.")
    if ver:
        o.versions("Apache ActiveMQ", ver, "activemq", "Update ActiveMQ (5.15.16 / 5.16.7 / 5.17.6 / 5.18.3 or later).")
    return o


def mqtt_len(n: int) -> bytes:
    out = b""
    while True:
        b, n = n % 128, n // 128
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def mqtt_read(s):
    h = recv_exact(s, 1)[0]
    mul, n = 1, 0
    while True:
        b = recv_exact(s, 1)[0]
        n += (b & 0x7F) * mul
        if not b & 0x80:
            break
        mul *= 128
    return h, recv_exact(s, n) if n else b""


def t_mqtt(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    cid = ("mwx" + os.urandom(4).hex()).encode()
    var = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", len(cid)) + cid
    version = ""
    try:
        s.sendall(b"\x10" + mqtt_len(len(var)) + var)
        h, body = mqtt_read(s)
        if h >> 4 != 2 or len(body) < 2:
            return None
        rc = body[1]
        if rc == 0:
            topic = b"$SYS/broker/version"
            sub = struct.pack(">H", 1) + struct.pack(">H", len(topic)) + topic + b"\x00"
            s.sendall(b"\x82" + mqtt_len(len(sub)) + sub)
            s.settimeout(min(args.timeout, 2.0))
            try:
                for _ in range(5):
                    h2, b2 = mqtt_read(s)
                    if h2 >> 4 == 3:
                        tl = struct.unpack(">H", b2[:2])[0]
                        version = b2[2 + tl:].decode("utf-8", "replace").strip()
                        break
            except (OSError, ConnectionError):
                pass
            try:
                s.sendall(b"\xe0\x00")
            except OSError:
                pass
    except (OSError, ConnectionError):
        return None
    finally:
        s.close()
    o = Out(host, port, "MQTT broker")
    o.row.update(version=version, exposure="anonymous" if rc == 0 else {4: "credentials required", 5: "not authorised"}.get(rc, "rc %d" % rc))
    if rc == 0:
        o.add("mqtt-anonymous", "high", "MQTT broker accepts anonymous clients", "%s:%d accepted a CONNECT without credentials%s: "
              "subscribing to '#' reads every message (telemetry, commands, sometimes credentials) and publishing controls whatever "
              "listens." % (host, port, " (%s)" % version if version else ""), {"version": version},
              "allow_anonymous false (Mosquitto) / require authentication and topic ACLs; TLS on 8883.")
    return o


def kafka_req(s, api: int, ver: int, body: bytes, corr: int) -> bytes:
    cid = b"middlewareexposure"
    msg = struct.pack(">hhi", api, ver, corr) + struct.pack(">h", len(cid)) + cid + body
    s.sendall(struct.pack(">i", len(msg)) + msg)
    n = struct.unpack(">i", recv_exact(s, 4))[0]
    return recv_exact(s, n)


def t_kafka(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        r = kafka_req(s, 18, 0, b"", 7)
        if struct.unpack(">i", r[:4])[0] != 7:
            return None
        o = Out(host, port, "Kafka broker")
        try:
            m = kafka_req(s, 3, 0, struct.pack(">i", 0), 8)
            i = 4
            nb = struct.unpack(">i", m[i:i + 4])[0]
            i += 4
            brokers = []
            for _ in range(nb):
                node = struct.unpack(">i", m[i:i + 4])[0]
                hl = struct.unpack(">h", m[i + 4:i + 6])[0]
                bh = m[i + 6:i + 6 + hl].decode()
                bp = struct.unpack(">i", m[i + 6 + hl:i + 10 + hl])[0]
                brokers.append("%s:%d" % (bh, bp))
                i += 10 + hl
            nt = struct.unpack(">i", m[i:i + 4])[0]
            i += 4
            topics = []
            for _ in range(nt):
                i += 2  # error code
                tl = struct.unpack(">h", m[i:i + 2])[0]
                topics.append(m[i + 2:i + 2 + tl].decode())
                i += 2 + tl
                np_ = struct.unpack(">i", m[i:i + 4])[0]
                i += 4
                for _ in range(np_):
                    i += 2 + 4 + 4
                    nr = struct.unpack(">i", m[i:i + 4])[0]
                    i += 4 + 4 * nr
                    ni = struct.unpack(">i", m[i:i + 4])[0]
                    i += 4 + 4 * ni
        except (OSError, ConnectionError, struct.error, UnicodeDecodeError):
            o.row["exposure"] = "SASL / TLS required"
            return o
        user = [t for t in topics if not t.startswith("__")]
        o.row.update(exposure="no authentication", detail="%d topics, brokers %s" % (len(user), ", ".join(brokers[:3])))
        o.add("kafka-no-auth", "high", "Kafka without authentication", "%s:%d answers Metadata without SASL: %d topics (%s) can be "
              "consumed and produced to by anyone; advertised brokers: %s." % (host, port, len(user), ", ".join(user[:10]) or "-",
                                                                                ", ".join(brokers[:5])),
              {"topics": user[:200], "brokers": brokers}, "Use SASL_SSL listeners with ACLs (authorizer.class.name) and close PLAINTEXT.")
        return o
    except (OSError, ConnectionError, struct.error):
        return None
    finally:
        s.close()


def t_zookeeper(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        s.sendall(b"srvr")
        txt = recv_some(s, 8192).decode("latin-1", "replace")
    finally:
        s.close()
    m = re.search(r"Zookeeper version: ([\d.]+)", txt)
    children = zk_children(host, port, args)
    if not m and "not in the whitelist" not in txt and "not executed" not in txt and children is None:
        return None
    o = Out(host, port, "ZooKeeper")
    o.row["version"] = m.group(1) if m else ""
    if children is not None:
        o.row.update(exposure="anonymous read", detail="/: " + ", ".join(children[:10]))
        o.add("zookeeper-open", "medium", "ZooKeeper readable without authentication", "%s:%d lets an unauthenticated session list "
              "znodes (/: %s). With the default world:anyone ACL, the configuration and coordination data of Kafka / Hadoop / "
              "SolrCloud stored there is readable and writable." % (host, port, ", ".join(children[:10])), {"root": children[:100]},
              "Enable SASL authentication and set ACLs on znodes (zookeeper.set.acl / skipACL=no); restrict 2181.")
    else:
        o.row["exposure"] = "4lw only"
    if m:
        o.row["detail"] = ", ".join(x for x in (o.row["detail"], "4lw srvr enabled") if x)
    return o


def zk_children(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        req = struct.pack(">iqiqi", 0, 0, 30000, 0, 16) + b"\x00" * 16 + b"\x00"
        s.sendall(struct.pack(">i", len(req)) + req)
        n = struct.unpack(">i", recv_exact(s, 4))[0]
        recv_exact(s, n)
        path = b"/"
        gc = struct.pack(">ii", 1, 8) + struct.pack(">i", len(path)) + path + b"\x00"
        s.sendall(struct.pack(">i", len(gc)) + gc)
        n = struct.unpack(">i", recv_exact(s, 4))[0]
        r = recv_exact(s, n)
        xid, zxid, err = struct.unpack(">iqi", r[:16])
        if err != 0:
            return None
        cnt = struct.unpack(">i", r[16:20])[0]
        out, i = [], 20
        for _ in range(max(0, min(cnt, 1000))):
            ln = struct.unpack(">i", r[i:i + 4])[0]
            out.append(r[i + 4:i + 4 + ln].decode("utf-8", "replace"))
            i += 4 + ln
        close = struct.pack(">ii", 2, -11)
        s.sendall(struct.pack(">i", len(close)) + close)
        return out
    except (OSError, ConnectionError, struct.error):
        return None
    finally:
        s.close()


def t_nats(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        line = recv_some(s, 8192, idle=0.5).decode("utf-8", "replace")
    finally:
        s.close()
    if not line.startswith("INFO "):
        return None
    try:
        info = json.loads(line[5:].split("\r\n", 1)[0])
    except ValueError:
        return None
    o = Out(host, port, "NATS")
    o.row.update(version=info.get("version", ""), exposure="auth required" if info.get("auth_required") else "no authentication",
                 detail="server %s%s" % (info.get("server_name") or info.get("server_id", "?")[:12], ", JetStream" if info.get("jetstream") else ""))
    if not info.get("auth_required"):
        o.add("nats-no-auth", "medium", "NATS without authentication", "%s:%d announces auth_required=false (NATS %s): any client can "
              "subscribe to every subject ('>') and publish." % (host, port, info.get("version")), {k: info.get(k) for k in
                                                                                                   ("version", "server_id", "tls_required", "jetstream")},
              "Configure authorization (users / nkeys / JWT accounts) and TLS.")
    return o


def mq_initial_data(channel: str = "SYSTEM.DEF.SVRCONN", fap: int = 6) -> bytes:
    """TSH (28 bytes, big-endian) + ID: the first segment an MQ client sends on a client channel (no MQCONN, no user)."""
    ident = (b"ID  " + struct.pack(">BBBBHHIII", fap, 0x25, 0, 0, 0, 50, 32760, 104857600, 999999999)
             + channel.encode().ljust(20) + struct.pack(">BBH", 0x00, 0, 819) + b" " * 48 + struct.pack(">IH", 300, 0))
    tsh = b"TSH " + struct.pack(">IBBBB", 28 + len(ident), 1, 0x01, 0x30, 0) + bytes(8) + struct.pack(">IHH", 0x111, 819, 0)
    return tsh + ident


MQ_SEGMENTS = {0x01: "INITIAL_DATA", 0x05: "STATUS_DATA", 0x08: "USERID_DATA", 0x0C: "HEARTBEAT"}


def t_ibmmq(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        s.sendall(mq_initial_data(args.mq_channel))
        data = recv_some(s, 4096, idle=1.0)
    finally:
        s.close()
    if len(data) < 28 or data[:3] != b"TSH":
        return None
    off = 36 if data[:4] == b"TSHM" else (32 if data[:4] == b"TSHC" else 28)
    segtype = data[9]
    o = Out(host, port, "IBM MQ")
    detail, qmgr, err = MQ_SEGMENTS.get(segtype, "segment 0x%02x" % segtype), "", 0
    body = data[off:]
    if segtype == 0x01 and body[:4] == b"ID  " and len(body) >= 96:
        err = 0                                           # IniErrFlags only report values the server lowered
        qmgr = body[48:96].decode("latin-1", "replace").strip(" \x00")
    elif segtype == 0x05 and len(body) >= 8:
        err = struct.unpack(">I", body[4:8])[0]
    o.row.update(exposure="channel %s %s" % (args.mq_channel, "answered" if segtype == 0x01 and not err else "refused / error"),
                 detail="%s%s" % (detail, ", queue manager " + qmgr if qmgr else ""))
    sev = "low" if segtype == 0x01 and not err else "info"     # CHLAUTH acts later (at the user flow), so this is exposure only
    o.add("ibmmq-svrconn", sev, "IBM MQ listener: %s %s" % (args.mq_channel, "accepts the initial handshake" if sev == "low" else
                                                            "reachable"),
          "%s:%d is an IBM MQ listener%s; the server-connection channel %s %s. Whether a client may then connect without a "
          "user depends on CHLAUTH / CONNAUTH, which this read-only check does not test (MQCONN is never sent)." % (
              host, port, " (queue manager %s)" % qmgr if qmgr else "", args.mq_channel,
              "completed the initial-data exchange" if sev == "low" else "answered with %s" % detail),
          {"segment": detail, "queue_manager": qmgr, "error_flags": err, "channel": args.mq_channel},
          "Block SYSTEM.* channels with CHLAUTH (the default since MQ 7.5 — check it was not disabled), require CONNAUTH and TLS "
          "on client channels, and restrict 1414.")
    return o


TCP_PROBES = {8009: t_ajp, 8010: t_ajp, 7001: t_weblogic_t3, 7002: t_weblogic_t3, 1099: t_rmi, 1098: t_rmi, 5672: t_amqp,
              61616: t_openwire, 1883: t_mqtt, 9092: t_kafka, 2181: t_zookeeper, 4222: t_nats, 1414: t_ibmmq}
TCP_SERVICES = {"ajp13": t_ajp, "ajp": t_ajp, "java-rmi": t_rmi, "rmiregistry": t_rmi, "amqp": t_amqp, "mqtt": t_mqtt,
                "kafka": t_kafka, "zookeeper": t_zookeeper, "nats": t_nats, "ibm-mqseries": t_ibmmq, "t3": t_weblogic_t3, "weblogic": t_weblogic_t3}
HTTP_PORTS = (8080, 8443, 8000, 8888, 9990, 4848, 9060, 9043, 15672, 8161, 8983, 8088, 6066, 8081, 7001, 7002, 9080, 9443, 5701)
DEFAULT_PORTS = sorted(set(TCP_PROBES) | set(HTTP_PORTS))


def audit(t: core.Target, args):
    try:
        s = socket.create_connection((t.host, t.port), timeout=CONNECT_TIMEOUT[0])
        s.close()
    except OSError:
        return None
    rows, findings = [], []
    tcp = TCP_SERVICES.get((t.service or "").lower()) or TCP_PROBES.get(t.port)
    if tcp and not args.http_only:
        try:
            o = tcp(t.host, t.port, args)
        except Exception as e:
            core.debug("%s:%d %s: %r" % (t.host, t.port, tcp.__name__, e))
            o = None
        if o:
            r, f = o.out()
            rows.append(r)
            findings += f
            if tcp is not t_weblogic_t3:  # WebLogic serves T3 and HTTP on one port
                return rows, findings
    w = Web(t.host, t.port, args.timeout)
    for name, fn in HTTP_PROBES:
        if args.only and name not in args.only:
            continue
        try:
            o = fn(w, args)
        except Exception as e:
            core.debug("%s:%d %s: %r" % (t.host, t.port, name, e))
            o = None
        if o:
            r, f = o.out()
            rows.append(r)
            findings += f
    seen, unique = set(), []
    for f in findings:  # e.g. WebLogic: T3 and the console on one port report the same CVEs
        if f.check not in seen:
            seen.add(f.check)
            unique.append(f)
    return (rows, unique) if rows else None


async def run(args) -> int:
    CONNECT_TIMEOUT[0] = args.connect_timeout
    targets = core.build_targets(args, services=("http", "https", "http-alt", "https-alt", "http-proxy") + tuple(TCP_SERVICES),
                                 ports=tuple(DEFAULT_PORTS))
    targets = core.with_ports(targets, args.ports or DEFAULT_PORTS)
    report = core.Report("middlewareexposure", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "ports")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("component", "COMPONENT"), ("version", "VERSION"), ("exposure", "EXPOSURE"),
           ("detail", "DETAIL")]


def parser():
    p = core.base_parser("middlewareexposure", "Middleware exposure: Tomcat manager / AJP (Ghostcat), JBoss invokers, WebLogic T3 / console, "
                         "GlassFish, Actuator, Jolokia, RMI, RabbitMQ, ActiveMQ, MQTT, Kafka, ZooKeeper, NATS, Solr, YARN, Spark, Flink. "
                         "Read-only requests.", __version__,
                         epilog="examples:\n  middlewareexposure 10.0.0.0/24\n  middlewareexposure --from portprobe.json -o mw.json\n"
                                "  middlewareexposure app01 -p 8080,8443,9000 --http-only")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports for targets without one (default: the usual middleware ports)")
    g.add_argument("--only", type=lambda s: [x.strip() for x in s.split(",") if x.strip()],
                   help="only these HTTP probes: " + ", ".join(n for n, _ in HTTP_PROBES))
    g.add_argument("--http-only", action="store_true", help="skip the binary protocol probes (AJP, T3, RMI, AMQP, ...)")
    g.add_argument("--mq-channel", default="SYSTEM.DEF.SVRCONN", help="IBM MQ server-connection channel for the initial handshake")
    g.add_argument("--connect-timeout", type=float, default=2.0, help="TCP connect timeout (default 2)")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
