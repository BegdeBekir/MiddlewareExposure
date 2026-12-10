# MiddlewareExposure

[![CI](https://github.com/BegdeBekir/MiddlewareExposure/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/MiddlewareExposure/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Audit the Java application servers, management endpoints and message brokers behind internal applications — Tomcat, JBoss / WildFly, WebLogic, GlassFish, WebSphere, Spring Boot Actuator, Jolokia, Java RMI, RabbitMQ, ActiveMQ, MQTT, Kafka, ZooKeeper, NATS, Solr, Hadoop YARN, Spark and Flink — for open management interfaces, unauthenticated brokers and the classic deserialization / RCE versions, with handshakes and read-only requests.**

![MiddlewareExposure — a real run](docs/demo.svg)

<sub>A real run, recorded for this README — where it ran is in the window title and under [Tested against](#tested-against).</sub>

**Binary protocols** (picked by port or by the service name from a port scan):

| Port | Protocol | What is learned |
|---|---|---|
| 8009 | AJP | CPing / CPong, then a forwarded request: no secret required → version from the error page → Ghostcat confirmed |
| 7001 | WebLogic T3 | `HELO:` version; T3 reachable (deserialization entry point); console and wls-wsat on the same port |
| 1099 | Java RMI | registry `list()`: bound names (`jmxrmi` = JMX connector) |
| 5672 | AMQP 0-9-1 | broker product / version, SASL mechanisms (ANONYMOUS) |
| 61616 | ActiveMQ OpenWire | `ProviderVersion` → CVE-2023-46604 |
| 1883 | MQTT | anonymous CONNECT accepted, `$SYS/broker/version` |
| 9092 | Kafka | ApiVersions + Metadata without SASL: topics and advertised brokers |
| 2181 | ZooKeeper | `srvr` version, anonymous `getChildren("/")` |
| 4222 | NATS | `INFO`: version, `auth_required` |

**HTTP components** (on every HTTP port given): Tomcat manager / host-manager / examples and version from the
404 page; JBoss `jmx-console`, `web-console`, `JMXInvokerServlet` / `EJBInvokerServlet`; WebLogic console and
`wls-wsat`; GlassFish / Payara and WebSphere admin consoles; Spring Boot Actuator (2.x `/actuator` links and 1.x
root endpoints: env, heapdump, jolokia, trace, gateway, shutdown — listed, never called); Jolokia; RabbitMQ and
ActiveMQ consoles; Solr admin API; YARN ResourceManager REST; Spark master and REST submission server; Flink.

Versions go through the shared end-of-life / CVE table (Ghostcat, ActiveMQ CVE-2023-46604, WebLogic CVE-2020-14882 /
CVE-2023-21839, Solr CVE-2019-17558, Flink CVE-2020-17519, ...). A CVE whose condition this tool *confirmed*
(Ghostcat on an AJP port that served a request without a secret) keeps its severity; one it cannot see (a WebLogic
patch level) is lowered one level and says so.

Everything is built in; no third-party package.

Step **42** of the pentest toolkit — see [the full list](#the-toolkit). How the tools fit together, and which steps of a pentest they deliberately leave to other tools: [Internal pentest usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/INTERNAL_PENTEST_USAGE.md) · [Wi-Fi usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/WIFI_USAGE.md) · [Recon & web usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/WEB_USAGE.md).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `hazelcast-rest-open` | high | Hazelcast REST API answers without authentication |
| `hazelcast-exposed` | low | Hazelcast member health endpoint reachable |
| `artemis-jolokia-open` | critical | ActiveMQ Artemis Jolokia without login |
| `ibmmq-svrconn` | low / info | IBM MQ listener: queue manager name from the initial-data exchange (no MQCONN) |
| `tomcat-cve-2020-1938` | critical | Ghostcat: AJP open without a secret on a vulnerable Tomcat |
| `tomcat-manager-open / tomcat-host-manager-open` | critical | Tomcat manager without authentication |
| `jboss-jmx-console / jboss-invoker-servlet` | critical | JBoss JMX console / invoker servlets |
| `actuator-heapdump / actuator-jolokia / actuator-gateway` | critical | Dangerous Actuator endpoints exposed |
| `jolokia-open` | critical | Jolokia JMX-HTTP bridge without authentication |
| `yarn-rest-open / spark-rest-submission` | critical | Unauthenticated job submission (code execution) |
| `rabbitmq-mgmt-open / activemq-console-open` | critical | Broker management without authentication |
| `*-cve-*` | per CVE | Version in a known CVE's range (ActiveMQ, WebLogic, Solr, Flink, GlassFish, Tomcat) |
| `tomcat-ajp-open` | high | AJP connector serves requests without a secret |
| `rmi-registry` | high / medium | Java RMI registry (high with a JMX connector bound) |
| `mqtt-anonymous / kafka-no-auth / amqp-anonymous` | high | Brokers accepting anonymous clients |
| `actuator-env / actuator-trace / actuator-shutdown` | high | Configuration, request traces, shutdown |
| `solr-no-auth / flink-dashboard-open / spark-master-open` | high | Unauthenticated data / compute consoles |
| `weblogic-wls-wsat / jboss-web-console / glassfish-admin-console` | high / medium | Admin components exposed |
| `tomcat-manager-exposed / weblogic-console / websphere-console` | medium | Admin login reachable from the network |
| `weblogic-t3-open` | medium | T3 protocol reachable |
| `zookeeper-open / nats-no-auth` | medium | Coordination / messaging without authentication |
| `*-eol` | medium | End-of-life release |
| `tomcat-examples / actuator-mappings` | low | Example apps, request mappings |
| `activemq-openwire` | low / info | OpenWire port reachable |

## How it works

* Each target port is first checked for its binary protocol (by port or service name); a recognised broker ends
  the port's audit, except WebLogic, whose console shares the T3 port. Then every HTTP component probe runs on
  the port (responses cached), so one Tomcat can yield Tomcat, Actuator and Jolokia rows.
* HTTP is tried first, HTTPS when the port speaks TLS (certificate not verified).
* Findings are deduplicated per port and check.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/MiddlewareExposure
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/MiddlewareExposure/releases/latest) and `pip install` it. Without installing: `python -m middlewareexposure …` from a checkout.

## Usage

```bash
# an application subnet
middlewareexposure 10.0.30.0/24

# ports from a port scan
middlewareexposure --from scan.json -o middleware.json

# web ports only, a few probes
middlewareexposure app01 -p 8080,8443 --only tomcat,actuator,jolokia

# skip the binary protocols
middlewareexposure 10.0.30.0/24 --http-only
```

Example output (from the [test lab](#tested-against)):

```text
HOST        PORT   COMPONENT             VERSION                  EXPOSURE                         DETAIL
----------  -----  --------------------  -----------------------  -------------------------------  -----------------------------------------
10.77.0.20  8009   Tomcat AJP            9.0.30                   AJP open
10.77.0.20  7001   WebLogic T3           12.2.1.3.0               T3 open
10.77.0.20  7001   WebLogic console      12.2.1.3.0               console, wls-wsat
10.77.0.20  1099   Java RMI registry                              registry                         bound: jmxrmi, FileService
10.77.0.20  61616  ActiveMQ OpenWire     5.15.9                   OpenWire
10.77.0.20  1883   MQTT broker           mosquitto version 1.6.9  anonymous
10.77.0.20  9092   Kafka broker                                   no authentication                2 topics, brokers kafka01.corp.local:9092
10.77.0.20  8080   Spring Boot Actuator                           env, health, heapdump, jolokia…
10.77.0.20  8080   Jolokia               1.6.2                    JMX over HTTP                    tomcat 9.0.30
10.77.0.20  8983   Apache Solr           8.2.0                    admin API open                   2 cores
10.77.0.20  9080   JBoss / WildFly       5.0                      jmx-console, JMXInvokerServlet
10.77.0.42  8080   Apache Tomcat         8.5.100                  manager

SEVERITY  TARGET            FINDING
--------  ----------------  --------------------------------------------------------------------------------------------------------------
CRITICAL  10.77.0.20:8009   Apache Tomcat 9.0.30: Ghostcat: AJP connector file read / inclusion (port 8009) (CVE-2020-1938)
CRITICAL  10.77.0.20:8080   Spring Boot Actuator /heapdump exposed
CRITICAL  10.77.0.20:8080   Spring Boot Actuator /jolokia exposed
CRITICAL  10.77.0.20:8080   Jolokia JMX-HTTP bridge without authentication
CRITICAL  10.77.0.20:8983   Apache Solr 8.2.0: Velocity template injection: RCE when the config API is reachable (CVE-2019-17558)
CRITICAL  10.77.0.20:9080   JBoss JMX console without authentication
CRITICAL  10.77.0.20:9080   JBoss JMXInvokerServlet reachable
CRITICAL  10.77.0.20:61616  Apache ActiveMQ 5.15.9: OpenWire ClassInfo deserialization: unauthenticated RCE (CVE-2023-46604)
HIGH      10.77.0.20:1099   Java RMI registry reachable
HIGH      10.77.0.20:1883   MQTT broker accepts anonymous clients
HIGH      10.77.0.20:7001   Oracle WebLogic 12.2.1.3: Console authentication bypass (with CVE-2020-14883): unauthenticated RCE (CVE-2020-…
HIGH      10.77.0.20:7001   WebLogic wls-wsat component exposed
HIGH      10.77.0.20:8009   Tomcat AJP connector reachable without a secret
HIGH      10.77.0.20:8080   Spring Boot Actuator /env exposed
HIGH      10.77.0.20:8080   Spring Boot Actuator /shutdown exposed
HIGH      10.77.0.20:8983   Apache Solr admin API without authentication
HIGH      10.77.0.20:9092   Kafka without authentication
MEDIUM    10.77.0.20:7001   WebLogic T3 protocol reachable
MEDIUM    10.77.0.20:7001   Oracle WebLogic 12.2.1.3: T3 / IIOP JNDI lookup: unauthenticated RCE (CVE-2023-21839)
MEDIUM    10.77.0.20:7001   WebLogic administration console reachable
MEDIUM    10.77.0.20:8983   End-of-life Apache Solr 8.2.0
MEDIUM    10.77.0.20:61616  End-of-life Apache ActiveMQ 5.15.9
MEDIUM    10.77.0.42:8080   Tomcat manager reachable from the network
MEDIUM    10.77.0.42:8080   End-of-life Apache Tomcat 8.5.100
LOW       10.77.0.20:8080   Spring Boot Actuator /mappings exposed
LOW       10.77.0.20:61616  ActiveMQ OpenWire port reachable
```

### Tool options

| Option | Meaning |
|---|---|
| `--mq-channel NAME` | server-connection channel for the IBM MQ initial handshake (default SYSTEM.DEF.SVRCONN) |
| `-p, --ports` | ports for targets without one (default: the usual middleware ports) |
| `--only` | only these HTTP probes: tomcat, jboss, weblogic, glassfish, websphere, actuator, jolokia, rabbitmq-mgmt, activemq-console, solr, yarn, spark, flink |
| `--http-only` | skip the binary protocol probes |
| `--connect-timeout` | TCP connect timeout (default 2) |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.30.0/24 -o scan.json
middlewareexposure --from scan.json -o middleware.json
devopsexposure --from scan.json         # CI/CD and orchestration on the same hosts
defaultlogin --from scan.json --i-have-permission   # opt-in: Tomcat manager / console default passwords
```

## Safety

Handshakes and read-only requests: AJP CPing and one forwarded GET of a random missing page, the T3 hello, RMI registry list(), AMQP / OpenWire / NATS greetings, an MQTT CONNECT and a SUBSCRIBE to $SYS/broker/version (then DISCONNECT), Kafka ApiVersions / Metadata, ZooKeeper srvr / getChildren("/"), and HTTP GETs (HEAD for heapdump and logfile). Nothing is deployed, published, consumed, submitted or shut down; Actuator shutdown and gateway are reported from the link list without being called.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against the real Tomcat 8.5 container (manager reachable) and a stub on fs1 for AJP (Tomcat 9.0.30, no secret), WebLogic 12.2.1.3 T3 + console, RMI with jmxrmi, RabbitMQ, ActiveMQ 5.15.9, Mosquitto, Kafka, ZooKeeper, NATS, Actuator + Jolokia, Solr 8.2, YARN, GlassFish 4.1, JBoss 5, Flink and Spark; the test suite adds hardened variants (AJP secret, SASL Kafka, MQTT not authorised, NATS auth) and checks that no binary probe misreads an HTTP server.

## The toolkit

One tool per step of a penetration test — internal network and Active Directory, Wi-Fi and BLE, external recon and web applications. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation. Workflow guides and the hub: [BegdeBekir/PentestToolkit](https://github.com/BegdeBekir/PentestToolkit).

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 3 | [SegmentCheck](https://github.com/BegdeBekir/SegmentCheck) | Does the network segmentation hold from where you stand? Zone-by-zone reachability evidence — open, reset, dropped or router-rejected per port, with sampling for large ranges, allowed flows and opt-in egress checks |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints with Extended Protection verified, SQL Server |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |
| 31 | [TLSAudit](https://github.com/BegdeBekir/TLSAudit) | TLS / SSL audit: SSLv2/v3, TLS 1.0/1.1, weak suites, weak DH, CRIME, renegotiation, fallback SCSV, certificates — direct and STARTTLS |
| 32 | [SSHAudit](https://github.com/BegdeBekir/SSHAudit) | SSH server audit: weak algorithms, Terrapin, weak / DSA / cloned host keys, password and 'none' auth, CVEs |
| 33 | [CleartextAudit](https://github.com/BegdeBekir/CleartextAudit) | Services that take passwords in clear text: Telnet, r-services, FTP, mail before STARTTLS, HTTP Basic / forms, LDAP simple bind |
| 34 | [FTPAudit](https://github.com/BegdeBekir/FTPAudit) | FTP audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, backdoored / vulnerable versions |
| 35 | [NFSAudit](https://github.com/BegdeBekir/NFSAudit) | NFS / ONC RPC audit: exports and who may mount them, root_squash, world-writable exports, exposed files, NIS, legacy RPC daemons |
| 36 | [RemoteAccessAudit](https://github.com/BegdeBekir/RemoteAccessAudit) | Remote-control exposure: VNC without / with weak auth, open X11 displays, Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare |
| 37 | [SMTPAudit](https://github.com/BegdeBekir/SMTPAudit) | Mail server audit: open relay (no DATA ever sent), VRFY / EXPN / RCPT user enumeration, internal spoofing, STARTTLS, NTLM leak, CVEs |
| 38 | [NTPAudit](https://github.com/BegdeBekir/NTPAudit) | NTP server audit: time source and clock offset, mode 6 READVAR, MONLIST amplification (CVE-2013-5211), ntpd CVEs |
| 39 | [PrinterAudit](https://github.com/BegdeBekir/PrinterAudit) | Printer and print server audit: raw / PJL port and file system, IPP job and owner disclosure, CUPS admin and CVEs, LPD |
| 40 | [DBExposure](https://github.com/BegdeBekir/DBExposure) | Database exposure: unauthenticated Redis (incl. TLS and Sentinel) / MongoDB / Neo4j / Elasticsearch / CouchDB / Cassandra / ClickHouse / InfluxDB / Memcached, PostgreSQL trust, missing TLS, SQL Server / Oracle versions |
| 41 | [DevOpsExposure](https://github.com/BegdeBekir/DevOpsExposure) | DevOps exposure: open Docker API and registries, anonymous Kubernetes API / kubelet / etcd, Consul, Nomad, Vault, Jenkins, Jupyter, Portainer and more |
| 42 | **MiddlewareExposure** | Middleware exposure: Tomcat manager and AJP (Ghostcat), JBoss invokers, WebLogic T3, Actuator / Jolokia, RMI, ActiveMQ, Kafka, MQTT, ZooKeeper, Solr, YARN, Spark, Flink |
| 43 | [WebInventory](https://github.com/BegdeBekir/WebInventory) | Web inventory: status, title, server, technology, auth and favicon hash for every web port, plus versions / CVEs, NTLM name leak, WebDAV, TRACE, listings and .git / .env / server-status leaks |
| 44 | [PanelHunter](https://github.com/BegdeBekir/PanelHunter) | Find management and admin web interfaces — BMCs, hypervisors, firewalls, network and storage devices, database admin tools, app-server managers, monitoring and remote-admin consoles — with version, login type, open and clear-text logins and known critical versions |
| 45 | [DefaultLogin](https://github.com/BegdeBekir/DefaultLogin) | Opt-in check of documented vendor default credentials — Tomcat Manager, Jenkins, Grafana, Zabbix, SonarQube, Nexus, RabbitMQ, ActiveMQ, Elasticsearch, BMCs over Redfish, MySQL, PostgreSQL, SQL Server, Redis, FTP and Telnet devices — with hard caps on attempts |
| 46 | [ACLAudit](https://github.com/BegdeBekir/ACLAudit) | Active Directory ACL attack paths — DCSync rights, control of the domain, AdminSDHolder, tier-0 groups / users / DCs, writable GPOs and gPLink, broad groups with control, non-admin owners and gMSA readers — marking the ones the audit account can use now |
| 47 | [TrustAudit](https://github.com/BegdeBekir/TrustAudit) | Active Directory trusts and what crosses them — SID filtering, SID history over forest trusts, TGT delegation, selective authentication, RC4 trust keys, stale trusts, foreign principals in admin groups and SID-history backdoors |
| 48 | [Pre2kAudit](https://github.com/BegdeBekir/Pre2kAudit) | Pre-Windows 2000 computer accounts whose password is their own name, computers still flagged PASSWD_NOTREQD, and the Pre-Windows 2000 Compatible Access group — with optional one-shot Kerberos verification |
| 49 | [DCVulnCheck](https://github.com/BegdeBekir/DCVulnCheck) | Domain controller weaknesses in one pass — noPac, BadSuccessor, end-of-life DCs, RODC credential caching, fake or leftover DCs, and the security policy that really applies to the DCs (ZeroLogon exemptions, NTLMv1, LM hashes, anonymous access, dangerous user rights) |
| 50 | [ADIDNSAudit](https://github.com/BegdeBekir/ADIDNSAudit) | Active Directory-integrated DNS as an attack surface — non-secure dynamic updates, who may add records (wildcard / WPAD spoofing over LDAP), existing wildcard and WPAD records and their owners, records ordinary accounts can repoint, DnsUpdateProxy and zone permissions |
| 51 | [SCCMAudit](https://github.com/BegdeBekir/SCCMAudit) | Configuration Manager (SCCM / MECM) attack surface — AD publication and who can write it, management point version and CVE-2024-43468, anonymous distribution points, the AdminService relay target, PXE, SMB signing on site systems and SCCM accounts that are domain admins |
| 52 | [UserEnum](https://github.com/BegdeBekir/UserEnum) | What a domain controller reveals about its accounts to someone without credentials — SAMR null sessions, LSA RID cycling, anonymous LDAP, the password / lockout policy, quiet name checks with CLDAP pings, and AS-REP roastable accounts — plus a clean user list for the next tool |
| 53 | [SMBVulnCheck](https://github.com/BegdeBekir/SMBVulnCheck) | The well-known unauthenticated SMB server bugs — MS17-010, a DoublePulsar implant already in place, SMBGhost / SMBleed exposure and vulnerable or unsupported Samba releases — tested the read-only way |
| 54 | [ExchangeAudit](https://github.com/BegdeBekir/ExchangeAudit) | On-premises Exchange from the inside, without credentials — the exact build, end of support, the ProxyLogon / ProxyShell / ProxyNotShell fix level, Extended Protection, Basic authentication left on and what Exchange leaks |
| 55 | [L2Audit](https://github.com/BegdeBekir/L2Audit) | What the switch port gives away, by listening only — DTP trunk negotiation (VLAN hopping), voice VLANs, VTP, spanning-tree root priority, HSRP / VRRP / GLBP without real authentication, OSPF / EIGRP / RIP open to route injection, and CDP / LLDP device disclosure |
| 56 | [VirtAudit](https://github.com/BegdeBekir/VirtAudit) | The hypervisor layer without credentials — exact ESXi / vCenter builds from the vSphere API, end of support, OpenSLP (ESXiArgs), the vCenter DCERPC overflow, the 'ESX Admins' bypass, ESXi services that should be off, and Proxmox VE, Hyper-V, XenServer and Nutanix |
| 57 | [BackupExposure](https://github.com/BegdeBekir/BackupExposure) | The backup infrastructure as the user network sees it, without credentials — rsync modules anyone can download, Veeam service ports, NDMP agents, backup consoles with known pre-auth bugs and agent / media-server ports |
| 58 | [StorageAudit](https://github.com/BegdeBekir/StorageAudit) | Storage reachable from a normal host, without credentials — iSCSI targets that accept logins without CHAP (whole disks, often VM datastores), targets protected only by an initiator name, AFP servers with guest or clear-text logins, and NAS management interfaces with what they leak |
| 59 | [CameraAudit](https://github.com/BegdeBekir/CameraAudit) | IP cameras, NVRs and DVRs on the internal network, without credentials — RTSP streams and snapshots anyone can view, ONVIF with authentication off (user list readable), Basic auth on RTSP, XiongMai DVRIP, old Hikvision firmware |
| 60 | [ICSAudit](https://github.com/BegdeBekir/ICSAudit) | PLCs, RTUs and building-automation controllers reachable from the IT network, identified read-only — Modbus, Siemens S7, EtherNet/IP, BACnet, Omron FINS, IEC 104, DNP3, Niagara Fox |
| 61 | [HostConfigAudit](https://github.com/BegdeBekir/HostConfigAudit) | Credentialed Windows host review over SMB — LSA protection, WDigest, NTLMv1, LLMNR, SMB1 / signing, UAC, RDP NLA, auto-logon password, unquoted service paths, local admins |
| 62 | [LinuxAudit](https://github.com/BegdeBekir/LinuxAudit) | Credentialed, read-only Linux review over SSH — sudo rules, SUID / capabilities, root-equivalent groups, shadow / passwd permissions, cron, NFS, sshd, EOL distribution, pending updates |
| 63 | [HybridIdentityAudit](https://github.com/BegdeBekir/HybridIdentityAudit) | On-premises side of hybrid AD / Microsoft Entra ID — Entra Connect sync accounts and DCSync, Seamless SSO key age, cloud Kerberos trust, AD FS, hybrid-join tenant |
| 64 | [ConfigAudit](https://github.com/BegdeBekir/ConfigAudit) | Offline review of switch, router and firewall configurations — Cisco IOS / NX-OS / ASA, Junos, FortiGate, PAN-OS, MikroTik, ProCurve |
| 65 | [CleartextSniff](https://github.com/BegdeBekir/CleartextSniff) | Credentials and sessions that cross the network in clear text — FTP, Telnet, HTTP Basic and login forms, POP3, IMAP, SMTP AUTH, LDAP simple binds, SNMP communities, TFTP — from a live capture or a pcap, passively |
| 66 | [WiFiSurvey](https://github.com/BegdeBekir/WiFiSurvey) | Every wireless network in range — band, channel, width, 802.11a/b/g/n/ac/ax/be generation, security, PMF, WPS, roaming, vendor, clients |
| 67 | [WiFiCrypto](https://github.com/BegdeBekir/WiFiCrypto) | Wireless encryption judged from beacons — WEP, open, WPA1 / TKIP, WPA2-PSK, PMF off / optional, WPA3 transition mode, SAE without H2E, OWE |
| 68 | [WPSAudit](https://github.com/BegdeBekir/WPSAudit) | Wi-Fi Protected Setup as announced — PIN methods open to brute force / Pixie-Dust, WPS 1.0, unconfigured devices, open push-button windows, device disclosure |
| 69 | [EnterpriseWiFiAudit](https://github.com/BegdeBekir/EnterpriseWiFiAudit) | WPA2/WPA3-Enterprise (802.1X) — cleartext outer identities, EAP-MD5 / LEAP, the RADIUS certificate (self-signed, default, expired, weak, public CA), legacy TLS; optional RADIUS probe |
| 70 | [RogueAPDetect](https://github.com/BegdeBekir/RogueAPDetect) | Rogue access points — evil twins of corporate SSIDs, unknown BSSIDs / vendors against an allowlist, look-alike names, karma / MANA devices, hotspots, ad-hoc networks |
| 71 | [ClientProbeAudit](https://github.com/BegdeBekir/ClientProbeAudit) | What wireless clients give away — remembered networks, probes for open networks (karma / evil-twin bait), hidden SSIDs revealed, real MAC addresses, clients on open / WEP networks |
| 72 | [WiFiAttackDetect](https://github.com/BegdeBekir/WiFiAttackDetect) | Passive wireless intrusion detection — deauthentication floods, spoofed deauth on PMF networks, auth / association floods, beacon floods, cloned BSSIDs, karma, channel-switch abuse |
| 73 | [WLANProfileAudit](https://github.com/BegdeBekir/WLANProfileAudit) | Client Wi-Fi profile review — Windows netsh XML, NetworkManager, wpa_supplicant, Apple mobileconfig: 802.1X server validation, weak EAP, open auto-join, WEP / TKIP, hidden networks, keys in clear text |
| 74 | [WiFiPolicy](https://github.com/BegdeBekir/WiFiPolicy) | Checks the wireless networks in the air against your Wi-Fi policy — allowed security per SSID, PMF, bands, hidden, WPS, allowed access points, forbidden names |
| 75 | [WiFiBaseline](https://github.com/BegdeBekir/WiFiBaseline) | Saves a baseline of the access points in range and reports what changed since — new APs announcing your SSIDs, new / vanished networks, weaker security, WPS switched on, renamed BSSIDs |
| 76 | [WiFiMap](https://github.com/BegdeBekir/WiFiMap) | Joins captures from several locations into one map — where each access point is heard and how strongly: leakage outside the premises, coverage gaps, APs heard only outside |
| 77 | [WiFiTimeline](https://github.com/BegdeBekir/WiFiTimeline) | Time-ordered events from a wireless capture — APs appearing / going silent, SSID / security / channel changes, client auth, association, roaming, deauthentication reasons, handshake starts |
| 78 | [NACAudit](https://github.com/BegdeBekir/NACAudit) | Wired port access control — no 802.1X, network access before authentication (fail-open), weak EAP methods, no MACsec |
| 79 | [VoIPAudit](https://github.com/BegdeBekir/VoIPAudit) | VoIP / SIP — clear-text SIP, registration without authentication, readable IP-phone provisioning files with passwords, unencrypted RTP |
| 80 | [GuestNetAudit](https://github.com/BegdeBekir/GuestNetAudit) | Guest / visitor network separation — client isolation, internal hosts reachable, gateway management, internal DNS, captive portal bypass |
| 81 | [BLEAudit](https://github.com/BegdeBekir/BLEAudit) | Passive Bluetooth Low Energy inventory — factory-named modules, DFU mode, locks / medical / building devices, trackable fixed addresses, trackers, Eddystone URLs, HID devices |
| 82 | [SubdomainHunt](https://github.com/BegdeBekir/SubdomainHunt) | Subdomain discovery without API keys — certificate transparency, web archives, passive DNS, zone transfer, NSEC walking, brute force and permutations, wildcard-aware, with a web probe |
| 83 | [TakeoverCheck](https://github.com/BegdeBekir/TakeoverCheck) | Subdomain takeover — dangling CNAMEs to 50+ cloud / SaaS services, CNAMEs and name servers on unregistered domains, NS delegations nobody serves, dangling MX, SPF includes of unregistered domains |
| 84 | [AssetDiscovery](https://github.com/BegdeBekir/AssetDiscovery) | Organisation footprint — ASNs and announced prefixes, who hosts every address (own range, AWS, Azure, Google, Cloudflare…), related domains from certificates, reverse DNS of own ranges |
| 85 | [URLHarvest](https://github.com/BegdeBekir/URLHarvest) | Every URL the internet remembers for a domain (Wayback, Common Crawl, OTX, urlscan) — secrets in URLs, archived backups and dumps, API versions, admin paths, parameters by vulnerability class |
| 86 | [CloudBucketHunt](https://github.com/BegdeBekir/CloudBucketHunt) | Storage buckets of an organisation on AWS S3, Google Cloud Storage and Azure Blob — which exist, which list publicly, what sensitive objects they expose; opt-in write test |
| 87 | [CodeLeakHunt](https://github.com/BegdeBekir/CodeLeakHunt) | An organisation's secrets in public GitHub code — code search for its domains and internal host names with credential keywords, secret patterns in the matches (masked), its public repositories |
| 88 | [WebPosture](https://github.com/BegdeBekir/WebPosture) | Security posture of many web sites at once — HTTPS / HSTS, certificate and legacy TLS, security headers, cookie flags, CORS, HTTP methods, Host-header injection, verbose errors, version disclosure — one graded row per site |
| 89 | [ContentHunter](https://github.com/BegdeBekir/ContentHunter) | Web content discovery and client-side analysis — crawl, JavaScript endpoints / secrets / internal hosts / source maps, 90 high-value files with soft-404 calibration (.git, .env, dumps, backups, actuator, debug pages, listings) |
| 90 | [APIAuthz](https://github.com/BegdeBekir/APIAuthz) | REST API authorisation tests — unauthenticated access, BOLA / IDOR across users, admin functions for ordinary users, JWT alg none / unverified signatures, sensitive response fields, SQL errors; read-only unless asked |
| 91 | [FindingsCorrelate](https://github.com/BegdeBekir/FindingsCorrelate) | Joins the toolkit's JSON reports — deduplicates, scores every host and finds attack chains that need several findings together (NTLM relay, ESC8, unconstrained delegation + coercion, credential reuse …) |
| 92 | [PentestRunner](https://github.com/BegdeBekir/PentestRunner) | Runs the whole toolkit in pentest order with one command — discovery, every network / AD tool, credentialed host reviews, listeners, Wi-Fi, BLE, offline files, guest, external recon and web — then correlates the results |

## License

MIT — see [LICENSE](LICENSE).
