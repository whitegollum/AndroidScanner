# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WGnetAudit contributors
"""
Genera la base de firmas de servicios de WGnetAudit (SPEC-001 §7.4, FR-FP-01).

Base propia: NO deriva de nmap-service-probes (R-01). Cada firma lleva un `example`
que el test de regresión comprueba contra su propio patrón.

Uso:  python tools/gen_signatures.py
Salida: scan/fingerprint/src/main/resources/com/wgnetaudit/scan/fingerprint/services.v1.json
"""
import json
import os
import re

VERSION = 1
OUT = os.path.join(os.path.dirname(__file__), "..", "scan", "fingerprint", "src", "main", "resources",
                   "com", "wgnetaudit", "scan", "fingerprint", "services.v1.json")

HTTP_PORTS = [80, 81, 443, 631, 1400, 2375, 3000, 4443, 5000, 5001, 5601, 7000, 7547, 8000, 8006, 8008, 8060,
              8080, 8081, 8088, 8089, 8123, 8181, 8200, 8443, 8888, 8899, 9000, 9090, 9200, 9443, 9999, 10000,
              32400, 49152, 49153, 52869]


def m(service, pattern, example, product=None, version=None, extra=None, os_=None, device=None, cpe=None,
      confidence="HIGH", ignore_case=False, next_probe=None):
    d = {"service": service, "pattern": pattern, "example": example}
    for k, v in (("product", product), ("version", version), ("extraInfo", extra), ("os", os_),
                 ("deviceType", device), ("cpe", cpe), ("next", next_probe)):
        if v is not None:
            d[k] = v
    if confidence != "HIGH":
        d["confidence"] = confidence
    if ignore_case:
        d["ignoreCase"] = True
    return d


def cpe(vendor, product, version="$1"):
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def srv(header_value):
    """Patrón de cabecera HTTP Server."""
    return r"(?m)^Server: " + header_value


def title(text):
    return r"(?is)<title>[^<]*" + text


H = "HTTP/1.1 200 OK\r\n"

# --- Sonda nula: lo que el servicio envía al conectar ------------------------------------------
banner = [
    # SSH
    m("ssh", r"^SSH-[\d.]+-OpenSSH_([\d.]+)(p\d+)?[ -]Ubuntu", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
      "OpenSSH", "$1$2", os_="Ubuntu Linux", cpe=cpe("openbsd", "openssh", "$1")),
    m("ssh", r"^SSH-[\d.]+-OpenSSH_([\d.]+)(p\d+)?[ -]Debian", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n",
      "OpenSSH", "$1$2", os_="Debian Linux", cpe=cpe("openbsd", "openssh", "$1")),
    m("ssh", r"^SSH-[\d.]+-OpenSSH_([\d.]+)(p\d+)?[ -]?Raspbian", "SSH-2.0-OpenSSH_7.9p1 Raspbian-10+deb10u2\r\n",
      "OpenSSH", "$1$2", os_="Raspberry Pi OS", cpe=cpe("openbsd", "openssh", "$1")),
    m("ssh", r"^SSH-[\d.]+-OpenSSH_([\d.]+)(p\d+)? FreeBSD", "SSH-2.0-OpenSSH_9.3 FreeBSD-20230719\r\n",
      "OpenSSH", "$1$2", os_="FreeBSD", cpe=cpe("openbsd", "openssh", "$1")),
    m("ssh", r"^SSH-[\d.]+-OpenSSH_for_Windows_([\d.]+)", "SSH-2.0-OpenSSH_for_Windows_8.1\r\n",
      "OpenSSH for Windows", "$1", os_="Windows", cpe=cpe("openbsd", "openssh", "$1")),
    m("ssh", r"^SSH-[\d.]+-OpenSSH_([\d.]+)(p\d+)?", "SSH-2.0-OpenSSH_8.4\r\n",
      "OpenSSH", "$1$2", cpe=cpe("openbsd", "openssh", "$1")),
    m("ssh", r"^SSH-[\d.]+-dropbear_([\d.]+)", "SSH-2.0-dropbear_2020.81\r\n",
      "Dropbear SSH", "$1", os_="Linux (embebido)", cpe=cpe("dropbear_ssh_project", "dropbear_ssh")),
    m("ssh", r"^SSH-[\d.]+-dropbear", "SSH-2.0-dropbear\r\n", "Dropbear SSH", os_="Linux (embebido)",
      confidence="MEDIUM"),
    m("ssh", r"^SSH-[\d.]+-ROSSSH", "SSH-2.0-ROSSSH\r\n", "MikroTik RouterOS sshd", os_="RouterOS", device="ROUTER"),
    m("ssh", r"^SSH-[\d.]+-Cisco-([\d.]+)", "SSH-2.0-Cisco-1.25\r\n", "Cisco SSH", "$1", os_="Cisco IOS",
      device="ROUTER"),
    m("ssh", r"^SSH-[\d.]+-libssh[_-]([\d.]+)", "SSH-2.0-libssh_0.9.6\r\n", "libssh", "$1",
      cpe=cpe("libssh", "libssh")),
    m("ssh", r"^SSH-[\d.]+-(?:AsyncSSH|Paramiko)_([\d.]+)", "SSH-2.0-paramiko_3.4.0\r\n", "Paramiko/AsyncSSH", "$1",
      ignore_case=True, confidence="MEDIUM"),
    m("ssh", r"^SSH-[\d.]+-([^\s\r\n]+)", "SSH-2.0-mod_sftp\r\n", "$1", confidence="MEDIUM"),
    # FTP
    m("ftp", r"^220[ -].*\(vsFTPd ([\d.]+)\)", "220 (vsFTPd 3.0.3)\r\n", "vsftpd", "$1", cpe=cpe("beasts", "vsftpd")),
    m("ftp", r"^220[ -]ProFTPD ([\d.]+[a-z]?)", "220 ProFTPD 1.3.6 Server (Debian) [::ffff:192.168.1.6]\r\n",
      "ProFTPD", "$1", cpe=cpe("proftpd", "proftpd")),
    m("ftp", r"^220[ -].*Pure-FTPd", "220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------\r\n", "Pure-FTPd",
      confidence="MEDIUM"),
    m("ftp", r"^220[ -].*FileZilla Server(?: version)? ([\d.]+)", "220-FileZilla Server 1.7.3\r\n",
      "FileZilla Server", "$1", os_="Windows", cpe=cpe("filezilla-project", "filezilla_server")),
    m("ftp", r"^220[ -]Microsoft FTP Service", "220 Microsoft FTP Service\r\n", "Microsoft ftpd", os_="Windows",
      cpe="cpe:2.3:a:microsoft:internet_information_services:*:*:*:*:*:*:*:*", confidence="MEDIUM"),
    m("ftp", r"^220[ -].*bftpd ([\d.]+)", "220 bftpd 5.7 at 192.168.1.1 ready.\r\n", "bftpd", "$1",
      device="ROUTER", cpe=cpe("bftpd_project", "bftpd")),
    m("ftp", r"^220[ -].*GNU inetutils ([\d.]+)", "220 nas FTP server (GNU inetutils 2.0) ready.\r\n",
      "GNU inetutils ftpd", "$1", cpe=cpe("gnu", "inetutils")),
    m("ftp", r"^220[ -]Synology FTP server", "220 Synology FTP server ready.\r\n", "Synology DSM ftpd", device="NAS"),
    m("ftp", r"^220[ -]FRITZ!Box", "220 FRITZ!Box7590 FTP server ready.\r\n", "AVM FRITZ!Box ftpd", device="ROUTER"),
    m("ftp", r"^220[ -]", "220 Welcome\r\n", confidence="LOW"),
    # SMTP / POP3 / IMAP
    m("smtp", r"^220 \S+ ESMTP Postfix", "220 mail.local ESMTP Postfix (Debian/GNU)\r\n", "Postfix",
      cpe="cpe:2.3:a:postfix:postfix:*:*:*:*:*:*:*:*", confidence="MEDIUM"),
    m("smtp", r"^220 .*Exim ([\d.]+)", "220 mail ESMTP Exim 4.96 Mon, 01 Jan 2026 10:00:00 +0000\r\n", "Exim", "$1",
      cpe=cpe("exim", "exim")),
    m("smtp", r"^220 .*Microsoft ESMTP MAIL Service", "220 srv Microsoft ESMTP MAIL Service ready\r\n",
      "Microsoft SMTP", os_="Windows", confidence="MEDIUM"),
    m("smtp", r"^220 .*E?SMTP", "220 router SMTP ready\r\n", confidence="LOW"),
    m("pop3", r"^\+OK Dovecot", "+OK Dovecot (Debian) ready.\r\n", "Dovecot pop3d",
      cpe="cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*", confidence="MEDIUM"),
    m("imap", r"^\* OK .*Dovecot", "* OK [CAPABILITY IMAP4rev1] Dovecot (Debian) ready.\r\n", "Dovecot imapd",
      cpe="cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*", confidence="MEDIUM"),
    m("pop3", r"^\+OK ", "+OK POP3 ready\r\n", confidence="LOW"),
    m("imap", r"^\* OK ", "* OK IMAP4 ready\r\n", confidence="LOW"),
    # Telnet (los bytes IAC 0xFF se conservan)
    m("telnet", r"(?s)BusyBox v([\d.]+)", "\xff\xfd\x01\xff\xfd\x1f\r\nBusyBox v1.31.1 (2023-01-01) built-in shell\r\nlogin: ",
      "BusyBox telnetd", "$1", os_="Linux (embebido)", cpe=cpe("busybox", "busybox")),
    m("telnet", r"(?s)MikroTik", "\xff\xfd\x18\xff\xfd\x20MikroTik v6.49.10\r\nLogin: ", "MikroTik RouterOS telnetd",
      os_="RouterOS", device="ROUTER"),
    m("telnet", r"^\xff[\xfb-\xfe]", "\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23", confidence="MEDIUM"),
    m("telnet", r"(?is)^.{0,200}(?:login|username|password)\s*:", "\r\nRouter login: ", confidence="MEDIUM"),
    # Bases de datos
    m("mysql", r"(?s)^.{4}\x0a5\.5\.5-([\d.]+)-MariaDB", "\x5b\x00\x00\x00\x0a5.5.5-10.11.6-MariaDB-0+deb12u1\x00",
      "MariaDB", "$1", cpe=cpe("mariadb", "mariadb")),
    m("mysql", r"(?s)^.{4}\x0a([\d.]+)-MariaDB", "\x4a\x00\x00\x00\x0a11.4.2-MariaDB\x00", "MariaDB", "$1",
      cpe=cpe("mariadb", "mariadb")),
    m("mysql", r"(?s)^.{4}\x0a([5-9]\.[\d.]+)[^\x00]*\x00", "\x4a\x00\x00\x00\x0a8.0.36-0ubuntu0.22.04.1\x00",
      "MySQL", "$1", cpe=cpe("oracle", "mysql")),
    m("mysql", r"(?s)^.{4}\xff.{2}Host .{1,64} is not allowed to connect to this (MySQL|MariaDB) server",
      "\x45\x00\x00\x00\xff\x6a\x04Host '192.168.1.145' is not allowed to connect to this MariaDB server",
      "$1", extra="rechaza conexiones desde esta IP"),
    # VNC: tras el banner se piden los tipos de seguridad (sin autenticarse)
    m("vnc", r"^RFB (\d{3})\.(\d{3})\n", "RFB 003.008\n", "VNC", extra="protocolo RFB $1.$2",
      next_probe="vnc-security"),
    # Otros
    m("rsync", r"^@RSYNCD: ([\d.]+)", "@RSYNCD: 31.0\n", "rsyncd", extra="protocolo $1"),
    m("ftp", r"^220[ -].*\bFTP\b", "220 FTP server ready\r\n", confidence="LOW"),
]

# --- HTTP ---------------------------------------------------------------------------------------
http = [
    # Servidores con versión
    m("http", srv(r"Apache/([\d.]+) \((Ubuntu|Debian|CentOS|Red Hat|Fedora|Raspbian)\)"),
      H + "Server: Apache/2.4.52 (Ubuntu)\r\n\r\n", "Apache httpd", "$1", os_="$2", cpe=cpe("apache", "http_server")),
    m("http", srv(r"Apache/([\d.]+) \(Win(?:32|64)\)"), H + "Server: Apache/2.4.58 (Win64) OpenSSL/3.1.3\r\n\r\n",
      "Apache httpd", "$1", os_="Windows", cpe=cpe("apache", "http_server")),
    m("http", srv(r"Apache/([\d.]+)"), H + "Server: Apache/2.4.62\r\n\r\n", "Apache httpd", "$1",
      cpe=cpe("apache", "http_server")),
    m("http", srv(r"Apache\r?$"), H + "Server: Apache\r\n\r\n", "Apache httpd", confidence="MEDIUM"),
    m("http", srv(r"nginx/([\d.]+)"), H + "Server: nginx/1.24.0\r\n\r\n", "nginx", "$1", cpe=cpe("f5", "nginx")),
    m("http", srv(r"openresty/([\d.]+)"), H + "Server: openresty/1.21.4.1\r\n\r\n", "OpenResty", "$1",
      cpe=cpe("openresty", "openresty")),
    m("http", srv(r"lighttpd/([\d.]+)"), H + "Server: lighttpd/1.4.59\r\n\r\n", "lighttpd", "$1",
      cpe=cpe("lighttpd", "lighttpd")),
    m("http", srv(r"Microsoft-IIS/([\d.]+)"), H + "Server: Microsoft-IIS/10.0\r\n\r\n", "Microsoft IIS", "$1",
      os_="Windows", cpe=cpe("microsoft", "internet_information_services")),
    m("http", srv(r"Microsoft-HTTPAPI/([\d.]+)"), H + "Server: Microsoft-HTTPAPI/2.0\r\n\r\n",
      "Microsoft HTTPAPI", "$1", os_="Windows", confidence="MEDIUM"),
    m("http", srv(r"mini_httpd/([\d.]+)"), H + "Server: mini_httpd/1.30 26Oct2018\r\n\r\n", "mini_httpd", "$1",
      cpe=cpe("acme", "mini_httpd")),
    m("http", srv(r"micro_httpd"), H + "Server: micro_httpd\r\n\r\n", "micro_httpd", os_="Linux (embebido)",
      cpe="cpe:2.3:a:acme:micro_httpd:*:*:*:*:*:*:*:*", confidence="MEDIUM"),
    m("http", srv(r"thttpd/([\d.]+[a-z]?)"), H + "Server: thttpd/2.29 23May2018\r\n\r\n", "thttpd", "$1",
      cpe=cpe("acme", "thttpd")),
    m("http", srv(r"GoAhead-Webs/?([\d.]+)"), H + "Server: GoAhead-Webs/2.5.0\r\n\r\n", "GoAhead WebServer", "$1",
      os_="Linux (embebido)", cpe=cpe("embedthis", "goahead")),
    m("http", srv(r"GoAhead-(?:Webs|http)"), H + "Server: GoAhead-http\r\n\r\n", "GoAhead WebServer",
      os_="Linux (embebido)", confidence="MEDIUM"),
    m("http", srv(r"Boa/([\d.]+\w*)"), H + "Server: Boa/0.94.14rc21\r\n\r\n", "Boa", "$1", os_="Linux (embebido)",
      cpe=cpe("boa", "boa")),
    m("http", srv(r"(?:Allegro-Software-)?RomPager/([\d.]+)"), H + "Server: RomPager/4.07 UPnP/1.0\r\n\r\n",
      "Allegro RomPager", "$1", device="ROUTER", cpe=cpe("allegrosoft", "rompager")),
    m("http", srv(r"uhttpd"), H + "Server: uhttpd\r\n\r\n", "uhttpd", os_="OpenWrt", device="ROUTER",
      confidence="MEDIUM"),
    m("http", srv(r"Jetty\(([\d.]+)[^)]*\)"), H + "Server: Jetty(9.4.53.v20231009)\r\n\r\n", "Jetty", "$1",
      cpe=cpe("eclipse", "jetty")),
    m("http", srv(r"Werkzeug/([\d.]+)"), H + "Server: Werkzeug/3.0.1 Python/3.11.2\r\n\r\n", "Werkzeug", "$1",
      cpe=cpe("palletsprojects", "werkzeug")),
    m("http", srv(r"Kestrel"), H + "Server: Kestrel\r\n\r\n", "Kestrel (.NET)", confidence="MEDIUM"),
    m("http", srv(r"Cherokee/([\d.]+)"), H + "Server: Cherokee/1.2.104 (Ubuntu)\r\n\r\n", "Cherokee", "$1",
      cpe=cpe("cherokee-project", "cherokee")),
    m("http", srv(r"Mongoose/([\d.]+)"), H + "Server: Mongoose/6.18\r\n\r\n", "Mongoose", "$1",
      cpe=cpe("cesanta", "mongoose")),
    m("http", srv(r"MiniServ/([\d.]+)"), H + "Server: MiniServ/2.105\r\n\r\n", "Webmin", "$1",
      cpe=cpe("webmin", "webmin")),
    m("http", srv(r"Apache-Coyote/1\.1"), H + "Server: Apache-Coyote/1.1\r\n\r\n", "Apache Tomcat",
      cpe="cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*", confidence="MEDIUM"),
    m("http", srv(r"squid/([\d.]+)"), H + "Server: squid/5.7\r\n\r\n", "Squid", "$1", cpe=cpe("squid-cache", "squid")),
    m("http", srv(r"CherryPy/([\d.]+)"), H + "Server: CherryPy/18.9.0\r\n\r\n", "CherryPy", "$1",
      cpe=cpe("cherrypy", "cherrypy")),
    m("http", srv(r"Python/[\d.]+ aiohttp/([\d.]+)"), H + "Server: Python/3.12 aiohttp/3.9.5\r\n\r\n", "aiohttp",
      "$1", cpe=cpe("aiohttp", "aiohttp")),
    m("http", srv(r"TornadoServer/([\d.]+)"), H + "Server: TornadoServer/6.4\r\n\r\n", "Tornado", "$1",
      cpe=cpe("tornadoweb", "tornado")),
    m("http", srv(r"Caddy"), H + "Server: Caddy\r\n\r\n", "Caddy", confidence="MEDIUM"),
    m("http", srv(r"pve-api-daemon/([\d.]+)"), H + "Server: pve-api-daemon/3.0\r\n\r\n", "Proxmox VE",
      extra="API $1", os_="Debian Linux", device="COMPUTER", cpe="cpe:2.3:a:proxmox:virtual_environment:*:*:*:*:*:*:*:*",
      confidence="MEDIUM"),
    m("http", srv(r"gSOAP/([\d.]+)"), H + "Server: gSOAP/2.8\r\n\r\n", "gSOAP", "$1", cpe=cpe("genivia", "gsoap")),
    m("http", srv(r"Docker/([\d.]+)"), "HTTP/1.1 404 Not Found\r\nApi-Version: 1.43\r\nServer: Docker/24.0.7 (linux)\r\n\r\n",
      "Docker Engine API", "$1", extra="API sin TLS", cpe=cpe("docker", "docker")),
    # Dispositivos domésticos
    m("http", srv(r"(?:Hikvision-Webs|DNVRS-Webs|App-webs/)"), H + "Server: DNVRS-Webs\r\n\r\n", "Hikvision",
      device="CAMERA", confidence="MEDIUM"),
    m("http", srv(r"HP HTTP Server; ([^;\r\n]+)"), H + "Server: HP HTTP Server; HP LaserJet MFP M28w - W2G55A; Serial Number: X\r\n\r\n",
      "HP printer web", extra="$1", device="PRINTER"),
    m("http", srv(r"HP-ChaiSOE/([\d.]+)"), H + "Server: HP-ChaiSOE/1.0\r\n\r\n", "HP printer web", "$1",
      device="PRINTER", confidence="MEDIUM"),
    m("http", srv(r"Virata-EmWeb/R([\d_]+)"), H + "Server: Virata-EmWeb/R6_2_1\r\n\r\n", "Virata EmWeb", "$1",
      device="PRINTER", confidence="MEDIUM"),
    m("http", srv(r"EPSON[_-](?:Linux|HTTP)"), H + "Server: EPSON_Linux UPnP/1.0 Epson UPnP SDK/1.0\r\n\r\n",
      "Epson printer web", device="PRINTER", confidence="MEDIUM"),
    m("http", srv(r"debut/([\d.]+)"), H + "Server: debut/1.30\r\n\r\n", "Brother printer web (debut)", "$1",
      device="PRINTER"),
    m("http", srv(r"(?:CANON HTTP Server|KS_HTTP/([\d.]+))"), H + "Server: KS_HTTP/1.0\r\n\r\n", "Canon printer web",
      "$1", device="PRINTER", confidence="MEDIUM"),
    m("http", srv(r"Xerox_MicroServer"), H + "Server: Xerox_MicroServer/Xerox11\r\n\r\n", "Xerox printer web",
      device="PRINTER", confidence="MEDIUM"),
    m("http", srv(r"Roku/([\w.\-]+)"), H + "Server: Roku/12.5.0 UPnP/1.0 Roku/12.5.0\r\n\r\n", "Roku", "$1",
      device="TV"),
    m("http", srv(r"AirTunes/([\d.]+)"), H + "Server: AirTunes/770.8.1\r\n\r\n", "Apple AirPlay", "$1", os_="Apple",
      device="TV"),
    m("http", srv(r"Linux UPnP/1\.0 Sonos/([\d.\-]+)"), H + "Server: Linux UPnP/1.0 Sonos/79.1-52010 (ZPS27)\r\n\r\n",
      "Sonos", "$1", device="SPEAKER"),
    m("http", r"(?mi)^X-Plex-Protocol:", H + "X-Plex-Protocol: 1.0\r\n\r\n", "Plex Media Server",
      device="NAS", confidence="MEDIUM"),
    m("http", r"(?mi)^X-Pi-hole:", H + "X-Pi-hole: The Pi-hole Web interface is working!\r\n\r\n", "Pi-hole",
      confidence="MEDIUM"),
    m("http", r"(?mi)^kbn-name:", H + "kbn-name: kibana\r\n\r\n", "Kibana", confidence="MEDIUM"),
    m("http", r"(?s)\"number\"\s*:\s*\"([\d.]+)\".*You Know, for Search",
      H + "\r\n{\"version\" : {\"number\" : \"7.17.9\"}, \"tagline\" : \"You Know, for Search\"}", "Elasticsearch", "$1",
      extra="API sin autenticación", cpe=cpe("elastic", "elasticsearch")),
    # Por título de la página
    m("http", title(r"Synology"), H + "\r\n<html><title>Synology DiskStation - nas</title>", "Synology DSM",
      device="NAS", confidence="MEDIUM"),
    m("http", title(r"TrueNAS"), H + "\r\n<html><title>TrueNAS</title>", "TrueNAS", device="NAS",
      cpe="cpe:2.3:a:ixsystems:truenas:*:*:*:*:*:*:*:*", confidence="MEDIUM"),
    m("http", title(r"(?:QNAP|QTS)"), H + "\r\n<title>QTS</title>", "QNAP QTS", device="NAS", confidence="MEDIUM"),
    m("http", title(r"openmediavault"), H + "\r\n<title>openmediavault control panel</title>", "openmediavault",
      device="NAS", confidence="MEDIUM"),
    m("http", title(r"Home Assistant"), H + "\r\n<title>Home Assistant</title>", "Home Assistant", device="IOT",
      confidence="MEDIUM"),
    m("http", title(r"Node-RED"), H + "\r\n<title>Node-RED</title>", "Node-RED", confidence="MEDIUM"),
    m("http", title(r"Grafana"), H + "\r\n<title>Grafana</title>", "Grafana", confidence="MEDIUM"),
    m("http", title(r"Portainer"), H + "\r\n<title>Portainer</title>", "Portainer", confidence="MEDIUM"),
    m("http", title(r"Proxmox Virtual Environment"), H + "\r\n<title>pve - Proxmox Virtual Environment</title>",
      "Proxmox VE", device="COMPUTER", confidence="MEDIUM"),
    m("http", title(r"Pi-hole"), H + "\r\n<title>Pi-hole - raspberrypi</title>", "Pi-hole", confidence="MEDIUM"),
    m("http", title(r"(?:TP-LINK|TP-Link)"), H + "\r\n<title>TP-LINK</title>", "TP-Link", device="ROUTER",
      confidence="MEDIUM"),
    m("http", title(r"ASUS(?:WRT| Wireless Router| (?:RT|GT|ZenWiFi)-[\w-]+)"), H + "\r\n<title>ASUS RT-AX58U</title>",
      "ASUS router", device="ROUTER", confidence="LOW"),
    m("http", title(r"ASUS Login"), H + "\r\n<title>ASUS Login</title>", "ASUS router", device="ROUTER",
      confidence="MEDIUM"),
    m("http", title(r"NETGEAR"), H + "\r\n<title>NETGEAR Router R7000</title>", "NETGEAR", device="ROUTER",
      confidence="MEDIUM"),
    m("http", title(r"FRITZ!Box"), H + "\r\n<title>FRITZ!Box</title>", "AVM FRITZ!Box", device="ROUTER",
      confidence="MEDIUM"),
    m("http", title(r"Livebox"), H + "\r\n<title>Livebox</title>", "Orange Livebox", device="ROUTER",
      confidence="MEDIUM"),
    m("http", title(r"(?:LuCI|OpenWrt)"), H + "\r\n<title>OpenWrt - LuCI</title>", "OpenWrt LuCI", os_="OpenWrt",
      device="ROUTER", confidence="MEDIUM"),
    m("http", title(r"pfSense"), H + "\r\n<title>pfSense - Login</title>", "pfSense", os_="FreeBSD", device="ROUTER",
      confidence="MEDIUM"),
    m("http", title(r"OPNsense"), H + "\r\n<title>Login | OPNsense</title>", "OPNsense", os_="FreeBSD",
      device="ROUTER", confidence="MEDIUM"),
    m("http", title(r"RouterOS"), H + "\r\n<title>RouterOS router configuration page</title>", "MikroTik RouterOS",
      os_="RouterOS", device="ROUTER", confidence="MEDIUM"),
    m("http", title(r"UniFi"), H + "\r\n<title>UniFi Network</title>", "Ubiquiti UniFi", device="ROUTER",
      confidence="MEDIUM"),
    m("http", title(r"(?:HUAWEI|EchoLife)"), H + "\r\n<title>HUAWEI HG8245H</title>", "Huawei", device="ROUTER",
      confidence="LOW"),
    m("http", title(r"ZTE"), H + "\r\n<title>ZTE F680</title>", "ZTE", device="ROUTER", confidence="LOW"),
    m("http", title(r"movistar"), H + "\r\n<title>movistar</title>", "Router Movistar", device="ROUTER",
      confidence="MEDIUM", ignore_case=True),
    m("http", title(r"(HP (?:LaserJet|OfficeJet|DeskJet|ENVY|Smart Tank)[^<]*)"),
      H + "\r\n<title>HP LaserJet MFP M28w</title>", "HP printer web", extra="$1", device="PRINTER",
      confidence="MEDIUM"),
    m("http", title(r"(?:Brother|EPSON|Canon|Xerox|Kyocera)"), H + "\r\n<title>Brother HL-L2350DW series</title>",
      "printer web", device="PRINTER", confidence="LOW"),
    m("http", title(r"Reolink"), H + "\r\n<title>Reolink</title>", "Reolink", device="CAMERA", confidence="MEDIUM"),
    m("http", title(r"(?:Hikvision|NVR|DVR)"), H + "\r\n<title>Hikvision</title>", "IP camera/NVR", device="CAMERA",
      confidence="LOW"),
]

rtsp = [
    m("rtsp", srv(r"(?:Hikvision|HikvisionRtspServer)"), "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: HikvisionRtspServer\r\n\r\n",
      "Hikvision RTSP", device="CAMERA", confidence="MEDIUM"),
    m("rtsp", srv(r"Dahua Rtsp Server"), "RTSP/1.0 200 OK\r\nServer: Dahua Rtsp Server/3.0\r\n\r\n", "Dahua RTSP",
      device="CAMERA", confidence="MEDIUM"),
    m("rtsp", srv(r"LIVE555 Streaming Media v([\d.]+)"), "RTSP/1.0 200 OK\r\nServer: LIVE555 Streaming Media v2023.11.30\r\n\r\n",
      "LIVE555", "$1", cpe=cpe("live555", "streaming_media")),
    m("rtsp", srv(r"GStreamer RTSP server"), "RTSP/1.0 200 OK\r\nServer: GStreamer RTSP server\r\n\r\n",
      "GStreamer RTSP", confidence="MEDIUM"),
    m("rtsp", r"(?m)^Server: ([^\r\n]{1,60})", "RTSP/1.0 401 Unauthorized\r\nServer: Rtsp Server/3.0\r\n\r\n", "$1",
      device="CAMERA", confidence="LOW"),
    m("rtsp", r"^RTSP/1\.0 \d{3}", "RTSP/1.0 200 OK\r\n\r\n", device="CAMERA", confidence="LOW"),
]

redis = [
    m("redis", r"redis_version:([\d.]+)", "$400\r\n# Server\r\nredis_version:7.0.15\r\n", "Redis", "$1",
      extra="responde sin autenticación", cpe=cpe("redis", "redis")),
    m("redis", r"^-NOAUTH", "-NOAUTH Authentication required.\r\n", "Redis", extra="requiere contraseña"),
    m("redis", r"^-DENIED Redis is running in protected mode", "-DENIED Redis is running in protected mode\r\n",
      "Redis", extra="modo protegido"),
]

mqtt = [
    m("mqtt", r"^\x20\x02[\x00\x01]\x00", "\x20\x02\x00\x00", "MQTT broker", extra="acepta conexiones anónimas"),
    m("mqtt", r"^\x20\x02[\x00\x01][\x04\x05]", "\x20\x02\x00\x05", "MQTT broker", extra="requiere credenciales"),
    m("mqtt", r"^\x20\x02", "\x20\x02\x00\x02", "MQTT broker", confidence="MEDIUM"),
]

memcached = [
    m("memcached", r"STAT version ([\d.]+)", "STAT pid 1\r\nSTAT version 1.6.21\r\nEND\r\n", "memcached", "$1",
      extra="responde sin autenticación", cpe=cpe("memcached", "memcached")),
]

smb1 = [
    m("smb", r"(?s)^\x00.{3}\xffSMBr\x00\x00\x00\x00.{23}\x11",
      "\x00\x00\x00\x55\xffSMBr\x00\x00\x00\x00\x88\x01\xc8" + "\x00" * 20 + "\x11\x00\x00",
      "SMB", extra="admite SMBv1"),
]

dns_tcp = [
    m("domain", r"dnsmasq-([\d.]+)", "\x00\x40\x12\x34\x85\x80" + "\x00" * 20 + "\x0cdnsmasq-2.90", "dnsmasq", "$1",
      cpe=cpe("thekelleys", "dnsmasq")),
    m("domain", r"unbound ([\d.]+)", "\x00\x40\x12\x34\x85\x80" + "\x00" * 20 + "\x0eunbound 1.19.1", "Unbound", "$1",
      cpe=cpe("nlnetlabs", "unbound")),
    m("domain", r"(?s)^.{2}\x12\x34[\x80-\xff]", "\x00\x1e\x12\x34\x81\x05", confidence="LOW"),
]

docker = [
    m("http", r"\"Version\":\"([\d.]+)\".{0,400}\"ApiVersion\"",
      H + "\r\n{\"Platform\":{},\"Version\":\"24.0.7\",\"ApiVersion\":\"1.43\"}", "Docker Engine API", "$1",
      extra="API sin TLS ni autenticación", cpe=cpe("docker", "docker")),
]

def smb1_negotiate_hex():
    """SMB1 NEGOTIATE con el único dialecto "NT LM 0.12": si responde, el servidor admite SMBv1."""
    header = (b"\xffSMB" + b"\x72" + bytes(4) + b"\x18" + b"\x53\xc8" + bytes(2) + bytes(8) + bytes(2) +
              bytes(2) + b"\xff\xfe" + bytes(2) + bytes(2))
    assert len(header) == 32
    dialects = b"\x02NT LM 0.12\x00"
    smb = header + b"\x00" + len(dialects).to_bytes(2, "little") + dialects
    return (len(smb).to_bytes(4, "big") + smb).hex()


def smb2_negotiate_hex():
    """SMB2 NEGOTIATE ofreciendo 2.0.2, 2.1, 3.0 y 3.0.2 (sin 3.1.1, que exige contextos)."""
    header = (b"\xfeSMB" + (64).to_bytes(2, "little") + bytes(2) + bytes(4) + bytes(2) +
              (1).to_bytes(2, "little") + bytes(4) + bytes(4) + bytes(8) + bytes(4) + bytes(4) +
              bytes(8) + bytes(16))
    assert len(header) == 64
    dialects = [0x0202, 0x0210, 0x0300, 0x0302]
    body = ((36).to_bytes(2, "little") + len(dialects).to_bytes(2, "little") + (1).to_bytes(2, "little") +
            bytes(2) + bytes(4) + b"WGNETAUDIT-GUID!" + bytes(8) +
            b"".join(d.to_bytes(2, "little") for d in dialects))
    smb = header + body
    return (len(smb).to_bytes(4, "big") + smb).hex()


HTTP_GET = "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (WGnetAudit)\r\nAccept: */*\r\nConnection: close\r\n\r\n"

probes = [
    {"id": "banner", "ports": [], "matches": banner},
    {"id": "http-get", "ports": HTTP_PORTS, "payload": HTTP_GET, "matches": http, "fallback": True},
    {"id": "rtsp-options", "ports": [554, 8554],
     "payload": "OPTIONS rtsp://{host}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: WGnetAudit\r\n\r\n", "matches": rtsp},
    {"id": "redis-info", "ports": [6379], "payload": "INFO server\r\n", "matches": redis},
    {"id": "mqtt-connect", "ports": [1883],
     # CONNECT MQTT 3.1.1, sesión limpia, sin usuario ni contraseña, client id "wgnetaudit".
     "payloadHex": "101600044d5154540402003c000a77676e6574617564697" + "4",
     "matches": mqtt},
    {"id": "memcached-stats", "ports": [11211], "payload": "stats\r\n", "matches": memcached},
    {"id": "smb1-negotiate", "ports": [445],
     "payloadHex": smb1_negotiate_hex(),
     "matches": smb1},
    {"id": "smb2-negotiate", "ports": [445], "payloadHex": smb2_negotiate_hex(), "decoder": "smb2", "matches": []},
    {"id": "vnc-security", "ports": [], "readBannerFirst": True, "payload": "RFB 003.008\n", "decoder": "rfb-security",
     "matches": [], "followUpOnly": True},
    {"id": "dns-version-bind", "ports": [53],
     "payloadHex": "001e123400000001000000000000" + "0776657273696f6e0462696e6400" + "00100003",
     "matches": dns_tcp},
    {"id": "docker-version", "ports": [2375],
     "payload": "GET /version HTTP/1.0\r\nHost: {host}\r\nUser-Agent: WGnetAudit\r\nConnection: close\r\n\r\n",
     "matches": docker},
]


def check():
    seen = set()
    count = 0
    for p in probes:
        assert p["id"] not in seen, p["id"]
        seen.add(p["id"])
        if "payloadHex" in p:
            bytes.fromhex(p["payloadHex"])
        for x in p["matches"]:
            count += 1
            rx = re.compile(x["pattern"].replace("(?is)", "(?is)"), re.I if x.get("ignoreCase") else 0)
            assert rx.search(x["example"]), (p["id"], x["pattern"], x["example"])
    smb2 = bytes.fromhex(next(p for p in probes if p["id"] == "smb2-negotiate")["payloadHex"])
    assert len(smb2) == 4 + 0x6C, len(smb2)
    smb1 = bytes.fromhex(next(p for p in probes if p["id"] == "smb1-negotiate")["payloadHex"])
    assert len(smb1) == 4 + 0x2F, len(smb1)
    mq = bytes.fromhex(next(p for p in probes if p["id"] == "mqtt-connect")["payloadHex"])
    assert len(mq) == 2 + 0x16, len(mq)
    dns = bytes.fromhex(next(p for p in probes if p["id"] == "dns-version-bind")["payloadHex"])
    assert len(dns) == 2 + 0x1e, len(dns)
    return count


if __name__ == "__main__":
    n = check()
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"version": VERSION, "license": "GPL-3.0-or-later", "probes": probes}, f, ensure_ascii=True, indent=1)
        f.write("\n")
    print(f"{n} firmas en {len(probes)} sondas -> {os.path.normpath(OUT)}")
