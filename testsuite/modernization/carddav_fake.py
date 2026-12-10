#!/usr/bin/python3
"""A fake CardDAV server for the dav backend tests, shaped like SOGo (fixtures/dav/*.xml).

Usage: carddav_fake.py [--caldav] <port-file> <state-dir>
Serves http://127.0.0.1:<port>/dav/u/Contacts/ with Basic auth u/p, one book "personal".
With --caldav it serves /dav/u/Calendar/ instead: calendars "personal" (VEVENT+VTODO) and "tarefas" (VTODO only),
*.ics items, calendar-multiget, MKCALENDAR (a new calendar has no component set), and the principal /dav/u/ with
calendar-user-address-set (two mailto: addresses; /_ctl/noprincipal makes the principal answer 404) and
schedule-outbox-URL, whose POST answers every ATTENDEE of a VFREEBUSY request with one busy hour.
The port goes to <port-file> once listening; <state-dir>/requests.log gets "METHOD path status".
Test controls (no auth): POST /_ctl/edit?path=P[&set=LINE], /_ctl/delete?path=P (act as another client;
set replaces the lines with LINE's name and parameters, or adds LINE),
/_ctl/conflict?n=N (the next N PUTs with If-Match answer 412, as if another client wrote first),
/_ctl/fail?code=N (every request answers N; 0 clears), /_ctl/slow?secs=S (delay every request),
/_ctl/serve?file=F (PROPFIND and REPORT answer 207 with the file F until serve?file= is empty),
/_ctl/invalidate_token (the next sync with a token gets 403 valid-sync-token; real SOGo
answers 207 with the full state instead).
A PUT with If-None-Match: * on an existing card answers 412 (RFC 4918); real SOGo ignores it and overwrites (204).
A DELETE ignores If-Match and deletes (204), as real SOGo does (seen 2026-11-23): the client checks the ETag.
"""
import os
import re
import sys
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from xml.sax.saxutils import escape

HOME = "/dav/u/Contacts/"
AUTH = "Basic dTpw"  # u:p
lock = threading.Lock()
CAL = False
PRINCIPAL = "/dav/u/"
OUTBOX = "/dav/u/Calendar/outbox/"
S = {"noprincipal": False, "fail": 0, "slow": 0.0, "invalidate": False, "serve": "", "version": 0, "conflict": 0}
books = {"personal": {"name": "Personal", "items": {}, "counter": 1794920000, "changes": []}}


def setup_caldav():
    global HOME, CAL
    HOME, CAL = "/dav/u/Calendar/", True
    books["personal"]["set"] = ["VEVENT", "VTODO"]
    books["tarefas"] = {"name": "Tarefas", "items": {}, "counter": 1794920000, "changes": [], "set": ["VTODO"]}


def bump(book, name, removed):
    book["counter"] += 1
    book["changes"].append((book["counter"], name, removed))


def split(path):
    """(book, name) from /dav/u/Contacts/<book>/<name>; name None for the book itself."""
    if not path.startswith(HOME):
        return None, None
    parts = path[len(HOME):].split("/")
    book = books.get(parts[0])
    return (parts[0], parts[1] if len(parts) > 1 and parts[1] else None)


def ms(inner, extra_ns=""):
    return ('<?xml version="1.0" encoding="utf-8"?>\n<D:multistatus xmlns:D="DAV:"%s>%s</D:multistatus>'
            % (extra_ns, inner))


def item_resp(book_key, name, etag, data=None):
    prop = ""
    if data is not None:
        tag = "calendar-data" if CAL else "address-data"
        prop += "<C:%s>%s</C:%s>" % (tag, escape(data), tag)
    prop += "<D:getetag>&quot;%s&quot;</D:getetag>" % etag[1:-1]
    return ("<D:response><D:href>%s%s/%s</D:href><D:propstat><D:prop>%s</D:prop>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>" % (HOME, book_key, name, prop))


def gone_resp(book_key, name):
    return ("<D:response><D:href>%s%s/%s</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            % (HOME, book_key, name))


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="text/plain", etag=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if etag:
            self.send_header("ETag", etag)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        with open(os.path.join(self.server.state_dir, "requests.log"), "a") as f:
            f.write("%s %s %d\n" % (self.command, self.path, code))

    def xml(self, code, body):
        self.send(code, body, 'application/xml; charset="utf-8"')

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def handle_any(self):
        u = urlparse(self.path)
        data = self.body()
        if u.path.startswith("/_ctl/"):
            return self.ctl(u, parse_qs(u.query))
        if S["slow"]:
            time.sleep(S["slow"])
        if S["fail"]:
            return self.send(S["fail"])
        if self.headers.get("Authorization") != AUTH:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="fake"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with lock:
            self.dispatch(u.path, data)

    do_GET = do_PUT = do_DELETE = do_PROPFIND = do_REPORT = do_MKCOL = do_MKCALENDAR = do_PROPPATCH = handle_any
    do_POST = handle_any

    def ctl(self, u, q):
        with lock:
            key, name = split(q.get("path", [""])[0])
            book = books.get(key)
            op = u.path[len("/_ctl/"):]
            if op in ("edit", "delete"):
                if not book or name not in book["items"]:
                    return self.send(404)
                if op == "edit":
                    S["version"] += 1
                    body = book["items"][name][0]
                    line = q.get("set", ["X-EDITED:%d" % S["version"]])[0]
                    head = line.split(":", 1)[0] + ":"
                    body = "".join(l for l in body.splitlines(True) if not l.startswith(head))
                    i = body.rfind("END:V")
                    body = body[:i] + line + "\r\n" + body[i:] if i >= 0 else body + line + "\r\n"
                    book["items"][name] = (body, '"gcs%08d"' % S["version"])
                else:
                    del book["items"][name]
                bump(book, name, op == "delete")
            elif op == "conflict":
                S["conflict"] = int(q["n"][0])
            elif op == "fail":
                S["fail"] = int(q["code"][0])
            elif op == "slow":
                S["slow"] = float(q["secs"][0])
            elif op == "serve":
                S["serve"] = q.get("file", [""])[0]
            elif op == "noprincipal":
                S["noprincipal"] = True
            elif op == "invalidate_token":
                S["invalidate"] = True
            else:
                return self.send(404)
        self.send(200)

    def dispatch(self, path, data):
        m = self.command
        if S["serve"] and m in ("PROPFIND", "REPORT"):
            with open(S["serve"], "rb") as f:
                return self.xml(207, f.read())
        if m == "REPORT" and b"sync-collection" in data and self.headers.get("Depth") != "0":
            return self.send(400)  # RFC 6578: sync-collection is Depth 0
        if CAL and m == "POST" and path == OUTBOX:
            return self.outbox(data)
        key, name = split(path)
        book = books.get(key) if key else None
        if CAL and m == "PROPFIND" and path == PRINCIPAL:
            return self.principal()
        if m == "PROPFIND" and path == HOME:
            return self.propfind(data)
        if not book:
            if m in ("MKCOL", "MKCALENDAR") and key and name is None:
                return self.mkcol(key, data)
            return self.send(404)
        if name is None:
            if m == "REPORT":
                return self.report(key, book, data)
            if m == "PROPPATCH":
                mt = re.search(rb"<[^>]*displayname[^>]*>([^<]*)<", data)
                if not mt:
                    return self.send(400)
                book["name"] = mt.group(1).decode()
                return self.xml(207, ms("<D:response><D:href>%s%s/</D:href><D:propstat><D:prop><D:displayname/>"
                                        "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>" % (HOME, key)))
            if m == "DELETE":
                del books[key]
                return self.send(204)
            return self.send(405)
        item = book["items"].get(name)
        if m == "GET":
            return self.send(200, item[0], "text/calendar; charset=utf-8" if CAL else "text/x-vcard; charset=utf-8", item[1]) if item else self.send(404)
        if m == "DELETE":
            if not item:
                return self.send(404)
            del book["items"][name]	# as SOGo 5.12: If-Match is not checked on DELETE
            bump(book, name, True)
            return self.send(204)
        if m == "PUT":
            im, inm = self.headers.get("If-Match"), self.headers.get("If-None-Match")
            if (inm == "*" and item) or (im and (not item or im != item[1])):
                return self.send(412)
            if im and S["conflict"]:
                S["conflict"] -= 1
                return self.send(412)
            S["version"] += 1
            etag = '"gcs%08d"' % S["version"]
            book["items"][name] = (data.decode(), etag)
            bump(book, name, False)
            return self.send(204 if item else 201, b"", "text/plain", etag)
        self.send(405)

    def principal(self):
        if S["noprincipal"]:
            return self.send(404)
        self.xml(207, ms("<D:response><D:href>%s</D:href><D:propstat><D:prop><C:calendar-user-address-set>"
                         "<D:href>mailto:u@example.com</D:href><D:href>mailto:u.alias@example.com</D:href>"
                         "</C:calendar-user-address-set><C:schedule-outbox-URL><D:href>%s</D:href>"
                         "</C:schedule-outbox-URL></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
                         "</D:response>" % (PRINCIPAL, OUTBOX), ' xmlns:C="urn:ietf:params:xml:ns:caldav"'))

    def outbox(self, data):
        if self.headers.get("Content-Type", "").split(";")[0] != "text/calendar" or b"BEGIN:VFREEBUSY" not in data:
            return self.send(400)
        out = ""
        for who in re.findall(rb"^ATTENDEE:(\S+)\r$", data, re.M):
            out += ("<C:response><C:recipient>%s</C:recipient><C:request-status>2.0;Success</C:request-status>"
                    "<C:calendar-data>BEGIN:VCALENDAR\r\nBEGIN:VFREEBUSY\r\n"
                    "FREEBUSY:20261209T120000Z/20261209T130000Z\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n"
                    "</C:calendar-data></C:response>" % who.decode())
        self.send(200, ('<?xml version="1.0" encoding="utf-8"?><C:schedule-response '
                        'xmlns:C="urn:ietf:params:xml:ns:caldav">%s</C:schedule-response>' % out).encode(),
                  "text/xml; charset=utf-8")

    def propfind(self, data=b""):
        if CAL and b"current-user-principal" in data:
            return self.xml(207, ms("<D:response><D:href>%s</D:href><D:propstat><D:prop><D:current-user-principal>"
                                    "<D:href>%s</D:href></D:current-user-principal></D:prop>"
                                    "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>" % (HOME, PRINCIPAL)))
        out = ("<D:response><D:href>%s</D:href><D:propstat><D:status>HTTP/1.1 200 OK</D:status><D:prop>"
               "<D:resourcetype><D:collection/></D:resourcetype><D:displayname>Contacts</D:displayname></D:prop>"
               "</D:propstat></D:response>" % HOME)
        for k, b in books.items():
            kind = "<C:calendar/>" if CAL else '<addressbook xmlns="urn:ietf:params:xml:ns:carddav"/>'
            comps = ("<C:supported-calendar-component-set>%s</C:supported-calendar-component-set>"
                     % "".join('<C:comp name="%s"/>' % c for c in b["set"])) if b.get("set") else ""
            out += ('<D:response><D:href>%s%s/</D:href><D:propstat><D:status>HTTP/1.1 200 OK</D:status><D:prop>'
                    '<D:resourcetype><D:collection/>%s'
                    '</D:resourcetype><D:displayname>%s</D:displayname><D:sync-token>%d</D:sync-token>%s</D:prop>'
                    '</D:propstat></D:response>' % (HOME, k, kind, escape(b["name"]), b["counter"], comps))
        self.xml(207, ms(out, ' xmlns:C="urn:ietf:params:xml:ns:caldav"' if CAL else ""))

    def mkcol(self, key, data):
        mt = re.search(rb"<[^>]*displayname[^>]*>([^<]*)<", data)
        books[key] = {"name": mt.group(1).decode() if mt else key, "items": {}, "counter": 1794920000, "changes": []}
        self.send(201)

    def report(self, key, book, data):
        if b"sync-collection" in data:
            mt = re.search(rb"<[^>]*sync-token>([^<]*)<", data)
            tok = mt.group(1).decode().strip() if mt else ""
            if tok and S["invalidate"]:
                S["invalidate"] = False
                return self.xml(403, '<?xml version="1.0" encoding="utf-8"?><D:error xmlns:D="DAV:"><D:valid-sync-token/></D:error>')
            names = {}
            if tok.isdigit() and int(tok) <= book["counter"]:
                for c, n, removed in book["changes"]:
                    if c > int(tok):
                        names[n] = removed
            elif tok:  # SOGo: an unknown token is treated as 0 (everything since the start)
                for c, n, removed in book["changes"]:
                    names[n] = removed
            else:
                names = {n: False for n in book["items"]}
            out = ""
            for n, removed in names.items():
                # SOGo 5.12 leaves lists out of listings for a client that sends no User-Agent
                if not self.headers.get("User-Agent") and n in book["items"] and book["items"][n][0].lstrip().startswith("BEGIN:VLIST"):
                    continue
                if removed or n not in book["items"]:
                    out += gone_resp(key, n)
                else:
                    out += item_resp(key, n, book["items"][n][1])
            return self.xml(207, ms(out + "<D:sync-token>%d</D:sync-token>" % book["counter"]))
        if b"addressbook-multiget" in data or b"calendar-multiget" in data:
            out = ""
            for h in re.findall(rb"<[^>]*href>([^<]*)<", data):
                _, n = split(h.decode())
                it = book["items"].get(n)
                out += item_resp(key, n, it[1], it[0]) if it else gone_resp(key, n)
            return self.xml(207, ms(out, ' xmlns:C="urn:ietf:params:xml:ns:%s"' % ("caldav" if CAL else "carddav")))
        self.send(501)


def main():
    args = sys.argv[1:]
    if args[0] == "--caldav":
        setup_caldav()
        args = args[1:]
    port_file, state_dir = args[:2]
    os.makedirs(state_dir, exist_ok=True)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    srv.state_dir = state_dir
    tmp = port_file + ".tmp"
    with open(tmp, "w") as f:
        f.write(str(srv.server_address[1]))
    os.rename(tmp, port_file)
    srv.serve_forever()


if __name__ == "__main__":
    main()
