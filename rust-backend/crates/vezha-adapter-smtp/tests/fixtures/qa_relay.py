#!/usr/bin/env python3
"""VEZHA-36 O4 QA: an INDEPENDENT SMTP relay for the adapter's tests (python standard library only: its own SMTP code, and OpenSSL's TLS).

The recording server of the adapter's own tests (tests/support/server.rs) is written by the same team against the same lettre; this one is
not: it is a few hundred lines of Python whose TLS is OpenSSL, not rustls. It behaves like a submission server that insists on TLS (Postfix
with smtpd_tls_auth_only and smtpd_tls_security_level=encrypt: 530 5.7.0 before STARTTLS), accepts AUTH PLAIN / LOGIN after it, dot-unstuffs
the DATA section as RFC 5321 4.5.2 says, and stores every message it was given:

    <out>/msg<N>.eml      the DATA section, dot-unstuffed, as it came
    <out>/msg<N>.meta     key=value lines: tls (protocol), cipher, sni, auth_mech, auth_user, auth_pass, mail_from, rcpt, params, ehlo
    <out>/msg<N>.subject  the Subject as python's email package (policy.default) decodes it, utf-8
    <out>/msg<N>.body     the body with its content-transfer-encoding decoded (bytes, line ends as sent)
    <out>/msg<N>.headers  the header names, one per line
    <out>/conn<N>.log     every line the client sent, in the order it sent it ("TLS" marks the handshake)

usage: qa_relay.py --cert C.pem --key K.pem --out DIR [--mode ok|inject|no-starttls|refuse-starttls|no-tls-listener]
                   [--tls-min 1.2|1.3] [--tls-max 1.2|1.3]
It prints `PORT <n>` on stdout once it listens (127.0.0.1, an OS-chosen port) and serves until it is killed.
modes: ok (STARTTLS required before AUTH and MAIL); inject (the 220 of STARTTLS carries a forged `250 INJECTED` reply in the same write: the
response-injection attack); no-starttls (STARTTLS is not offered and AUTH / MAIL are accepted in clear: a stripped or downgraded relay);
refuse-starttls (STARTTLS is offered and refused with 454).
"""
import argparse
import base64
import email
import email.policy
import itertools
import os
import socket
import ssl
import sys
import threading

args = None
counter = itertools.count(1)
lock = threading.Lock()
local = threading.local()


class Conn:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.log = []

    def send(self, text):
        self.sock.sendall(text.encode() if isinstance(text, str) else text)

    def readline(self):
        while b"\n" not in self.buf:
            try:
                chunk = self.sock.recv(65536)
            except (OSError, ssl.SSLError):
                return None
            if not chunk:
                return None
            self.buf += chunk
        line, _, self.buf = self.buf.partition(b"\n")
        return line + b"\n"


def make_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    versions = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}
    if args.tls_min:
        ctx.minimum_version = versions[args.tls_min]
    if args.tls_max:
        ctx.maximum_version = versions[args.tls_max]

    def sni(ssl_obj, name, _ctx):
        local.sni = name

    ctx.sni_callback = sni
    return ctx


def session(sock, ctx, n):
    local.sni = None
    c = Conn(sock)
    tls = False
    meta = {"tls": "none", "cipher": "", "sni": "", "auth_mech": "", "auth_user": "", "auth_pass": "", "mail_from": "", "rcpt": "", "params": "", "ehlo": ""}
    rcpts = []
    mode = args.mode
    try:
        c.send("220 qa-relay.test ESMTP qa_relay.py\r\n")
        while True:
            raw = c.readline()
            if raw is None:
                return
            c.log.append(raw.decode("utf-8", "replace").rstrip("\r\n"))
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            verb = line.split(" ", 1)[0].upper()
            rest = line[len(verb):].strip()
            needs_tls = mode != "no-starttls"
            if verb in ("EHLO", "HELO"):
                meta["ehlo"] = rest
                caps = ["250-qa-relay.test", "250-PIPELINING", "250-SIZE 52428800", "250-8BITMIME", "250-SMTPUTF8"]
                if not tls and mode != "no-starttls":
                    caps.append("250-STARTTLS")
                if tls or mode == "no-starttls":
                    caps.append("250-AUTH PLAIN LOGIN")
                caps.append("250 ENHANCEDSTATUSCODES")
                c.send("\r\n".join(caps) + "\r\n")
            elif verb == "STARTTLS":
                if tls or mode == "no-starttls":
                    c.send("503 5.5.1 Error: TLS already active\r\n" if tls else "502 5.5.1 Error: command not implemented\r\n")
                elif mode == "refuse-starttls":
                    c.send("454 4.7.0 TLS not available due to local problem\r\n")
                else:
                    if c.buf:
                        c.log.append("PIPELINED-AFTER-STARTTLS %r" % c.buf[:60])
                        return
                    reply = "220 2.0.0 Ready to start TLS\r\n"
                    if mode == "inject":
                        reply += "250 INJECTED forged reply\r\n"
                    c.send(reply)
                    c.sock = ctx.wrap_socket(c.sock, server_side=True)
                    tls = True
                    meta["tls"] = c.sock.version() or ""
                    meta["cipher"] = (c.sock.cipher() or ("",))[0]
                    meta["sni"] = local.sni or ""
                    c.log.append("TLS " + meta["tls"] + " " + meta["cipher"] + " sni=" + meta["sni"])
                    c.buf = b""
            elif verb == "AUTH":
                if needs_tls and not tls:
                    c.send("530 5.7.0 Must issue a STARTTLS command first\r\n")
                    continue
                parts = rest.split(" ")
                mech = parts[0].upper()
                meta["auth_mech"] = mech
                if mech == "PLAIN":
                    arg = parts[1] if len(parts) > 1 else None
                    if arg is None:
                        c.send("334 \r\n")
                        arg = (c.readline() or b"").decode().strip()
                        c.log.append("<auth-plain-response>")
                    fields = base64.b64decode(arg).split(b"\0")
                    meta["auth_user"] = fields[1].decode("utf-8", "replace") if len(fields) > 2 else ""
                    meta["auth_pass"] = fields[2].decode("utf-8", "replace") if len(fields) > 2 else ""
                    c.send("235 2.7.0 Authentication successful\r\n")
                elif mech == "LOGIN":
                    c.send("334 VXNlcm5hbWU6\r\n")
                    user = base64.b64decode((c.readline() or b"").strip())
                    c.send("334 UGFzc3dvcmQ6\r\n")
                    pw = base64.b64decode((c.readline() or b"").strip())
                    meta["auth_user"] = user.decode("utf-8", "replace")
                    meta["auth_pass"] = pw.decode("utf-8", "replace")
                    c.log.append("<auth-login-responses>")
                    c.send("235 2.7.0 Authentication successful\r\n")
                else:
                    c.send("504 5.5.4 Unrecognized authentication type\r\n")
            elif verb == "MAIL":
                if needs_tls and not tls:
                    c.send("530 5.7.0 Must issue a STARTTLS command first\r\n")
                    continue
                addr = rest.split(":", 1)[1].strip() if ":" in rest else ""
                path, _, params = addr.partition(">")
                meta["mail_from"] = path.lstrip("<")
                meta["params"] = params.strip()
                rcpts = []
                c.send("250 2.1.0 Ok\r\n")
            elif verb == "RCPT":
                if needs_tls and not tls:
                    c.send("530 5.7.0 Must issue a STARTTLS command first\r\n")
                    continue
                addr = rest.split(":", 1)[1].strip() if ":" in rest else ""
                rcpts.append(addr.partition(">")[0].lstrip("<"))
                meta["rcpt"] = "|".join(rcpts)
                c.send("250 2.1.5 Ok\r\n")
            elif verb == "DATA":
                if needs_tls and not tls:
                    c.send("530 5.7.0 Must issue a STARTTLS command first\r\n")
                    continue
                c.send("354 End data with <CR><LF>.<CR><LF>\r\n")
                data = []
                while True:
                    row = c.readline()
                    if row is None:
                        return
                    if row in (b".\r\n", b".\n"):
                        break
                    data.append(row[1:] if row.startswith(b"..") else row)
                raw_msg = b"".join(data)
                with lock:
                    seq = next(counter)
                store(seq, raw_msg, dict(meta))
                c.send("250 2.0.0 Ok: queued as QA%d\r\n" % seq)
            elif verb == "RSET" or verb == "NOOP":
                c.send("250 2.0.0 Ok\r\n")
            elif verb == "QUIT":
                c.send("221 2.0.0 Bye\r\n")
                return
            else:
                c.send("502 5.5.2 Error: command not recognized\r\n")
    except Exception as e:  # a broken client (a TLS handshake that failed, a reset) is a fact of the dialogue, not an error here
        c.log.append("EXC %s %s" % (type(e).__name__, e))
    finally:
        with open(os.path.join(args.out, "conn%d.log" % n), "w", encoding="utf-8") as f:
            f.write("\n".join(c.log) + "\n")
            meta_final = dict(meta)
            f.write("META " + repr(meta_final) + "\n")
        try:
            c.sock.close()
        except OSError:
            pass


def store(seq, raw_msg, meta):
    base = os.path.join(args.out, "msg%d" % seq)
    with open(base + ".eml", "wb") as f:
        f.write(raw_msg)
    msg = email.message_from_bytes(raw_msg, policy=email.policy.default)
    with open(base + ".subject", "w", encoding="utf-8") as f:
        f.write(str(msg["subject"]) if msg["subject"] is not None else "")
    payload = msg.get_payload(decode=True) if not msg.is_multipart() else b""
    with open(base + ".body", "wb") as f:
        f.write(payload or b"")
    with open(base + ".headers", "w", encoding="utf-8") as f:
        f.write("\n".join(k for k, _ in msg.raw_items()) + "\n")
    with open(base + ".meta", "w", encoding="utf-8") as f:
        f.write("".join("%s=%s\n" % (k, v) for k, v in meta.items()))
        f.write("defects=%d\n" % len(msg.defects))


def main():
    global args
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--mode", default="ok", choices=["ok", "inject", "no-starttls", "refuse-starttls"])
    ap.add_argument("--tls-min", default=None, choices=["1.2", "1.3"])
    ap.add_argument("--tls-max", default=None, choices=["1.2", "1.3"])
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    ctx = make_ctx()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    print("PORT %d" % srv.getsockname()[1], flush=True)
    n = 0
    while True:
        sock, _ = srv.accept()
        n += 1
        sock.settimeout(30)
        threading.Thread(target=session, args=(sock, ctx, n), daemon=True).start()


if __name__ == "__main__":
    main()
