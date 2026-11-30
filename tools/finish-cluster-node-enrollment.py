#!/usr/bin/env python3
"""Finalize one approved invitation over the installed Matrix TLS profile.

This operation neither signs certificates, grants partitions nor starts the
node. Exit 3 means the result is unknown: inspect Matrix before another attempt.
Run as root with the already-private invitation receipt on FD 3.
"""

import datetime
import hashlib
import http.client
import json
import os
import re
import signal
import ssl
import stat
import sys
from urllib.parse import urlsplit

TLS_PATH = "/etc/voxywatch-cluster-transport"
NODE_PATH = "/var/lib/voxywatch-cluster-config"
APPLY = "/internal/v1/matrix/apply"
FINALIZE = "/internal/v1/matrix/enrollment/finalize"
VERSION_HEADER = "x-voxywatch-matrix-version"
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
RESPONSE_BYTES = 256


def require(test):
    if not test:
        raise ValueError("invalid protected enrollment configuration")


def canonical(data):
    # Root TLS profiles contain ASCII identities/transport metadata here.
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def read_checked(fd, *, uid, gid=None, modes, maximum):
    st = os.fstat(fd)
    require(stat.S_ISREG(st.st_mode) and st.st_uid == uid and st.st_nlink == 1 and
            (gid is None or st.st_gid == gid) and st.st_mode & 0o7777 in modes and 0 < st.st_size <= maximum)
    chunks = bytearray()
    while len(chunks) <= maximum:
        block = os.read(fd, maximum + 1 - len(chunks))
        if not block:
            break
        chunks.extend(block)
    end = os.fstat(fd)
    require((st.st_size, st.st_mtime_ns, st.st_ctime_ns) == (end.st_size, end.st_mtime_ns, end.st_ctime_ns)
            and len(chunks) == st.st_size)
    return chunks


def open_profile():
    from grp import getgrnam
    from pwd import getpwnam
    gid = getgrnam("voxywatch").gr_gid
    uid = getpwnam("voxywatch").pw_uid
    fd = os.open(TLS_PATH, os.O_DIRECTORY | os.O_NOFOLLOW)
    copies = []
    try:
        st = os.fstat(fd)
        require(st.st_uid == 0 and st.st_gid == gid and st.st_mode & 0o7777 == 0o750)

        def member(name):
            artifact = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                contents = read_checked(artifact, uid=0, gid=gid, modes={0o440, 0o640}, maximum=16384)
                copies.append((contents, artifact))
                return contents, artifact
            except BaseException:
                os.close(artifact)
                raise

        raw, _ = member("profile.json")
        profile = json.loads(raw)
        require(isinstance(profile, dict) and set(profile) == {
            "configSha256", "enabled", "endpoint", "generation", "matrixId", "nodeId", "pins", "role", "version",
        } and raw == canonical(profile) and type(profile["version"]) is int and profile["version"] == 1 and profile["enabled"] is True and
                profile["role"] == "node-client" and UUID.fullmatch(profile["nodeId"]) and
                UUID.fullmatch(profile["generation"]) and DIGEST.fullmatch(profile["configSha256"]))
        config_dir = os.open(NODE_PATH, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            config_file = os.open("node.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=config_dir)
            try:
                config_raw = read_checked(config_file, uid=uid, modes={0o600}, maximum=16 * 1024 * 1024)
                require(hashlib.sha256(config_raw).hexdigest() == profile["configSha256"])
                config = json.loads(config_raw)
                require(config["identity"]["nodeId"] == profile["nodeId"] and
                        config["identity"]["generation"] == profile["generation"] and
                        config["store"]["matrixSync"]["matrixId"] == profile["matrixId"] and
                        config["store"]["matrixSync"]["transport"] == "https-mtls-v1")
            finally:
                os.close(config_file)
        finally:
            os.close(config_dir)
        pins = profile["pins"]
        require(isinstance(pins, dict) and set(pins) == {"caSha256", "certSha256", "keySha256"} and
                all(DIGEST.fullmatch(pin) for pin in pins.values()))
        endpoint = urlsplit(profile["endpoint"])
        require(endpoint.scheme == "https" and endpoint.path == APPLY and endpoint.hostname and
                not endpoint.hostname.endswith(".") and not endpoint.query and not endpoint.fragment and
                not endpoint.username and not endpoint.password and not any(ch in profile["endpoint"] for ch in "%\\\r\n\t"))
        port = endpoint.port if endpoint.port is not None else 443
        require(1 <= port <= 65535)
        ca, _ = member("ca.pem")
        cert, cert_fd = member("cert.pem")
        key, key_fd = member("key.pem")
        require(all(hashlib.sha256(contents).hexdigest() == pins[kind] for contents, kind in
                    ((ca, "caSha256"), (cert, "certSha256"), (key, "keySha256"))))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["http/1.1"])
        context.load_verify_locations(cadata=ca.decode("ascii"))
        context.load_cert_chain(f"/proc/self/fd/{cert_fd}", f"/proc/self/fd/{key_fd}")
        return endpoint.hostname, port, context, profile["nodeId"]
    finally:
        for raw, artifact in copies:
            raw[:] = bytes(len(raw))
            os.close(artifact)
        os.close(fd)


def invitation(fd, node, owner_uid=0):
    raw = read_checked(fd, uid=owner_uid, modes={0o600}, maximum=1024)
    try:
        doc = json.loads(raw)
        require(isinstance(doc, dict) and set(doc) == {"expiresAt", "nodeId", "token", "version"} and
                raw == canonical(doc) and doc["nodeId"] == node and type(doc["version"]) is int and
                doc["version"] == 1 and TOKEN.fullmatch(doc["token"]))
        expires = datetime.datetime.fromisoformat(doc["expiresAt"])
        now = datetime.datetime.now(datetime.timezone.utc)
        require(expires.tzinfo is not None and datetime.timedelta(0) < expires - now <= datetime.timedelta(hours=1))
        return canonical({"token": doc["token"], "version": 1})
    finally:
        raw[:] = bytes(len(raw))


def finalize(host, port, ctx, node, body):
    transport = http.client.HTTPSConnection(host, port, context=ctx, timeout=5)
    try:
        transport.request("POST", FINALIZE, body=body,
                          headers={"Content-Type": "application/json", "Connection": "close", VERSION_HEADER: "1"})
        res = transport.getresponse()
        lengths = res.headers.get_all("content-length", [])
        framing = res.headers.get_all(VERSION_HEADER, []) == ["1"] and len(lengths) == 1 and \
            bool(re.fullmatch(r"(0|[1-9][0-9]{0,2})", lengths[0])) and \
            not any(res.headers.get_all(name) for name in ("transfer-encoding", "content-encoding")) and \
            res.headers.get_all("content-type", []) == ["application/json"] and res.version == 11
        if not framing or int(lengths[0]) > RESPONSE_BYTES:
            return 3
        data = res.read(int(lengths[0]))
        if res.status == 403 and lengths == ["0"] and not data:
            return 1
        return 0 if res.status == 200 and data == canonical({"nodeId": node, "status": "enrolled", "version": 1}) else 3
    except (OSError, http.client.HTTPException, ValueError):
        return 3
    finally:
        transport.close()


def expired(_signal, _frame):
    raise TimeoutError


def main():
    if sys.argv[1:] == ["--help"]:
        print(__doc__)
        return 0
    if len(sys.argv) != 1 or os.geteuid() != 0:
        return 2
    try:
        host, port, ctx, node = open_profile()
        body = invitation(3, node)
    except (OSError, KeyError, ValueError, TypeError, UnicodeError):
        print("Enrollment refused: protected profile or invitation invalid.", file=sys.stderr)
        return 2
    signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, 6)
        result = finalize(host, port, ctx, node, body)
    except TimeoutError:
        result = 3
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    if result == 0:
        print("ENROLLED: Matrix confirmed this node. Assignment is a separate operation.")
    elif result == 1:
        print("Enrollment denied; inspect Matrix before another attempt.", file=sys.stderr)
    else:
        print("Enrollment unconfirmed; inspect Matrix before another attempt.", file=sys.stderr)
    return result


if __name__ == "__main__":
    sys.exit(main())
