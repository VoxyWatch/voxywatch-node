#!/usr/bin/env python3
"""Build or verify-stage the standalone SIP node; never install nor activate.

The release owner must authenticate the detached signature *before* staging.
Checks here bind the signed archives to the expected product, source and full
member inventory. The installer consumes only the verified stage.
"""

import argparse
import gzip
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import re
import py_compile
import stat
import struct
import sys
import tarfile
import tempfile

MAX_MEMBER = 256 * 1024 * 1024
MAX_TOTAL = 320 * 1024 * 1024
MAX_MANIFEST = 128 * 1024
MANIFEST = "NODE-MANIFEST.json"
MODES = {
    "voxywatch-node": 0o755, "voxywatch-node.service": 0o644,
    "voxywatch-node-hep.service": 0o644, "hep_sniffer.pyc": 0o644,
    "reconstruct_audio.pyc": 0o644, "capture_storage_policy.pyc": 0o644, "hep-preflight.pyc": 0o644,
    "db/schema.sql": 0o644, "db/migrate.sh": 0o755, "db/repair-ownership.sql": 0o644,
}
MIGRATION = re.compile(r"db/migrations/[0-9]{4}_[a-z0-9_]+\.sql\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+(?:[.-][a-z0-9]+)*)?\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
ARCH = {"x64": 62, "arm64": 183}


class InvalidBundle(ValueError):
    pass


def require(check, message):
    if not check:
        raise InvalidBundle(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def bundle_identity(args):
    require(len(args.version) <= 64 and VERSION.fullmatch(args.version), "version")
    require(COMMIT.fullmatch(args.source_commit), "source")
    return {"format": 1, "product": "voxywatch-node", "version": args.version,
            "architecture": args.arch, "pythonAbi": sys.implementation.cache_tag,
            "pythonMagic": importlib.util.MAGIC_NUMBER.hex(), "sourceCommit": args.source_commit}


def inventory(names):
    names = set(names)
    require(set(MODES).issubset(names) and 0 < len(names) - len(MODES) <= 100, "inventory")
    require(all(name in MODES or MIGRATION.fullmatch(name) for name in names), "inventory")
    # A truncated database chain is a broken node, even if the remaining
    # files individually match a manifest.
    versions = [int(name[14:18]) for name in names if name not in MODES]
    require(set(range(8, 20)).union({21, 22}).issubset(versions) and len(set(versions)) == len(versions), "migration chain")


def mode(name):
    return MODES.get(name, 0o644)


def check_elf(fileobj, arch):
    header = fileobj.read(20)
    require(len(header) == 20 and header[:7] == b"\x7fELF\x02\x01\x01" and
            struct.unpack("<H", header[18:20])[0] == ARCH[arch], "wrong or non-native node ELF")
    fileobj.seek(0)


def read_descriptor(path, dirfd=None, limit=MAX_MEMBER, require_owner=False):
    fileobj = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd), "rb")
    st = os.fstat(fileobj.fileno())
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= limit
            or (require_owner and (st.st_uid != os.geteuid() or st.st_mode & 0o022))):
        fileobj.close()
        raise InvalidBundle("input file type or size")
    return fileobj


def tar_info(name, size, permissions):
    member = tarfile.TarInfo(name)
    member.mode, member.size, member.mtime = permissions, size, 0
    return member


def pack(args):
    identity = bundle_identity(args)
    repo = args.source.resolve(strict=True)
    entries = {name: repo / name for name in MODES}
    entries["voxywatch-node"] = args.binary
    for unit in ("voxywatch-node.service", "voxywatch-node-hep.service"):
        entries[unit] = repo / "packaging" / "node-standalone" / unit
    for file in (repo / "db" / "migrations").glob("*.sql"):
        entries[file.relative_to(repo).as_posix()] = file
    inventory(entries)
    manifest = {}
    # Temporary tar in the output directory is definitely ours and is never
    # used as final output unless a complete write plus fsync succeeded.
    with tempfile.TemporaryDirectory(dir=args.output.parent) as work, tempfile.TemporaryFile(dir=args.output.parent) as local:
        for name in [key for key in entries if key.endswith(".pyc")]:
            bytecode = Path(work) / name
            source = repo / ("packaging/node-standalone" if name == "hep-preflight.pyc" else "") / name[:-1]
            py_compile.compile(str(source), cfile=str(bytecode), dfile=f"voxywatch-node/{name[:-1]}",
                               doraise=True, optimize=0, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
            entries[name] = bytecode
        with gzip.GzipFile(fileobj=local, mode="wb", filename="", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
                total = 0
                for name, path in sorted(entries.items()):
                    with read_descriptor(path) as fileobj:
                        permissions = mode(name)
                        if name == "voxywatch-node":
                            check_elf(fileobj, args.arch)
                        st = os.fstat(fileobj.fileno())
                        total += st.st_size
                        require(total <= MAX_TOTAL, "aggregate size")
                        fingerprint = hashlib.file_digest(fileobj, "sha256").hexdigest()
                        fileobj.seek(0)
                        archive.addfile(tar_info(name, st.st_size, permissions), fileobj)
                        manifest[name] = {"sha256": fingerprint, "bytes": st.st_size, "mode": permissions}
                doc = canonical({**identity, "members": manifest})
                archive.addfile(tar_info(MANIFEST, len(doc), 0o644), io.BytesIO(doc))
        local.seek(0)
        created = False
        try:
            with args.output.open("xb") as output:
                created = True
                for block in iter(lambda: local.read(1024 * 1024), b""):
                    output.write(block)
                output.flush()
                os.fsync(output.fileno())
        except OSError:
            if created:
                args.output.unlink()
            raise


def stage(args):
    identity = bundle_identity(args)
    target = args.destination
    dst = target.lstat()
    require(stat.S_ISDIR(dst.st_mode) and dst.st_uid == os.geteuid() and dst.st_mode & 0o7777 == 0o700
            and not next(target.iterdir(), None), "destination must be private and empty")
    # Extraction is manual and only to closed member paths, never tar.extract.
    # The trusted caller destroys its private staging dir on failure.
    seen = {}
    total = 0
    with read_descriptor(args.archive, limit=340 * 1024 * 1024) as compressed, \
            tarfile.open(fileobj=compressed, mode="r|gz") as archive:
        for member in archive:
            name = member.name
            limit = MAX_MANIFEST if name == MANIFEST else MAX_MEMBER
            require(len(seen) <= 110 and name not in seen and
                    (name == MANIFEST or name in MODES or MIGRATION.fullmatch(name)), "unknown or repeated member")
            require(member.type == tarfile.REGTYPE and not member.pax_headers and
                    member.mode == mode(name) and 0 < member.size <= limit, "member type, size or mode")
            total += member.size
            require(total <= MAX_TOTAL, "aggregate size")
            path = target / name
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            digest = hashlib.sha256()
            with archive.extractfile(member) as src, path.open("xb") as out:
                os.fchmod(out.fileno(), mode(name))
                left = member.size
                while left:
                    data = src.read(min(left, 1024 * 1024))
                    require(data, "truncated member")
                    digest.update(data)
                    out.write(data)
                    left -= len(data)
            seen[name] = {"sha256": digest.hexdigest(), "bytes": member.size, "mode": mode(name)}
    require(MANIFEST in seen, "missing manifest")
    del seen[MANIFEST]
    inventory(seen)
    raw = (target / MANIFEST).read_bytes()
    document = json.loads(raw.decode("ascii"))
    require(canonical(document) == raw and document == {**identity, "members": seen}, "manifest or release pins do not match")
    with (target / "voxywatch-node").open("rb") as runtime:
        check_elf(runtime, args.arch)
    for name in [key for key in seen if key.endswith(".pyc")]:
        with (target / name).open("rb") as compiled:
            require(compiled.read(4) == importlib.util.MAGIC_NUMBER, "unsupported CPython bytecode ABI")


def trusted_input_dir(path):
    require(path.is_absolute() and not any(x in ("", ".", "..") for x in path.parts[1:]), "input directory")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            following = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = following
            st = os.fstat(fd)
            rooted_sticky = st.st_uid == 0 and st.st_mode & stat.S_ISVTX
            require(st.st_uid in (0, os.geteuid()) and (not st.st_mode & 0o022 or rooted_sticky), "untrusted input ancestor")
        st = os.fstat(fd)
        require(st.st_uid == os.geteuid() and not st.st_mode & 0o022, "untrusted input directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def snapshot(args):
    bundle_identity(args)
    fd = trusted_input_dir(args.source)
    try:
        name = f"voxywatch-node-v{args.version}-linux-{args.arch}.tar.gz"
        for member, limit in ((name, 340 * 1024 * 1024), (name + ".asc", 65536)):
            with read_descriptor(member, dirfd=fd, limit=limit, require_owner=True) as source, \
                    (args.destination / member).open("xb") as target:
                before = os.fstat(source.fileno())
                left = before.st_size
                while left:
                    data = source.read(min(left, 1024 * 1024))
                    require(data, "truncated candidate")
                    target.write(data)
                    left -= len(data)
                after = os.fstat(source.fileno())
                require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                        (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "unstable candidate")
    finally:
        os.close(fd)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    command = cli.add_subparsers(dest="command", required=True)
    for name, handler, paths in [
        ("pack", pack, ("source", "binary", "output")),
        ("stage", stage, ("archive", "destination")),
        ("snapshot", snapshot, ("source", "destination")),
    ]:
        parser = command.add_parser(name)
        parser.set_defaults(handler=handler)
        for field in paths:
            parser.add_argument("--" + field, required=True, type=Path)
        parser.add_argument("--version", required=True)
        parser.add_argument("--arch", choices=ARCH, required=True)
        parser.add_argument("--source-commit", required=True)
    args = cli.parse_args()
    try:
        args.handler(args)
    except (OSError, ValueError, tarfile.TarError, EOFError, py_compile.PyCompileError) as error:
        cli.exit(1, f"Node {args.command} refused: {type(error).__name__}\n")


if __name__ == "__main__":
    main()
