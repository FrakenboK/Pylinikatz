#!/usr/bin/env python3
"""Synthetic file tests for the built-in parsers of Pylinikatz.

Builds minimal TDB1/LDB caches, FILE ccaches (v1-v4), keytabs (v1/v2) and a
VAS sqlite database, then verifies the parsers. Runs standalone or via pytest:

    python3 tests/test_parsers.py
    python3 -m pytest tests/
"""
import contextlib
import io
import os
import shutil
import sqlite3
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                os.pardir))

import pylinikatz as lk  # noqa: E402

HASH = b"$6$abcdef12$" + b"a" * 86


# ---------------------------------------------------------------------------
# synthetic file builders
# ---------------------------------------------------------------------------

def build_ldb_v1(dn, attrs):
    out = struct.pack("<II", lk.LDB_PACKING_FORMAT, len(attrs))
    out += dn + b"\x00"
    for name, values in attrs.items():
        out += name + b"\x00" + struct.pack("<I", len(values))
        for value in values:
            out += struct.pack("<I", len(value)) + value + b"\x00"
    return out


def build_ldb_v2(dn, canon, attrs):
    elements = b""
    values = b""
    for name, vals in attrs.items():
        lengths = b"".join(struct.pack("<I", len(v)) for v in vals)
        elements += struct.pack("<I", len(name)) + name + b"\x00"
        elements += struct.pack("<I", len(vals)) + b"\x04" + lengths
        for val in vals:
            values += val + b"\x00"
    out = struct.pack("<II", lk.LDB_PACKING_FORMAT_V2, len(attrs))
    out += struct.pack("<I", len(dn)) + dn + b"\x00"
    out += struct.pack("<I", len(canon)) + canon + b"\x00"
    out += struct.pack("<I", len(elements)) + elements + values
    return out


def build_tdb(path, records, endian="<", mutex_size=0):
    """Build a minimal but valid TDB1 file (hash_size=1, one bucket)."""
    hash_size = 1
    base = mutex_size
    header = b"TDB file\n".ljust(32, b"\x00")
    header += struct.pack(endian + "I", lk.TDB_VERSION)
    header += struct.pack(endian + "I", hash_size)
    header += struct.pack(endian + "I", 0)              # rwlocks
    header += struct.pack(endian + "I", 0)              # recovery_start
    header += struct.pack(endian + "I", 0)              # sequence_number
    header += struct.pack(endian + "I", 0)              # magic1_hash
    header += struct.pack(endian + "I", 0)              # magic2_hash
    header += struct.pack(endian + "I",
                          lk.TDB_FEATURE_FLAG_MUTEX if mutex_size else 0)
    header += struct.pack(endian + "I", mutex_size)
    header += b"\x00" * 100                             # reserved[25]
    assert len(header) == lk.TDB_HEADER_SIZE

    chain = []
    off = lk.TDB_HEADER_SIZE + (hash_size + 1) * 4      # freelist + 1 bucket
    for key, data in records:
        rec_len = len(key) + len(data)
        rec_len += (-rec_len) % 4                       # padding
        rec_len += 4                                    # tailer
        rec = struct.pack(endian + "6I", 0, rec_len, len(key),
                          len(data), 0, lk.TDB_MAGIC)
        rec += key + data + b"\x00" * ((-(len(key) + len(data))) % 4)
        rec += struct.pack(endian + "I", off + 24 + rec_len)
        chain.append((off, bytearray(rec)))
        off += 24 + rec_len
    body = b""
    for i, (o, rec) in enumerate(chain):
        nxt = chain[i + 1][0] if i + 1 < len(chain) else 0
        struct.pack_into(endian + "I", rec, 0, nxt)
        body += bytes(rec)
    pointers = struct.pack(endian + "I", 0)             # freelist head
    pointers += struct.pack(endian + "I", chain[0][0] if chain else 0)
    prefix = b""
    if mutex_size:
        prefix = header + b"\x00" * (mutex_size - lk.TDB_HEADER_SIZE)
    with open(path, "wb") as fh:
        fh.write(prefix + header + pointers + body)


def ccache_principal(endian, name_type, realm, components, version):
    out = b""
    if version > 1:
        out += struct.pack(endian + "I", name_type)
    out += struct.pack(endian + "I", len(components))
    for part in [realm] + components:
        out += struct.pack(endian + "I", len(part)) + part
    return out


def build_ccache(path, version, endian):
    raw = bytes([5, version])
    if version == 4:
        field = struct.pack(">HHI", 1, 4, 0)
        raw += struct.pack(">H", len(field)) + field
    client = ccache_principal(endian, 1, b"CORP.LOCAL", [b"alice"], version)
    server = ccache_principal(endian, 1, b"CORP.LOCAL",
                              [b"krbtgt", b"CORP.LOCAL"], version)
    cred = client + server
    cred += struct.pack(endian + "H", 18)               # enctype
    if version == 3:
        cred += struct.pack(endian + "H", 18)           # repeated in v3
    cred += struct.pack(endian + "I", 32) + b"K" * 32   # key
    cred += struct.pack(endian + "iiii", 1700000000, 1700000100,
                        1700086400, 1700518400)
    cred += struct.pack(endian + "B", 0)                # is_skey
    cred += struct.pack(endian + "I", 0x40A00000)       # flags
    cred += struct.pack(endian + "I", 0)                # addresses
    cred += struct.pack(endian + "I", 0)                # authdata
    cred += struct.pack(endian + "I", 4) + b"TICK"      # ticket
    cred += struct.pack(endian + "I", 0)                # second ticket
    raw += ccache_principal(endian, 1, b"CORP.LOCAL", [b"alice"], version)
    raw += cred
    with open(path, "wb") as fh:
        fh.write(raw)


def build_keytab(path, version, endian):
    raw = bytes([5, version])

    def entry(components, realm, enctype, key, kvno, kvno32=True):
        if version == 1:
            # v1 counts the realm as the first component
            body = struct.pack(endian + "H", len(components) + 1)
        else:
            body = struct.pack(endian + "H", len(components))
        body += struct.pack(endian + "H", len(realm)) + realm
        for component in components:
            body += struct.pack(endian + "H", len(component)) + component
        if version != 1:
            body += struct.pack(endian + "I", 1)        # principal name type
        body += struct.pack(endian + "I", 1700000000)   # timestamp
        body += struct.pack(endian + "B", kvno)
        body += struct.pack(endian + "H", enctype)
        body += struct.pack(endian + "H", len(key)) + key
        if kvno32:
            body += struct.pack(endian + "I", kvno)
        return struct.pack(endian + "i", len(body)) + body

    raw += entry([b"host", b"myhost"], b"CORP.LOCAL", 23,
                 bytes(range(16)), 3)
    raw += entry([b"host", b"myhost"], b"CORP.LOCAL", 18, b"A" * 32, 3)
    raw += struct.pack(endian + "i", -8) + b"\x00" * 8   # hole
    raw += entry([b"host", b"myhost"], b"CORP.LOCAL", 17, b"B" * 16, 7,
                 kvno32=False)
    raw += struct.pack(endian + "i", 0)                  # EOF
    with open(path, "wb") as fh:
        fh.write(raw)


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------

class ParserTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pylinikatz_test_")
        self.addCleanup(shutil.rmtree, self.tmp, True)


class TestTdbAndLdb(ParserTestBase):
    def test_sssd_hash_ldb_v1(self):
        path = os.path.join(self.tmp, "cache_v1.ldb")
        build_tdb(path, [(b"name=alice@CORP.LOCAL,cn=users",
                          build_ldb_v1(b"name=alice@CORP.LOCAL,cn=users",
                                       {b"cachedPassword": [HASH],
                                        b"lastCachedPassword": [b"1234"]}))])
        self.assertEqual(lk.extract_sssd_hashes(path),
                         [("alice@CORP.LOCAL", HASH.decode())])

    def test_sssd_hash_ldb_v2(self):
        path = os.path.join(self.tmp, "cache_v2.ldb")
        build_tdb(path, [(b"name=bob@CORP.LOCAL,cn=users",
                          build_ldb_v2(b"name=bob@CORP.LOCAL,cn=users",
                                       b"CN=bob@CORP.LOCAL",
                                       {b"cachedPassword": [HASH]}))])
        self.assertEqual(lk.extract_sssd_hashes(path),
                         [("bob@CORP.LOCAL", HASH.decode())])

    def test_ldb_bad_format_raises(self):
        with self.assertRaises(lk.ParseError):
            lk.ldb_unpack(struct.pack("<II", 0xDEADBEEF, 0) + b"\x00")

    def test_tdb_big_endian(self):
        path = os.path.join(self.tmp, "secrets_be.tdb")
        build_tdb(path, [(b"SECRETS/MACHINE_PASSWORD/CORP", b"Passw0rd!\x00")],
                  endian=">")
        self.assertEqual(list(lk.TdbFile(path).records()),
                         [(b"SECRETS/MACHINE_PASSWORD/CORP",
                           b"Passw0rd!\x00")])

    def test_tdb_mutex_header(self):
        path = os.path.join(self.tmp, "secrets_mutex.tdb")
        build_tdb(path, [(b"SECRETS/MACHINE_PASSWORD/CORP", b"Passw0rd!\x00")],
                  mutex_size=8192)
        records = list(lk.TdbFile(path).records())
        self.assertEqual(records[0][1], b"Passw0rd!\x00")


class TestCcache(ParserTestBase):
    def test_ccache_versions(self):
        for version, endian in ((2, "<"), (3, ">"), (4, ">")):
            path = os.path.join(self.tmp, "cc_v%d" % version)
            build_ccache(path, version, endian)
            principal, creds = lk.parse_ccache(path)
            self.assertEqual(principal, "alice@CORP.LOCAL")
            self.assertEqual(creds[0]["server"],
                             "krbtgt/CORP.LOCAL@CORP.LOCAL")
            self.assertEqual(creds[0]["enctype"], 18)
            self.assertEqual(creds[0]["key"], b"K" * 32)
            self.assertEqual(creds[0]["flags"], 0x40A00000)

    def test_display_ccache(self):
        path = os.path.join(self.tmp, "cc_v4")
        build_ccache(path, 4, ">")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            lk.display_ccache(path)
        text = out.getvalue()
        self.assertIn("Default principal: alice@CORP.LOCAL", text)
        self.assertIn("krbtgt/CORP.LOCAL@CORP.LOCAL", text)


class TestKeytab(ParserTestBase):
    def test_keytab_versions(self):
        for version, endian in ((1, "<"), (2, ">")):
            path = os.path.join(self.tmp, "kt_v%d" % version)
            build_keytab(path, version, endian)
            entries = lk.parse_keytab(path)
            self.assertEqual(len(entries), 3)
            self.assertEqual(entries[0]["principal"],
                             "host/myhost@CORP.LOCAL")
            self.assertEqual(entries[0]["enctype"], 23)
            self.assertEqual(entries[0]["key"], bytes(range(16)))
            self.assertEqual(entries[1]["key"], b"A" * 32)
            self.assertEqual(entries[2]["kvno"], 7)
            self.assertEqual(entries[2]["key"], b"B" * 16)

    def test_machine_info(self):
        path = os.path.join(self.tmp, "kt")
        build_keytab(path, 2, ">")
        account, domain, ntlm, aes128, aes256 = lk.keytab_machine_info(
            lk.parse_keytab(path))
        self.assertEqual((account, domain),
                         ("host/myhost", "CORP.LOCAL"))
        self.assertEqual(ntlm, bytes(range(16)).hex())
        self.assertEqual(aes128, (b"B" * 16).hex())
        self.assertEqual(aes256, (b"A" * 32).hex())


class TestMemoryHunt(unittest.TestCase):
    STRINGS = [b"junk", b"krb5cc_1234567890_XXXXXX", b"middle",
               b"Sup3rS3cret!", b"$6$abcdef12$" + b"a" * 86, b"x"]

    def test_hunt_passwords(self):
        self.assertEqual(lk.hunt_passwords(self.STRINGS),
                         [(1234567890, b"Sup3rS3cret!")])

    def test_hunt_hashes(self):
        self.assertEqual(lk.hunt_hashes(self.STRINGS),
                         [b"$6$abcdef12$" + b"a" * 86])

    def test_username_for_uid(self):
        path = "/tmp/krb5cc_1999999999_pylinikatz_test"
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        build_ccache(path, 4, ">")
        self.assertEqual(lk.username_for_uid(1999999999), "alice")

    def test_username_for_uid_missing(self):
        self.assertEqual(lk.username_for_uid(1999999998), "")


class TestVas(ParserTestBase):
    def test_vas_dump(self):
        database = os.path.join(self.tmp, "vas_auth.vdb")
        connection = sqlite3.connect(database)
        connection.execute(
            "CREATE TABLE authcache (krb5pname TEXT, sha1hash BLOB, "
            "legacyHash TEXT)")
        connection.execute(
            "INSERT INTO authcache VALUES ('bob@CORP.LOCAL', ?, 'lmhash')",
            (b"\x01\x02",))
        connection.commit()
        connection.close()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            lk.dump_vas_hashes(self.tmp, database)
        text = out.getvalue()
        self.assertIn("bob@CORP.LOCAL", text)
        self.assertIn("\\x01\\x02", text)
        self.assertIn("lmhash", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
