# Pylinikatz

Linikatz v2 in python3 with no dependencies

```
 ____        _ _       _ _         _
|  _ \ _   _| (_)_ __ (_) | ____ _| |_ ____
| |_) | | | | | | '_ \| | |/ / _` | __|_  /
|  __/| |_| | | | | | |   < (_| | |_ / /
|_|    \__, |_|_|_| |_|_|_|\_\__,_|\__/___|
       |___/
```

Pylinikatz is a post-exploitation tool to attack Active Directory on UNIX.
It is a pure-Python rewrite of [LinikatzV2](https://github.com/Orange-Cyberdefense/LinikatzV2),
which is itself based on [linikatz](https://github.com/CiscoCXSecurity/linikatz)
by Cisco CX Security.

**Zero third-party dependencies** — only the Python 3 standard library is used.
Every external helper of the original (`tdbdump`, `sqlite3` CLI, `gcore`,
`strings`, `klist`, `ktutil`) is replaced by a built-in implementation.

## What it extracts

| Data | Source |
|------|--------|
| Cached SHA-512 crypt hashes | SSSD caches (`/var/lib/sss/db/*.ldb`) |
| Samba machine secrets | `_PASSWORD` records in `/var/lib/samba/private/*` |
| Samba passdb hashes | `pdbedit -L -w` (only optional external binary) |
| VAS (Quest) authcache | `/var/opt/quest/vas/authcache/vas_auth.vdb` |
| Kerberos machine tickets | SSSD (`ccache_*`), VAS (`host.keytab`), PBIS (`krb5cc_lsass*`) |
| Kerberos user tickets | `/tmp/krb5*` |
| KCM tickets | `/var/lib/sss/secrets/secrets.ldb` (encrypted, needs `.secrets.mkey`) |
| Clear passwords | RAM of `sssd` / `vasd` / `lwsmd` processes |
| Machine account keys | `/etc/krb5.keytab` → NTLM hash, AES-128 and AES-256 keys |

## Requirements

* Linux host joined to Active Directory (SSSD / VAS / PBIS / Samba / FreeIPA)
* Root privileges
* Python 3.6+ (standard library only)
* `pdbedit` — optional, only for Samba passdb hashes

## Usage

```
$ python3 pylinikatz.py [-h] [-c] [--hash-output=<filename>] [-n] [-k]

        [-c --conf-files] : Create a local backup of configuration files
        [--hash-output=<filename>] : Sets hashes file output to the selected name
        [-n --no-file] : Removes file creation
        [-k --kerberos-tickets] : Save kerberos tickets in pylinikatz.<date>/kerberos
        [-h --help] : Print this ;)
```

Extracted data goes to **stdout**, progress messages (`[>]`, `[+]`, `[*]`, `[!]`)
go to **stderr** — so the output can be piped:

```
python3 pylinikatz.py > results.txt
python3 pylinikatz.py --hash-output=corporate_hashes.txt
```

### Output files

With `-n` nothing is written to disk. Otherwise a directory
`pylinikatz.<dd-mm-YYYY_HH-MM-SS>/` is created containing:

| Path | Contents |
|------|----------|
| `hashes.txt` | `account:sha512-crypt` lines from the SSSD caches (name configurable with `--hash-output=`) |
| `config/` | copies of the FreeIPA / SSSD / VAS / PBIS / Samba / Kerberos configuration files (with `-c`) |
| `kerberos_tickets/` | stolen ccache and keytab files (with `-k`) |

## Built-in format parsers

| Format | Replaces | Notes |
|--------|----------|-------|
| TDB1 | `tdbdump` | hash-chain walk, LE/BE auto-detection, mutex header support |
| LDB pack v1/v2 | grep on `tdbdump` output | structural unpack of SSSD cache records |
| FILE ccache v1–v4 | `klist -c -e -d -f` | same output layout, falls back to `klist` if parsing fails |
| keytab v1/v2 | `ktutil list`, `klist -K -e -k` | 32-bit kvno extension, hole handling |
| `/proc/<pid>/mem` | `gcore` + `strings` | anonymous mappings + `[heap]` + `[stack]`, no core files on disk |
| `sqlite3` module | `sqlite3` CLI | read-only access to the VAS authcache |

### Clear password hunting

`sssd`'s `krb5_child` leaves the user's password in memory next to the
`mkstemp` template of the ccache it is creating (`<uid>_XXXXXX`). Pylinikatz
reads the memory of every `sssd` / `vasd` / `lwsmd` process directly through
`/proc/<pid>/mem`, extracts printable strings and, for each template match,
reports the string two positions later together with the account name taken
from the matching `/tmp/krb5cc_<uid>*` ticket.

## Differences from the original

* No external tools required — everything is parsed natively (see table above)
* Memory dump reads `/proc/<pid>/mem` directly instead of writing core files
* Graceful degradation: unparsable tickets fall back to `klist` / `ktutil`
  when they are available

## Tests

```
python3 tests/test_parsers.py
```

The test suite builds synthetic TDB/LDB caches, ccaches (v1–v4), keytabs
(v1/v2) and a VAS sqlite database and verifies every built-in parser.

## Disclaimer

This tool is intended for **authorized security assessments only**. Accessing
computers without the permission of their owners is illegal. The authors and
contributors are not responsible for any misuse.

## Credits

* [linikatz](https://github.com/CiscoCXSecurity/linikatz) — Cisco CX Security
* [LinikatzV2](https://github.com/Orange-Cyberdefense/LinikatzV2) — Orange-Cyberdefense
* [SSSDKCMExtractor](https://github.com/mandiant/SSSDKCMExtractor) — reference for KCM secrets

## License

BSD 3-Clause — see [LICENSE](LICENSE).
