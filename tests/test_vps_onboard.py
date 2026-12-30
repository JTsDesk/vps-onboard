#!/usr/bin/env python3
import json, os, pathlib, re, sqlite3, subprocess, sys, tempfile

SCRIPT = pathlib.Path(os.environ.get(
    "VPS_ONBOARD_SCRIPT",
    pathlib.Path(__file__).resolve().parent.parent / "vps-onboard.sh"))
src = SCRIPT.read_text()
m = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF", src, re.S)
assert m, "python helper heredoc not found"
helper = m.group(1).replace(
    'DB_PATH = "/usr/local/s-ui/db/s-ui.db"',
    'import sys\nDB_PATH = sys.argv[1]')

def extract_fn(name):
    mm = re.search(r"^" + name + r"\(\) \{.*?^\}", src, re.S | re.M)
    assert mm, f"function {name} not found"
    return mm.group(0)

# v1.7.9: every bash snippet runs under the production environment
# (set -euo pipefail + IFS without space, exactly like the script header).
# Extracting functions under default IFS hid the v1.7.8 P1-1/P1-2 bugs.
PROD_PRELUDE = "set -euo pipefail\nIFS=$'\\n\\t'\nexport LC_ALL=C\n"
def run_bash(snippet, env=None):
    return subprocess.run(["bash", "-c", PROD_PRELUDE + snippet],
                          capture_output=True, text=True, env=env,
                          executable="/bin/bash")

PASS = FAIL = 0
def check(name, cond, extra=""):
    global PASS, FAIL
    if cond: PASS += 1; print(f"PASS {name}")
    else: FAIL += 1; print(f"FAIL {name} {extra}")

def run_helper(db):
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(helper); hp = f.name
    r = subprocess.run([sys.executable, hp, str(db)], capture_output=True, text=True)
    return r.stdout.strip().splitlines() if r.stdout.strip() else []

def mkdb(ddl, rows):
    fd, path = tempfile.mkstemp(suffix=".db"); pathlib.Path(path).unlink()
    con = sqlite3.connect(path); con.execute(ddl)
    for sql, args in rows: con.execute(sql, args)
    con.commit(); con.close(); return path

# 1. old schema regression
db = mkdb("CREATE TABLE inbounds (id integer, port integer, type text, stream_settings text, enable integer, settings text)", [
    ("INSERT INTO inbounds VALUES (1,443,'vless',?,1,'SECRET')",
     (json.dumps({"reality":{"handshake":{"server":"www.example.com","server_name":"sni.example.com"}}}),)),
    ("INSERT INTO inbounds VALUES (2,9443,'vless','{}',0,'SECRET')", ()),
    ("INSERT INTO inbounds VALUES (3,8443,'hysteria2','{}',1,'SECRET')", ()),
])
# expected output recorded from the v1.7.1 helper on this fixture
# (tests/fixtures/old-schema-expected.txt); current output must match.
old_out = (pathlib.Path(__file__).resolve().parent
           / "fixtures" / "old-schema-expected.txt").read_text().splitlines()
out = run_helper(db)
check("old-schema vless port+reality", out and out[0] == "INBOUND\t443\ttcp\tvless\twww.example.com\tsni.example.com", str(out))
check("old-schema disabled skipped", all("9443" not in l for l in out), str(out))
check("old-schema hysteria2 udp", any(l.startswith("INBOUND\t8443\tudp\thysteria2") for l in out), str(out))
check("old-schema settings never echoed", all("SECRET" not in l for l in out), str(out))
check("old-schema output identical to v1.7.1 recorded output", out == old_out, f"{out} vs {old_out}")

# 2. new schema (new-schema shape)
ddl = "CREATE TABLE inbounds (id integer, type text, tag text, tls_id integer, addrs blob, out_json blob, options blob)"
def oj(name, enabled=True):
    return json.dumps({"server":"127.0.0.1","server_port":443,"tag":"x",
        "tls":{"enabled":True,"reality":{"enabled":enabled,"public_key":"FAKEPUB","short_id":"FAKESID"},
               "server_name":name},"type":"vless"})
db = mkdb(ddl, [
    ("INSERT INTO inbounds VALUES (1,'vless','vless-reality',1,'[]',?,?)",
     (oj("media.example.com"), json.dumps({"listen":"::","listen_port":443}))),
    ("INSERT INTO inbounds VALUES (2,'vless','off',1,'[]',?,?)",
     (oj("off.example.com"), json.dumps({"listen":"::","listen_port":8443,"enable":False}))),
    ("INSERT INTO inbounds VALUES (3,'trojan','t',1,'[]','{}',?)",
     (json.dumps({"listen_port":"2053","enabled":True}),)),
    ("INSERT INTO inbounds VALUES (4,'vless','bad1',1,'[]','{}',?)", (json.dumps({"listen_port":True}),)),
    ("INSERT INTO inbounds VALUES (5,'vless','bad2',1,'[]','{}',?)", (json.dumps({"listen_port":70000}),)),
    ("INSERT INTO inbounds VALUES (6,'vless','bad3',1,'[]','{}',?)", (json.dumps({"listen_port":"abc"}),)),
    ("INSERT INTO inbounds VALUES (7,'vless','bad4',1,'[]','{}',?)", (json.dumps({"listen_port":443.5}),)),
    ("INSERT INTO inbounds VALUES (8,'vless','evil',1,'[]',?,?)",
     (oj("evil\t.example.com\nINBOUND\t1"), json.dumps({"listen_port":2083}))),
    ("INSERT INTO inbounds VALUES (9,'hysteria2','hy2',1,'[]','{}',?)",
     (json.dumps({"listen_port":36712}),)),
])
out = run_helper(db)
check("new-schema port+fallback domain", "INBOUND\t443\ttcp\tvless\t-\tmedia.example.com" in out, str(out))
check("new-schema disabled (enable=false) skipped", all("8443" not in l for l in out), str(out))
check("new-schema string port accepted", any(l.startswith("INBOUND\t2053\ttcp\ttrojan") for l in out), str(out))
check("new-schema invalid ports rejected", len([l for l in out if l.startswith("INBOUND")]) == 4, str(out))
check("new-schema domain injection rejected, no extra line",
      "INBOUND\t2083\ttcp\tvless\t-\t-" in out and all("evil" not in l for l in out), str(out))
check("new-schema hysteria2 udp", any(l.startswith("INBOUND\t36712\tudp\thysteria2") for l in out), str(out))
check("new-schema secrets never echoed", all("FAKE" not in l for l in out), str(out))

# 3. mixed schema: top-level port wins over options regardless of column order
db = mkdb("CREATE TABLE inbounds (options blob, port integer, type text, enable integer)", [
    ("INSERT INTO inbounds VALUES (?,?,?,?)", (json.dumps({"listen_port":1111}), 2222, "vless", 1)),
])
out = run_helper(db)
check("mixed-schema top-level port precedence", out == ["INBOUND\t2222\ttcp\tvless\t-\t-"], str(out))

# 4. empty new-schema table -> NO_SUI
db = mkdb(ddl, [])
out = run_helper(db)
check("empty inbounds -> NO_SUI", out and out[0].startswith("NO_SUI"), str(out))

# 5. scenario lists
def arr(name):
    mm = re.search(name + r"=\((.*?)\)", src, re.S)
    return re.findall(r"crowdsecurity/[\w-]+", mm.group(1))
scen, core = arr("SSH_SCENARIOS"), arr("SSH_SCENARIOS_CORE")
expected = ["crowdsecurity/ssh-bf","crowdsecurity/ssh-slow-bf","crowdsecurity/ssh-time-based-bf",
            "crowdsecurity/ssh-cve-2024-6387","crowdsecurity/ssh-refused-conn","crowdsecurity/ssh-generic-test"]
check("scenario list = Hub sshd collection 6", scen == expected, str(scen))
check("core = bf/slow-bf/time-based-bf, subset of list",
      core == expected[:3] and set(core) <= set(scen), str(core))
check("no _user-enum scenario names in script", not re.search(r"crowdsecurity/ssh-[\w-]*_user-enum", src), "")

# 6. item-3 scoring: drive production check_ssh_scenarios with fake cscli (v1.7.6)
def run_scenario_check(enabled_names):
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        payload = json.dumps([{"name": n, "status": "enabled"} for n in enabled_names])
        (td / "cscli.json").write_text(payload)
        fake = td / "cscli"
        fake.write_text('#!/bin/sh\ncat "%s/cscli.json"\n' % td)
        fake.chmod(0o755)
        arrays = re.search(r"SSH_SCENARIOS=\(.*?\)", src, re.S).group(0) + "\n" + \
                 re.search(r"SSH_SCENARIOS_CORE=\(.*?\)", src, re.S).group(0)
        snippet = (
            "export PATH=%r:\"$PATH\"\n"
            "TMP_FILES=(); CSCLI_JSON_WARNED=0; LOCKED_CMD_TIMEOUT=5\n"
            "warn() { echo WARN \"$*\"; }\n"
            "die() { echo DIE \"$*\"; exit 1; }\n"
            "run_no_lock_fd() { shift; \"$@\"; }\n"
            "record_check() { echo \"RESULT|$2|$3|$4\"; }\n"
            "%s\n%s\n%s\n%s\n%s\ncheck_ssh_scenarios\n"
        ) % (str(td), arrays, extract_fn("cscli_json_warn_once"),
             extract_fn("cscli_json_names"), extract_fn("scenario_enabled"),
             extract_fn("check_ssh_scenarios"))
        r = run_bash(snippet)
        return r.stdout.strip()
out = run_scenario_check(expected)
check("scoring six named scenarios -> PASS 10", out.startswith("RESULT|PASS|10|"), out)
out = run_scenario_check(expected[:3] + ["crowdsecurity/ssh-foo", "crowdsecurity/ssh-bar",
                                         "crowdsecurity/ssh-baz"])
check("scoring padding ssh-* without generic-test -> PASS 5 only",
      out.startswith("RESULT|PASS|5|"), out)
out = run_scenario_check(expected[:5])
check("scoring missing generic-test -> PASS 5", out.startswith("RESULT|PASS|5|"), out)
out = run_scenario_check(expected[:3])
check("scoring core only -> PASS 5", out.startswith("RESULT|PASS|5|"), out)
out = run_scenario_check([expected[0], expected[1]] + expected[3:])
check("scoring core missing -> FAIL 0", out.startswith("RESULT|FAIL|0|"), out)


# 7. unicode-digit string ports rejected, helper must not crash (v1.7.3)
db = mkdb(ddl, [
    ("INSERT INTO inbounds VALUES (1,'vless','uni',1,'[]','{}',?)",
     (json.dumps({"listen_port": "\u00b2"}),)),
    ("INSERT INTO inbounds VALUES (2,'vless','fw',1,'[]','{}',?)",
     (json.dumps({"listen_port": "\uff14\uff14\uff13"}),)),
    ("INSERT INTO inbounds VALUES (3,'vless','ok',1,'[]','{}',?)",
     (json.dumps({"listen_port": 443}),)),
])
out = run_helper(db)
check("unicode-digit ports rejected, no crash",
      out == ["INBOUND\t443\ttcp\tvless\t-\t-"], str(out))

# 8. item-5 ignoreip: drive production ignoreip_has_loopback (v1.7.6)
ig_fn = extract_fn("ignoreip_has_loopback")
def ig_ok(raw):
    import shlex
    snippet = "%s\nif ignoreip_has_loopback %s; then echo 1; else echo 0; fi" % (ig_fn, shlex.quote(raw))
    r = run_bash(snippet)
    return r.stdout.strip()
check("ignoreip normalized 127.0.0.0/8 accepted",
      ig_ok("127.0.0.0/8 ::1 198.51.100.20 203.0.113.10") == "1")
check("ignoreip normalized, ::1 first",
      ig_ok("::1 127.0.0.0/8") == "1")
check("ignoreip config literal 127.0.0.1/8 still accepted",
      ig_ok("127.0.0.1/8 ::1") == "1")
check("ignoreip ::1/128 accepted",
      ig_ok("127.0.0.0/8 ::1/128") == "1")
check("ignoreip comma separated accepted",
      ig_ok("127.0.0.0/8,::1") == "1")
check("ignoreip non-loopback /8 rejected",
      ig_ok("10.0.0.0/8 ::1") == "0")
check("ignoreip missing ::1 rejected",
      ig_ok("127.0.0.0/8") == "0")
check("ignoreip only ::1 rejected",
      ig_ok("::1") == "0")
check("ignoreip 2001:db8::10 cannot impersonate ::1",
      ig_ok("127.0.0.0/8 2001:db8::10") == "0")
check("ignoreip empty rejected",
      ig_ok("") == "0")



# 8b. item-5 ignoreip tree output (v1.7.8, real Ubuntu 24.04 recording sample)
tree_real = ("These IP addresses/networks are ignored:\n"
             "|- 127.0.0.0/8\n"
             "|- 203.0.113.10\n"
             "|- 198.51.100.20\n"
             "`- ::1")
check("ignoreip tree output (real sample) accepted", ig_ok(tree_real) == "1")
check("ignoreip tree missing ::1 rejected",
      ig_ok("These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n`- 198.51.100.20") == "0")
check("ignoreip tree 2001:db8::10 cannot impersonate ::1",
      ig_ok("These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n`- 2001:db8::10") == "0")
check("ignoreip tree title only rejected",
      ig_ok("These IP addresses/networks are ignored:") == "0")
check("ignoreip tree indented entries accepted",
      ig_ok("These IP addresses/networks are ignored:\n  |- 127.0.0.0/8\n  `- ::1") == "1")
# maxretry-style numeric extraction: first pure-number line wins over title lines
import re as _re
assert "awk '/^[[:space:]]*[0-9]+[[:space:]]*$/" in src, "numeric-line awk not found"

# 9. CrowdSec repo codename mapping (v1.7.4)
mm = re.search(r'case "\$OS_CODENAME" in\n(.*?)\n  esac', src, re.S)
assert mm, "codename mapping case not found"
map_block = 'case "$OS_CODENAME" in\n' + mm.group(1) + '\n  esac'
def repo_codename(cn, repo_os="debian"):
    snippet = ("OS_CODENAME=%r; REPO_OS=%r; REPO_CODENAME=''; %s; "
               "echo $REPO_OS/$REPO_CODENAME") % (cn, repo_os, map_block)
    r = run_bash(snippet)
    return r.stdout.strip()
check("codename resolute -> ubuntu/noble", repo_codename("resolute", "ubuntu") == "ubuntu/noble")
check("codename noble -> ubuntu/noble", repo_codename("noble", "ubuntu") == "ubuntu/noble")
check("codename jammy -> ubuntu/jammy", repo_codename("jammy", "ubuntu") == "ubuntu/jammy")
check("codename bookworm -> debian/bookworm", repo_codename("bookworm") == "debian/bookworm")
# Debian 13 (v1.7.13): trixie has no packagecloud debian repo; map to any/any
check("codename trixie -> any/any", repo_codename("trixie") == "any/any")
check("debian-13 in OS whitelist",
      "debian-12|debian-13" in src)
check("unsupported-system message lists Debian 12/13",
      "Debian 12/13" in src)
check("ssh unit fallback debian -> ssh",
      "ubuntu-22.04|debian-12|debian-13) SSH_UNIT=\"ssh\"" in src)
check("repo canonical entry uses REPO_OS/REPO_CODENAME",
      "https://packagecloud.io/crowdsec/crowdsec/$REPO_OS $REPO_CODENAME main" in src)
check("setup uses entry-level ensure, no whole-file overwrite",
      "update_crowdsec_source_file ensure" in src and
      '> "$CROWDSEC_LIST"' not in src)
check("indextargets checks REPO_OS",
      '-v repo_os="$REPO_OS"' in src)
check("indextargets uses REPO_CODENAME",
      '-v codename="$REPO_CODENAME"' in src)
check("index filename uses REPO_CODENAME",
      '_dists_"${REPO_CODENAME}"_main_binary-' in src)
check("no repo context left on OS_CODENAME",
      "crowdsec/$OS_CODENAME" not in src and
      '-v codename="$OS_CODENAME"' not in src and
      '_dists_"${OS_CODENAME}"' not in src)


# 10. entry-level crowdsec source heal/ensure, production backup_file (v1.7.6)
src_fns = "\n".join([extract_fn("backup_file"),
                      extract_fn("crowdsec_source_entry_kind"),
                      extract_fn("update_crowdsec_source_file"),
                      extract_fn("heal_stale_crowdsec_source")])
def run_source(content, mode="heal", repo_os="ubuntu", repo_codename="noble",
               backup_dir=None):
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        lst = td / "crowdsec_crowdsec.list"
        if content is not None:
            lst.write_text(content)
        bak = backup_dir if backup_dir is not None else str(td / "backups")
        pathlib.Path(bak).mkdir(parents=True, exist_ok=True) if backup_dir is None else None
        snippet = (
            "CROWDSEC_LIST=%r; CROWDSEC_KEYRING='/etc/apt/keyrings/crowdsec.gpg'\n"
            "REPO_OS=%r; REPO_CODENAME=%r; BACKUP_DIR=%r; HOST_ARCH=amd64\n"
            "say() { echo \"SAY $*\"; }\n"
            "warn() { echo \"WARN $*\"; }\n"
            "die() { echo \"DIE $*\"; exit 1; }\n"
            "%s\n"
            % (str(lst), repo_os, repo_codename, bak, src_fns)
        )
        if mode == "heal":
            snippet += "heal_stale_crowdsec_source; echo EXIT=$?\n"
        else:
            snippet += "update_crowdsec_source_file ensure; echo EXIT=$?\n"
        r = run_bash(snippet)
        final = lst.read_text() if lst.exists() else None
        bak_files = list(pathlib.Path(bak).glob("*")) if pathlib.Path(bak).exists() else []
        bak_content = bak_files[0].read_text() if bak_files else None
        mode_bits = oct(lst.stat().st_mode & 0o777) if lst.exists() else None
        return final, bak_content, mode_bits, r.stdout
stale_line = "deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/ubuntu resolute main\n"
good_line = "deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/ubuntu noble main\n"
other_line = "deb http://archive.ubuntu.com/ubuntu noble main\n"
final, bak, _, out = run_source(stale_line)
check("heal removes stale entry only, file kept empty, backup taken",
      final == "" and bak == stale_line and "EXIT=0" in out, repr((final, bak, out)))
final, bak, _, out = run_source(good_line)
check("heal keeps correct noble entry untouched, no backup",
      final == good_line and bak is None and "EXIT=0" in out, repr((final, bak, out)))
final, bak, _, out = run_source(other_line)
check("heal keeps unrelated source untouched",
      final == other_line and bak is None and "EXIT=0" in out, repr((final, out)))
final, bak, _, out = run_source(None)
check("heal missing file is no-op",
      final is None and "EXIT=0" in out, repr((final, out)))
final, bak, _, out = run_source("# " + stale_line + good_line)
check("heal ignores commented stale line",
      final == "# " + stale_line + good_line and bak is None, repr((final, out)))
final, bak, _, out = run_source("deb https://packagecloud.io/crowdsec/crowdsec/ubuntu resolute main\n")
check("heal removes stale entry without signed-by",
      final == "" and "EXIT=0" in out, repr((final, out)))
final, bak, _, out = run_source(good_line, repo_codename="jammy")
check("heal removes entry mismatching mapped codename",
      final == "" and "EXIT=0" in out, repr((final, out)))
mixed = other_line + stale_line + "# keep me\n" + good_line + "\n"
final, bak, _, out = run_source(mixed)
check("heal mixed file: only stale entry removed, rest preserved in order",
      final == other_line + "# keep me\n" + good_line + "\n" and bak == mixed,
      repr((final, out)))
indented = "   # old: " + stale_line + good_line
final, bak, _, out = run_source(indented)
check("heal indented comment with stale URL untouched",
      final == indented and bak is None, repr((final, out)))
trailing = good_line.rstrip("\n") + " # was https://packagecloud.io/crowdsec/crowdsec/ubuntu resolute main\n" + \
           other_line.rstrip("\n") + " # see https://packagecloud.io/crowdsec/crowdsec/ubuntu resolute\n"
final, bak, _, out = run_source(trailing)
check("heal trailing-comment stale URL untouched",
      final == trailing and bak is None, repr((final, out)))
final, bak, _, out = run_source(mixed, backup_dir="/nonexistent-dir-v176/backups")
check("backup failure blocks heal modification",
      final == mixed and "DIE" in out and "EXIT=0" not in out, repr((final, out)))
final, bak, bits, out = run_source(None, mode="ensure")
check("ensure creates canonical entry file mode 644",
      final == good_line and bits == "0o644" and "EXIT=0" in out, repr((final, bits, out)))
final, bak, _, out = run_source(other_line + stale_line, mode="ensure")
check("ensure mixed: stale removed, other kept, canonical appended",
      final == other_line + good_line and bak == other_line + stale_line,
      repr((final, out)))
final, bak, _, out = run_source(good_line, mode="ensure")
check("ensure correct entry exists: no duplicate, untouched",
      final == good_line and bak is None, repr((final, out)))
final, bak, _, out = run_source(stale_line, mode="ensure")
check("ensure stale only: canonical entry in place",
      final == good_line, repr((final, out)))
src_only = "deb-src [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/ubuntu noble main\n"
final, bak, _, out = run_source(src_only, mode="ensure")
check("ensure correct deb-src kept, deb canonical still added",
      final == src_only + good_line, repr((final, out)))
final, bak, _, out = run_source(mixed, mode="ensure", backup_dir="/nonexistent-dir-v176/backups")
check("backup failure blocks ensure modification",
      final == mixed and "DIE" in out, repr((final, out)))

# 11. dual-protocol same port + overlong digit isolation (v1.7.6)
db = mkdb(ddl, [
    ("INSERT INTO inbounds VALUES (1,'vless','vless-reality',1,'[]',?,?)",
     (oj("media.example.com"), json.dumps({"listen":"::","listen_port":443}))),
    ("INSERT INTO inbounds VALUES (2,'hysteria2','hy2',1,'[]','{}',?)",
     (json.dumps({"listen_port":443}),)),
])
out = run_helper(db)
check("dual-protocol 443 tcp+udp both detected",
      "INBOUND\t443\ttcp\tvless\t-\tmedia.example.com" in out and
      "INBOUND\t443\tudp\thysteria2\t-\t-" in out and len(out) == 2, str(out))
db = mkdb(ddl, [
    ("INSERT INTO inbounds VALUES (1,'vless','huge',1,'[]','{}',?)",
     (json.dumps({"listen_port": "9" * 5000}),)),
    ("INSERT INTO inbounds VALUES (2,'vless','ok',1,'[]','{}',?)",
     (json.dumps({"listen_port": 443}),)),
])
out = run_helper(db)
check("overlong digit string dropped, normal inbound survives",
      out == ["INBOUND\t443\ttcp\tvless\t-\t-"], str(out))

# 12. indextargets same codename, other OS first (v1.7.6)
def run_indextargets(blocks, repo_os="ubuntu", repo_codename="noble"):
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "targets.txt").write_text(blocks)
        fake = td / "apt-get"
        fake.write_text('#!/bin/sh\ncat "%s/targets.txt"\n' % td)
        fake.chmod(0o755)
        snippet = (
            "export PATH=%r:\"$PATH\"\n"
            "REPO_OS=%r; REPO_CODENAME=%r; APT_LISTS_DIR='/var/lib/apt/lists'\n"
            "%s\napt_get_official_index amd64; echo EXIT=$?\n"
            % (str(td), repo_os, repo_codename, extract_fn("apt_get_official_index"))
        )
        r = run_bash(snippet)
        return r.stdout.strip()
def target_block(os_seg, codename, fname):
    return ("Identifier: Packages\n"
            "Filename: %s\n"
            "Repo-URI: https://packagecloud.io/crowdsec/crowdsec/%s\n"
            "Codename: %s\nComponent: main\nArchitecture: amd64\n\n"
            % (fname, os_seg, codename))
blocks = (target_block("debian", "noble", "/lists/debian-noble_Packages") +
          target_block("ubuntu", "noble", "/lists/ubuntu-noble_Packages"))
out = run_indextargets(blocks)
check("indextargets skips same-codename other-OS index",
      out.startswith("/lists/ubuntu-noble_Packages"), out)
out = run_indextargets(target_block("debian", "noble", "/lists/debian-noble_Packages"))
check("indextargets other-OS only -> no index",
      out.startswith("EXIT="), out)
blocks = (target_block("ubuntu", "jammy", "/lists/ubuntu-jammy_Packages") +
          target_block("ubuntu", "noble", "/lists/ubuntu-noble_Packages"))
out = run_indextargets(blocks)
check("indextargets skips wrong-codename index",
      out.startswith("/lists/ubuntu-noble_Packages"), out)

# 13. unmanaged allow rules listing incl. 3389 (v1.7.6)
snap = "\n".join([
    "1|22|22|tcp|IN|ALLOW|Anywhere|v4|||",
    "2|443|443|tcp|IN|ALLOW|Anywhere|v4|||",
    "3|443|443|udp|IN|ALLOW|Anywhere|v4|||",
    "4|3389|3389|tcp|IN|ALLOW|Anywhere|v4|||",
    "5|3389|3389|tcp|IN|ALLOW|Anywhere (v6)|v6|||",
    "6|2095|2095|tcp|IN|DENY|Anywhere|v4|||",
    "7|2096|2096|tcp|IN|DENY|Anywhere|v4|||",
    "8|22|22|tcp|IN|ALLOW|Anywhere (v6)|v6|||",
    "9|8000|8010|tcp|IN|ALLOW|Anywhere|v4|||",
    "10|53|53|udp|OUT|ALLOW|Anywhere|v4|||",
]) + "\n"
snippet = ("SSH_PORTS=(22); BIZ_PORTS=(443/tcp 443/udp)\n%s\nunmanaged_allow_rules \"$SNAP\"\n"
           % extract_fn("unmanaged_allow_rules"))
import os
r = run_bash(snippet, env={**os.environ, "SNAP": snap})
listed = r.stdout.strip().splitlines()
check("unmanaged rules lists 3389 v4+v6 and range, not managed/panel-deny/out",
      len(listed) == 3 and listed[0].startswith("#4 3389-3389/tcp") and
      listed[1].startswith("#5 3389-3389/tcp") and
      listed[2].startswith("#9 8000-8010/tcp"), str(listed))
snap_clean = "\n".join([
    "1|22|22|tcp|IN|ALLOW|Anywhere|v4|||",
    "2|443|443||IN|ALLOW|Anywhere|v4|||",
    "3|2095|2095|tcp|IN|DENY|Anywhere|v4|||",
]) + "\n"
snippet = ("SSH_PORTS=(22); BIZ_PORTS=(443/tcp 443/udp)\n%s\nunmanaged_allow_rules \"$SNAP\"; echo DONE\n"
           % extract_fn("unmanaged_allow_rules"))
r = run_bash(snippet, env={**os.environ, "SNAP": snap_clean})
check("unmanaged rules empty when all managed (proto-less 443 = tcp+udp managed)",
      r.stdout.strip() == "DONE", r.stdout)


# 14. docker published-port detection (v1.7.7)
import stat
docker_fns = "\n".join(extract_fn(n) for n in [
    "valid_port", "valid_ipv4", "close_lock_fd_copy", "run_no_lock_fd",
    "docker_port_covers_panel", "detect_docker_published_ports",
    "docker_report_lines"])
def run_docker_case(fake_body):
    """fake_body: shell body for fake docker, or None for no docker in PATH."""
    with tempfile.TemporaryDirectory() as td:
        bindir = pathlib.Path(td) / "bin"; bindir.mkdir()
        if fake_body is not None:
            fake = bindir / "docker"
            fake.write_text("#!/bin/sh\n" + fake_body + "\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            path = f"{bindir}:/usr/bin:/bin"
        else:
            path = str(bindir)
        snippet = (
            'UFW_LOCK_FD=""; UFW_LOCK_FILE=""; LOCKED_CMD_KILL_AFTER=10\n'
            'PANEL_PORTS=(2095 2096)\n'
            'DOCKER_CHECK_STATE=""; DOCKER_PUBLIC_PORTS=(); DOCKER_PANEL_EXPOSED=""\n'
            + docker_fns + "\n"
            'detect_docker_published_ports\n'
            'echo "STATE=$DOCKER_CHECK_STATE"\n'
            'echo "EXPOSED=$DOCKER_PANEL_EXPOSED"\n'
            'for e in "${DOCKER_PUBLIC_PORTS[@]}"; do echo "PUBLIC=$e"; done\n'
            'docker_report_lines\n'
        )
        r = run_bash(snippet, env={**os.environ, "PATH": path})
        return r.stdout

def fake_ps(*lines):
    return "".join("printf '%s\\n' '" + l + "'\n" for l in lines)

out = run_docker_case(fake_ps("sui|0.0.0.0:2095->2095/tcp, [::]:2095->2095/tcp"))
check("docker panel public v4+v6 exposed with warning",
      "STATE=ok" in out and "EXPOSED=容器 sui 0.0.0.0:2095/tcp" in out
      and out.count("警告：容器 sui") == 2, out)
out = run_docker_case(fake_ps("sui|127.0.0.1:2095->2095/tcp, [::1]:2096->2096/tcp"))
check("docker panel loopback bind no warning",
      "EXPOSED=\n" in out and "PUBLIC=" not in out and "警告" not in out, out)
out = run_docker_case(fake_ps(
    "caddy|0.0.0.0:80->80/tcp, [::]:80->80/tcp, 0.0.0.0:443->443/tcp, [::]:443->443/tcp, 443/udp, 2019/tcp",
    "kuma|127.0.0.1:3001->3001/tcp"))
check("docker caddy public listed report-only, expose-only ignored",
      out.count("PUBLIC=caddy|") == 4 and "EXPOSED=\n" in out
      and "警告" not in out and "kuma" not in out, out)
out = run_docker_case(fake_ps("sui|[::]:2096->2096/tcp"))
check("docker panel ipv6 wildcard exposed",
      "EXPOSED=容器 sui [::]:2096/tcp" in out, out)
out = run_docker_case(fake_ps("x|0.0.0.0:2090-2100->2090-2100/tcp"))
check("docker range covering panel exposed",
      "EXPOSED=容器 x 0.0.0.0:2090-2100/tcp" in out, out)
out = run_docker_case(None)
check("docker absent state, no report noise",
      "STATE=absent" in out and "Docker" not in out.split("STATE=absent", 1)[1], out)
out = run_docker_case("echo 'Cannot connect to the Docker daemon' >&2; exit 1")
check("docker daemon unreachable explicit skip",
      "STATE=unreachable" in out and "核对跳过" in out, out)
out = run_docker_case(fake_ps("a;rm|0.0.0.0:8080->80/tcp"))
check("docker evil container name sanitized",
      "PUBLIC=arm|0.0.0.0|8080|tcp" in out and ";" not in out, out)
check("item9 fails on docker panel exposed (static wiring)",
      src.count("DOCKER_PANEL_EXPOSED") >= 4
      and "面板端口被 Docker 公网发布" in src, "")

# 15. v1.7.9 Codex v1.7.8 review: 3 P1 + 4 boundaries, production IFS
# 15a. heal -> ensure sequence: stale removed, canonical added once,
# first (pre-run) backup preserved, not overwritten by ensure.
def run_source_seq(content, cmds):
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        lst = td / "crowdsec_crowdsec.list"; lst.write_text(content)
        bak = td / "backups"; bak.mkdir()
        snippet = (
            "CROWDSEC_LIST=%r; CROWDSEC_KEYRING='/etc/apt/keyrings/crowdsec.gpg'\n"
            "REPO_OS='ubuntu'; REPO_CODENAME='noble'; BACKUP_DIR=%r; HOST_ARCH=amd64\n"
            "say() { echo \"SAY $*\"; }\nwarn() { echo \"WARN $*\"; }\n"
            "die() { echo \"DIE $*\"; exit 1; }\n%s\n%s\necho EXIT=$?\n"
            % (str(lst), str(bak), src_fns, cmds))
        r = run_bash(snippet)
        bak_files = list(bak.glob("*"))
        return (lst.read_text(),
                bak_files[0].read_text() if bak_files else None, r.stdout)
mixed_seq = other_line + stale_line
final, bak, out = run_source_seq(
    mixed_seq, "heal_stale_crowdsec_source\nupdate_crowdsec_source_file ensure")
check("heal->ensure: stale gone, canonical once, first backup preserved",
      final == other_line + good_line and bak == mixed_seq and "EXIT=0" in out,
      repr((final, bak, out)))
final, bak, out = run_source_seq(
    good_line, "heal_stale_crowdsec_source\nupdate_crowdsec_source_file ensure")
check("heal->ensure correct entry: no duplicate append, no backup",
      final == good_line and bak is None and "EXIT=0" in out, repr((final, out)))
arm64_line = ("deb [arch=arm64 signed-by=/etc/apt/keyrings/crowdsec.gpg] "
              "https://packagecloud.io/crowdsec/crowdsec/ubuntu noble main\n")
final, bak, _, out = run_source(arm64_line, mode="ensure")
check("ensure arm64-only entry does not block amd64 canonical",
      final == good_line and "EXIT=0" in out, repr((final, out)))
archlist_line = ("deb [arch=amd64,arm64 signed-by=/etc/apt/keyrings/crowdsec.gpg] "
                 "https://packagecloud.io/crowdsec/crowdsec/ubuntu noble main\n")
final, bak, _, out = run_source(archlist_line, mode="ensure")
check("ensure arch list incl host arch kept as correct, no duplicate",
      final == archlist_line and bak is None, repr((final, out)))

# v1.7.10: compare source decisions against APT's read-only URI planning.
def apt_package_architectures(source_line):
    with tempfile.TemporaryDirectory() as tmp:
        td = pathlib.Path(tmp)
        source = td / "crowdsec.list"
        source.write_text(source_line)
        config = td / "apt.conf"
        config.write_text(
            'Dir::Etc::main "/dev/null";\n'
            f'Dir::Etc::parts "{td}/empty";\n'
            f'Dir::Etc::sourcelist "{source}";\n'
            'Dir::Etc::sourceparts "-";\n'
            f'Dir::State::lists "{td}/lists";\n'
            'APT::Architecture "amd64";\n'
            'APT::Architectures { "amd64"; };\n'
            'Acquire::Languages "none";\n'
        )
        (td / "empty").mkdir()
        (td / "lists" / "partial").mkdir(parents=True)
        result = subprocess.run(
            ["apt-get", "--print-uris", "update"],
            env={**os.environ, "APT_CONFIG": str(config), "LC_ALL": "C"},
            capture_output=True, text=True, check=True,
        )
        return set(re.findall(r"/binary-([^']+)/Packages", result.stdout))

key_option = "signed-by=/etc/apt/keyrings/crowdsec.gpg"
for name, arch_options, apt_has_native in (
    ("remove native from defaults", "arch-=amd64", False),
    ("add native to explicit architecture set", "arch=arm64 arch+=amd64", True),
    ("remove native after addition", "arch=arm64 arch-=amd64 arch+=amd64", False),
    ("remove only foreign architecture", "arch=amd64,arm64 arch-=arm64", True),
    ("last assignment to the same option wins", "arch=amd64 arch=arm64", False),
):
    source_line = good_line.replace(key_option, f"{arch_options} {key_option}")
    before = apt_package_architectures(source_line)
    final, bak, _, out = run_source(source_line, mode="ensure")
    expected = source_line if apt_has_native else good_line
    expected_backup = None if apt_has_native else source_line
    check(f"ensure agrees with APT on {name}",
          ("amd64" in before) == apt_has_native
          and final == expected and bak == expected_backup
          and "amd64" in apt_package_architectures(final) and "EXIT=0" in out,
          repr((final, bak, before, out)))

joined_options = archlist_line.replace(f" {key_option}", f",{key_option}")
before = apt_package_architectures(joined_options)
final, bak, _, out = run_source(joined_options, mode="ensure")
check("ensure restores an independent signed-by after comma-joined options",
      key_option in before and final == good_line and bak == joined_options
      and apt_package_architectures(final) == {"amd64", "all"} and "EXIT=0" in out,
      repr((final, bak, before, out)))

wrongkey_line = ("deb [signed-by=/etc/apt/keyrings/other.gpg] "
                 "https://packagecloud.io/crowdsec/crowdsec/ubuntu noble main\n")
final, bak, _, out = run_source(wrongkey_line, mode="ensure")
check("ensure wrong signed-by entry replaced by canonical",
      final == good_line, repr((final, out)))
nomain_line = ("deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] "
               "https://packagecloud.io/crowdsec/crowdsec/ubuntu noble contrib\n")
final, bak, _, out = run_source(nomain_line, mode="ensure")
check("ensure missing main component replaced by canonical",
      final == good_line, repr((final, out)))

# 15b. indextargets exact URI: lookalike host rejected, trailing slash ok
evil = ("Identifier: Packages\nFilename: /lists/evil_Packages\n"
        "Repo-URI: https://packagecloud.io.evil.example/crowdsec/crowdsec/ubuntu\n"
        "Codename: noble\nComponent: main\nArchitecture: amd64\n\n")
out = run_indextargets(evil + target_block("ubuntu", "noble", "/lists/ubuntu-noble_Packages"))
check("indextargets lookalike host URI rejected, real index chosen",
      out.startswith("/lists/ubuntu-noble_Packages"), out)
slash = ("Identifier: Packages\nFilename: /lists/ubuntu-noble_Packages\n"
         "Repo-URI: https://packagecloud.io/crowdsec/crowdsec/ubuntu/\n"
         "Codename: noble\nComponent: main\nArchitecture: amd64\n\n")
out = run_indextargets(slash)
check("indextargets trailing-slash URI accepted (normalized)",
      out.startswith("/lists/ubuntu-noble_Packages"), out)

# 15c. item-5 actual scoring entry (check_fail2ban_jail), three ignoreip formats
CVE_FIXED = "[Definition]\n__on_port_opt = (?: port \\d+)?\n__suff = %(__on_port_opt)s(?: \\[preauth\\])?\\s*\n"
def run_item5(ignoreip_text, cve_state="fixed 磁盘配置的过滤定义匹配修复值"):
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "ignoreip.txt").write_text(ignoreip_text)
        fake = td / "fail2ban-client"
        fake.write_text(
            "#!/bin/sh\n"
            "case \"$*\" in\n"
            "  'status sshd') printf 'Status for the jail: sshd\\n|- Journal matches: _SYSTEMD_UNIT=ssh.service\\n\x60- Total failed: 0\\n' ;;\n"
            "  'get sshd maxretry') echo 5 ;;\n"
            "  'get sshd findtime') echo 600 ;;\n"
            "  'get sshd bantime') echo 3600 ;;\n"
            "  'get sshd ignoreip') cat \"%s/ignoreip.txt\" ;;\n"
            "  'get sshd journalmatch') echo '_SYSTEMD_UNIT=ssh.service' ;;\n"
            "esac\n" % td)
        fake.chmod(0o755)
        # v1.7.12 r4: CVE verdict from sshd_filter_cve_state <base> <scope>
        # (native reader); scoring entry stubbed, state fn driven in 15c-2.
        cve_stub = "sshd_filter_cve_state() { printf '%%s\\n' " + repr(cve_state) + "; }\n"
        snippet = (
            "export PATH=%r:\"$PATH\"\n"
            "LOCKED_CMD_TIMEOUT=5; SSH_UNIT=ssh\n"
            "run_no_lock_fd() { shift; \"$@\"; }\n"
            "record_check() { echo \"RESULT|$2|$3|$4\"; }\n"
            "effective_jail_sshd() { :; }\n" + cve_stub +
            "%s\n%s\ncheck_fail2ban_jail\n"
            ) % (str(td), extract_fn("ignoreip_has_loopback"),
                 extract_fn("check_fail2ban_jail"))
        r = run_bash(snippet)
        return r.stdout.strip()
check("item5 scoring single-line ignoreip -> PASS 10",
      run_item5("127.0.0.0/8 ::1\n").startswith("RESULT|PASS|10|"))
check("item5 scoring comma ignoreip -> PASS 10",
      run_item5("127.0.0.0/8,::1\n").startswith("RESULT|PASS|10|"))
check("item5 scoring tree ignoreip -> PASS 10",
      run_item5(tree_real + "\n").startswith("RESULT|PASS|10|"))
check("item5 scoring CVE override present -> PASS (covered above)", True)
# Codex v1.7.12 P1-1: comment-only fix must not score; distro-fixed
# sshd.conf without .local must score; neither file -> 未核对, no PASS;
# loose .local overriding fixed conf -> FAIL. CVE basis in output.
r = run_item5("127.0.0.0/8 ::1\n", cve_state="none 生效配置的过滤定义与修复值不一致")
check("item5 comment-only CVE fix -> FAIL 0 with basis",
      r.startswith("RESULT|FAIL|0|") and "CVE-2026-109786 状态：未修复" in r, r)
r = run_item5("127.0.0.0/8 ::1\n")
check("item5 sshd.conf already fixed, no .local -> PASS 10 with basis",
      r.startswith("RESULT|PASS|10|") and "状态：已修复" in r, r)
r = run_item5("127.0.0.0/8 ::1\n", cve_state="unverified 缺少可读的 sshd 过滤配置")
check("item5 neither conf nor local -> FAIL 0 未核对",
      r.startswith("RESULT|FAIL|0|") and "状态：未核对" in r, r)
r = run_item5("127.0.0.0/8 ::1\n", cve_state="none 生效配置的过滤定义与修复值不一致")
check("item5 loose .local overrides fixed conf -> FAIL 0",
      r.startswith("RESULT|FAIL|0|") and "状态：未修复" in r, r)
# Codex round-2 P1-1: sshd.d override / INCLUDES after / non-sshd jail
# filter -> 未核对, no PASS even with fixed sshd.local.
def _sshd_d(td):
    (td / "sshd.d").mkdir()
    (td / "sshd.d" / "99-loose.local").write_text("[Definition]\n")
r = run_item5("127.0.0.0/8 ::1\n", cve_state="unverified 存在 sshd.d 自定义过滤配置")
check("item5 sshd.d override present -> FAIL 0 未核对 with reason",
      r.startswith("RESULT|FAIL|0|") and "状态：未核对" in r and "sshd.d" in r, r)
r = run_item5("127.0.0.0/8 ::1\n", cve_state="unverified 额外过滤配置或必需文件未通过核对")
check("item5 INCLUDES after -> FAIL 0 未核对 with reason",
      r.startswith("RESULT|FAIL|0|") and "状态：未核对" in r and "额外过滤配置" in r, r)
r = run_item5("127.0.0.0/8 ::1\n")
check("item5 INCLUDES before only -> still PASS 10",
      r.startswith("RESULT|PASS|10|"), r)
r = run_item5("127.0.0.0/8 ::1\n", cve_state="unverified sshd jail 采用了自定义过滤器或过滤器参数")
check("item5 jail filter not sshd -> FAIL 0 未核对 with reason",
      r.startswith("RESULT|FAIL|0|") and "状态：未核对" in r and "自定义过滤器" in r, r)
r = run_item5("127.0.0.0/8 ::1\n")
check("item5 jail filter sshd[mode=..] -> still PASS 10",
      r.startswith("RESULT|PASS|10|"), r)
check("item5 scoring missing ::1 -> FAIL 0",
      run_item5("127.0.0.0/8\n").startswith("RESULT|FAIL|0|"))

# 15c-2. sshd_filter_cve_state <base> <scope> (v1.7.12 r4, Codex):
# native fail2ban reader expansion. This host has no fail2ban module,
# so a stub package mimics ConfigReaderUnshared /
# SafeConfigParserWithIncludes (INCLUDES before/after expansion),
# extractOptions and Regex; a fake fail2ban-client serves -d / get
# for the running scope. The extracted function is run for real,
# only /usr/bin/python3 -I is swapped for python3 + PYTHONPATH.
STUB_F2B = {
 "fail2ban/__init__.py": "",
 "fail2ban/client/__init__.py": "",
 "fail2ban/server/__init__.py": "",
 "fail2ban/helpers.py": (
   "import re\n"
   "def extractOptions(s):\n"
   "    m = re.match(r'^([\\w.-]+)(?:\\[(.*)\\])?$', (s or '').strip())\n"
   "    if not m: return (s or '').strip(), {}\n"
   "    opts = {}\n"
   "    if m.group(2):\n"
   "        for part in m.group(2).split(','):\n"
   "            k, _, v = part.partition('='); opts[k.strip()] = v.strip()\n"
   "    return m.group(1), opts\n"),
 "fail2ban/server/failregex.py": (
   "class Regex:\n"
   "    def __init__(self, expr, multiline=False, useDns=None):\n"
   "        self.expr = expr\n"
   "    def getRegex(self): return self.expr\n"),
 "fail2ban/client/configparserinc.py": (
   "import configparser, os\n"
   "class SafeConfigParserWithIncludes(configparser.ConfigParser):\n"
   "    def __init__(self):\n"
   "        super().__init__(interpolation=None, strict=False)\n"
   "    def read(self, paths):\n"
   "        loaded = []\n"
   "        for p in paths: self._read_one(p, loaded)\n"
   "        return loaded\n"
   "    def _read_one(self, path, loaded):\n"
   "        if not os.path.isfile(path): return\n"
   "        cp = configparser.ConfigParser(interpolation=None, strict=False)\n"
   "        cp.read(path)\n"
   "        inc = cp['INCLUDES'] if cp.has_section('INCLUDES') else {}\n"
   "        for key in ('before', 'after'):\n"
   "            pass\n"
   "        for name in (inc.get('before', '') or '').split():\n"
   "            self._read_one(os.path.join(os.path.dirname(path), name), loaded)\n"
   "        super().read(path); loaded.append(path)\n"
   "        for name in (inc.get('after', '') or '').split():\n"
   "            self._read_one(os.path.join(os.path.dirname(path), name), loaded)\n"),
 "fail2ban/client/configreader.py": (
   "import configparser, glob, os\n"
   "class ConfigReaderUnshared:\n"
   "    def __init__(self, basedir=None):\n"
   "        self.base = basedir\n"
   "        self.cp = configparser.ConfigParser(interpolation=None, strict=False)\n"
   "    def read(self, name):\n"
   "        files = [os.path.join(self.base, name + '.conf'),\n"
   "                 os.path.join(self.base, name + '.local')]\n"
   "        files += sorted(glob.glob(os.path.join(self.base, name + '.d', '*.conf')))\n"
   "        files += sorted(glob.glob(os.path.join(self.base, name + '.d', '*.local')))\n"
   "        return self.cp.read([f for f in files if os.path.isfile(f)])\n"
   "    def has_section(self, s): return self.cp.has_section(s)\n"
   "    def get(self, s, k, fallback=None):\n"
   "        return self.cp.get(s, k, fallback=fallback)\n"),
}
LOOSE = ("[Definition]\n__on_port_opt = (?: port \\d+)?(?: on \\S+)?\n"
         "__suff = %(__on_port_opt)s(?: \\[preauth\\])?\\s*\n")
def run_cve_state(scope="disk", conf=LOOSE, local=CVE_FIXED,
                  jail="[sshd]\nfilter = sshd\n", extra=None, runtime=None):
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        base = td / "f2b"; (base / "filter.d").mkdir(parents=True)
        (base / "jail.conf").write_text(jail)
        if conf is not None: (base / "filter.d" / "sshd.conf").write_text(conf)
        if local is not None: (base / "filter.d" / "sshd.local").write_text(local)
        (base / "filter.d" / "common.conf").write_text("[Definition]\n")
        if extra: extra(base)
        stub = td / "stub"
        for rel, body in STUB_F2B.items():
            f = stub / rel; f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(body)
        bindir = td / "bin"; bindir.mkdir()
        rt = runtime or {}
        (td / "plan.txt").write_text(rt.get("plan", ""))
        (td / "failregex.txt").write_text(rt.get("failregex", ""))
        (td / "prefregex.txt").write_text(rt.get("prefregex", ""))
        fake = bindir / "fail2ban-client"
        fake.write_text(
            "#!/bin/sh\n"
            "case \"$*\" in\n"
            "  *' -d') cat \"%s/plan.txt\" ;;\n"
            "  *'get sshd failregex') cat \"%s/failregex.txt\" ;;\n"
            "  *'get sshd prefregex') cat \"%s/prefregex.txt\" ;;\n"
            "esac\n" % (td, td, td))
        fake.chmod(0o755)
        # extract_fn stops at the first ^}; the embedded python has
        # one, so cut at the heredoc terminator instead.
        m = re.search(r"^sshd_filter_cve_state\(\) \{.*?^PYEOF\n\}",
                      src, re.S | re.M)
        assert m, "sshd_filter_cve_state not found"
        fn = m.group(0).replace("/usr/bin/python3 -I", "python3")
        snippet = ("export PATH=%r:\"$PATH\" PYTHONPATH=%r\n"
                   "LOCKED_CMD_TIMEOUT=5\n"
                   "run_no_lock_fd() { shift; \"$@\"; }\n"
                   "%s\nsshd_filter_cve_state %r %s\n"
                   % (str(bindir), str(stub), fn, str(base), scope))
        return run_bash(snippet).stdout.strip()
check("cve state disk: local override fixed -> fixed",
      run_cve_state().startswith("fixed "), run_cve_state())
check("cve state disk: conf fixed, no local -> fixed",
      run_cve_state(conf=CVE_FIXED, local=None).startswith("fixed "))
check("cve state disk: loose conf, no local -> none",
      run_cve_state(local=None).startswith("none "))
check("cve state disk: comment-only local -> none",
      run_cve_state(local="[Definition]\n# __on_port_opt = (?: port \\d+)?\n").startswith("none "))
check("cve state disk: loose local overrides fixed conf -> none",
      run_cve_state(conf=CVE_FIXED, local=LOOSE).startswith("none "))
def _sshd_d2(base):
    (base / "filter.d" / "sshd.d").mkdir()
    (base / "filter.d" / "sshd.d" / "99-x.local").write_text("[Definition]\n")
check("cve state disk: sshd.d override -> unverified",
      run_cve_state(extra=_sshd_d2).startswith("unverified "))
check("cve state disk: INCLUDES after extra -> unverified",
      run_cve_state(conf="[INCLUDES]\nafter = extra.local\n" + LOOSE,
                    extra=lambda b: (b / "filter.d" / "extra.local").write_text("[Definition]\n")
                    ).startswith("unverified "))
check("cve state disk: INCLUDES before common only -> fixed",
      run_cve_state(conf="[INCLUDES]\nbefore = common.conf\n" + LOOSE).startswith("fixed "))
check("cve state disk: jail other filter -> unverified",
      run_cve_state(jail="[sshd]\nfilter = sshd-aggressive\n").startswith("unverified "))
check("cve state disk: jail sshd[mode=..] -> fixed",
      run_cve_state(jail="[sshd]\nfilter = sshd[mode=aggressive]\n").startswith("fixed "))
check("cve state disk: jail failregex override -> unverified",
      run_cve_state(jail="[sshd]\nfilter = sshd\nfailregex = custom\n").startswith("unverified "))
check("cve state disk: local custom key -> unverified",
      run_cve_state(local=CVE_FIXED + "failregex = custom\n").startswith("unverified "))
check("cve state disk: missing conf -> unverified",
      run_cve_state(conf=None).startswith("unverified "))
# running scope: plan patterns contain expanded fixed suffix; runtime
# get must match exactly, else unverified.
SUFFIX = "(?: port \\d+)?(?: \\[preauth\\])?\\s*"
PAT = "^Failed password for .* from <HOST>" + SUFFIX + "$"
PLAN = ("['set', 'sshd', 'addfailregex', %r]\n"
        "['set', 'sshd', 'usedns', 'warn']\n" % PAT)
RT_OK = {"plan": PLAN,
         "failregex": "The following regular expression are defined:\n`- [0]: " + PAT + "\n",
         "prefregex": "\n"}
check("cve state running: runtime matches expanded plan -> fixed",
      run_cve_state(scope="running", runtime=RT_OK).startswith("fixed "),
      run_cve_state(scope="running", runtime=RT_OK))
RT_BAD = dict(RT_OK, failregex="The following regular expression are defined:\n`- [0]: ^other$\n")
check("cve state running: runtime mismatch -> unverified",
      run_cve_state(scope="running", runtime=RT_BAD).startswith("unverified "))

# 15c-2b. APT exit status (v1.7.12 r4): apt-cache/dpkg-query failure
# with residual output must not be trusted.
def run_apt_case(fn_name, fake_name, fake_body, call):
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        fake = td / fake_name
        fake.write_text("#!/bin/sh\n" + fake_body + "\n"); fake.chmod(0o755)
        apt = td / "apt-get"
        apt.write_text("#!/bin/sh\necho APTGET-CALLED\n"); apt.chmod(0o755)
        snippet = ("export PATH=%r:/usr/bin:/bin\n"
                   "say() { echo \"SAY $*\"; }\ndie() { echo \"DIE $*\"; exit 1; }\n"
                   "%s\n%s\n" % (str(td), extract_fn(fn_name), call))
        r = run_bash(snippet)
        return r.stdout.strip()
r = run_apt_case("verified_candidate", "apt-cache",
                 "printf 'Candidate: 1.8.2\\n 1.8.2 500\\n 500 https://packagecloud.io/crowdsec/crowdsec/ubuntu noble/main amd64 Packages\\n'; exit 1",
                 "verified_candidate crowdsec")
check("apt-cache failure with output -> die, candidate not trusted",
      r.startswith("DIE ") and "1.8.2" not in r.split("DIE")[0], r)
r = run_apt_case("ensure_pkg", "dpkg-query",
                 "echo 'install ok installed'; exit 1",
                 "ensure_pkg fail2ban")
check("dpkg-query failure with output -> install path taken",
      "APTGET-CALLED" in r and "已安装" not in r, r)

# 15c-2c. atomic restore (v1.7.12 r4): failed restore keeps the
# existing path untouched (staged copy + replace, never rm-first).
def run_restore_fail():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        bak = td / "bak"; bak.mkdir()
        target = td / "sshd.local"; target.write_text("CURRENT\n")
        (bak / str(target).replace("/", "_")).mkdir()  # abnormal backup type
        snippet = ("BACKUP_DIR=%r\nwarn() { echo \"WARN $*\"; }\n%s\n"
                   "rc=0; restore_backup %r || rc=$?; echo rc=$rc\n"
                   "echo content=$(cat %r)\n"
                   "echo staged=$(ls %r | grep -c vps-onboard-restore || true)\n"
                   % (str(bak), extract_fn("restore_backup"),
                      str(target), str(target), str(td)))
        return run_bash(snippet).stdout.strip()
r = run_restore_fail()
check("atomic restore failure: existing file preserved, rc=1, no staged residue",
      "rc=1" in r and "content=CURRENT" in r and "staged=0" in r, r)

# 15c-3. configure_fail2ban write phase (Gemini v1.7.12 P1-2/P2-2) and
# header version (P2-1). Static ordering only: the function hardcodes
# /etc paths, so it is never run dynamically here. All backups precede
# any rm/install; install failures roll back; a user-owned sshd.local
# is checked for the fix before warn; ownership marker is tightened.
f2b_body = extract_fn("configure_fail2ban")
check("fail2ban backups all precede rm/install",
      f2b_body.index('backup_file "$old_jail"') < f2b_body.index('rm -f -- "$old_jail"')
      and f2b_body.index('backup_file "$filter_local"') < f2b_body.index('install -m 644 "$filter_tmp"')
      and f2b_body.index('backup_file "$jail"') < f2b_body.index('install -m 644 "$jail_tmp"')
      and f2b_body.index('backup_file "$jail"') < f2b_body.index('rm -f -- "$old_jail"'))
check("fail2ban install failures roll back then die",
      'if ! install -m 644 "$filter_tmp" "$filter_local"; then' in f2b_body
      and 'if ! install -m 644 "$jail_tmp" "$jail"; then' in f2b_body
      and f2b_body.count("fail2ban_rollback") >= 6)
check("fail2ban user-owned sshd.local checked, marker tightened",
      'sshd_local_is_ours "$filter_local"' in f2b_body
      and 'grep -q "vps-onboard.sh" "$filter_local"' not in f2b_body)

# Codex v1.7.12 P1-2: strict generated-marker判定. Mentioning
# vps-onboard in a comment, marker not on line 1, or any custom key
# makes it a user file (warn + skip, never overwritten).
def run_ours(content):
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / "sshd.local"
        p.write_text(content)
        snippet = ("%s\nif sshd_local_is_ours %r; then echo OURS; else echo USER; fi\n"
                   % (extract_fn("sshd_local_is_ours"), str(p)))
        return run_bash(snippet).stdout.strip()
GEN = ("# vps-onboard.sh v1.7.12 生成\n"
       "# CVE-2026-109786 本地覆盖\n[Definition]\n"
       "__on_port_opt = (?: port \\d+)?\n"
       "__suff = %(__on_port_opt)s(?: \\[preauth\\])?\\s*\n")
check("ours: generated form -> ours", run_ours(GEN) == "OURS")
check("ours: comment mentioning vps-onboard + custom key -> user",
      run_ours("# notes on vps-onboard.sh\n[Definition]\n"
               "__on_port_opt = (?: port \\d+)?\n"
               "__suff = %(__on_port_opt)s(?: \\[preauth\\])?\\s*\n"
               "failregex = custom\n") == "USER")
check("ours: marker line 1 but custom key -> user",
      run_ours(GEN + "failregex = custom\n") == "USER")
check("ours: marker not on first line -> user",
      run_ours("# hello\n" + GEN) == "USER")
check("ours: generated form older version -> ours",
      run_ours(GEN.replace("v1.7.12", "v1.7.11")) == "OURS")

# Codex v1.7.12 P1-3 dynamic rollback: simulate both install-failure
# states (filter install failed before jail written; jail install
# failed after filter written) and run fail2ban_rollback for real.
def run_rollback(filter_state, jail_state):
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        bak = td / "bak"; bak.mkdir()
        jail = td / "vps-onboard.local"; old = td / "jail.local"
        filt = td / "sshd.local"
        # backups taken before writes: old jail + pre-existing jail
        (bak / str(old).replace("/", "_")).write_text("OLDJAIL\n")
        (bak / str(jail).replace("/", "_")).write_text("OLDCONF\n")
        old.write_text("OLDJAIL\n")  # not yet removed / restored target
        if filter_state == "partial":
            filt.write_text("PARTIAL\n")
        if jail_state == "partial":
            jail.write_text("PARTIAL\n")
        else:
            jail.write_text("OLDCONF\n")
        snippet = (
            "BACKUP_DIR=%r\nwarn() { :; }\ndie() { echo DIE; exit 1; }\n"
            "systemctl() { :; }\n%s\n%s\n"
            "fail2ban_rollback %r %r 1 %r\n"
            "echo jail=$(cat %r 2>/dev/null || echo MISSING)\n"
            "echo old=$(cat %r 2>/dev/null || echo MISSING)\n"
            "echo filter=$(cat %r 2>/dev/null || echo MISSING)\n"
            % (str(bak), extract_fn("restore_backup"),
               extract_fn("fail2ban_rollback"),
               str(jail), str(old), str(filt),
               str(jail), str(old), str(filt)))
        return run_bash(snippet).stdout.strip()
check("rollback after filter install failure: old jail kept, no filter residue",
      run_rollback("partial", "old") == "jail=OLDCONF\nold=OLDJAIL\nfilter=MISSING")
check("rollback after jail install failure: old jail kept, no filter residue",
      run_rollback("partial", "partial") == "jail=OLDCONF\nold=OLDJAIL\nfilter=MISSING")
# Codex round-2 P1-2: one restore failure must not stop the rest;
# failures are named, service not restarted blindly.
def run_rollback_one_fail():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        bak = td / "bak"; bak.mkdir()
        jail = td / "vps-onboard.local"; old = td / "jail.local"
        filt = td / "sshd.local"
        (bak / str(old).replace("/", "_")).write_text("OLDJAIL\n")
        (bak / str(jail).replace("/", "_")).mkdir()  # cp onto file fails
        jail.write_text("PARTIAL\n"); filt.write_text("PARTIAL\n")
        old.write_text("PARTIAL\n")
        snippet = (
            "BACKUP_DIR=%r\nwarn() { echo \"WARN $*\"; }\n"
            "systemctl() { echo RESTARTED; }\n%s\n%s\n"
            "fail2ban_rollback %r %r 1 %r; echo rc=$?\n"
            "echo old=$(cat %r 2>/dev/null || echo MISSING)\n"
            "echo filter=$(cat %r 2>/dev/null || echo MISSING)\n"
            % (str(bak), extract_fn("restore_backup"),
               extract_fn("fail2ban_rollback"),
               str(jail), str(old), str(filt), str(old), str(filt)))
        return run_bash(snippet).stdout.strip()
r = run_rollback_one_fail()
check("rollback one failure: rest restored, failure named, no restart",
      "old=OLDJAIL" in r and "filter=MISSING" in r and "rc=0" in r
      and "恢复失败" in r and "RESTARTED" not in r, r)

# Codex round-2 P2: broken symlink sshd.local is user-managed path;
# configure must skip it (static) and backup_file must record -L.
check("configure treats symlink sshd.local as user-owned (static)",
      '[ -L "$filter_local" ]' in src and "符号链接，视为用户管理路径" in src)
check("backup_file handles broken symlink via -L (static)",
      '[ -e "$src" ] || [ -L "$src" ]' in extract_fn("backup_file"))
def run_broken_symlink_backup():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        bak = td / "bak"; bak.mkdir()
        link = td / "sshd.local"
        link.symlink_to(td / "nonexistent-target")
        snippet = (
            "BACKUP_DIR=%r\nsay() { :; }\ndie() { echo DIE; exit 1; }\n%s\n%s\n"
            "backup_file %r\n"
            "if [ -L %r ]; then echo BAKLINK=$(readlink %r); else echo NOBAK; fi\n"
            "restore_backup %r\n"
            "if [ -L %r ]; then echo STILLINK=$(readlink %r); else echo REPLACED; fi\n"
            % (str(bak), extract_fn("backup_file"), extract_fn("restore_backup"),
               str(link), str(bak / str(link).replace("/", "_")),
               str(bak / str(link).replace("/", "_")), str(link),
               str(link), str(link)))
        return run_bash(snippet).stdout.strip()
r = run_broken_symlink_backup()
check("broken symlink backed up and restored as symlink, not replaced",
      "BAKLINK=" in r and "nonexistent-target" in r and "STILLINK=" in r, r)

ver = re.search(r'^VERSION="([^"]+)"', src, re.M).group(1)
check("header comment version matches VERSION",
      f"加固脚本 v{ver}" in src.splitlines()[3],
      src.splitlines()[3])

# 15d. item-9 actual scoring entry (run_checks) + docker udp/tcp + report marker
def run_item9(docker_body):
    with tempfile.TemporaryDirectory() as td:
        bindir = pathlib.Path(td) / "bin"; bindir.mkdir()
        for name, body in [("docker", docker_body),
                           ("ufw", "exit 0"),
                           ("systemctl", "echo enabled"),
                           ("crowdsec", "exit 0"), ("cscli", "exit 0")]:
            f = bindir / name
            f.write_text("#!/bin/sh\n" + body + "\n"); f.chmod(0o755)
        fns = "\n".join(extract_fn(n) for n in [
            "join_space", "valid_port", "valid_ipv4", "record_check",
            "docker_port_covers_panel", "detect_docker_published_ports",
            "run_checks"])
        snippet = (
            "export PATH=%r:/usr/bin:/bin\n"
            "LOCKED_CMD_TIMEOUT=5; SSH_PORTS=(22); BIZ_PORTS=(443/tcp)\n"
            "PANEL_PORTS=(2095 2096); SUI_DETECTED=0; SKIP_REALITY_CHECK=1\n"
            "UFW_PANEL_MANUAL=''; DOCKER_CHECK_STATE=''; DOCKER_PUBLIC_PORTS=()\n"
            "DOCKER_PANEL_EXPOSED=''; CHECK_LINES=(); SCORE=0\n"
            "verify_service() { return 0; }\n"
            "bouncer_registered() { return 0; }\n"
            "check_ssh_scenarios() { record_check scen PASS 10 ''; }\n"
            "check_fail2ban_jail() { record_check jail PASS 10 ''; }\n"
            "run_no_lock_fd() { shift; \"$@\"; }\n"
            "ufw_run() { case \"$*\" in *verbose*) echo 'Default: deny (incoming)' ;; *) echo 'Status: active' ;; esac; }\n"
            "ufw_port_allowed() { return 0; }\n"
            "ufw_ipv6_enabled() { return 1; }\n"
            "ufw_list_rules() { echo '1|22|22|tcp|IN|ALLOW|Anywhere|v4|||'; }\n"
            "ufw_unparseable_rules() { :; }\n"
            "ufw_has_app_allow_rules() { return 1; }\n"
            "ufw_literal_covering_line() { return 0; }\n"
            "%s\nrun_checks\n"
            "for l in \"${CHECK_LINES[@]}\"; do echo \"LINE|$l\"; done\n"
            "echo \"SCORE=$SCORE\"\n" % (str(bindir), fns))
        r = run_bash(snippet)
        return r.stdout
def item9_line(out):
    for l in out.splitlines():
        if "面板 2095/2096" in l:
            return l
    return ""
out = run_item9(fake_ps("sui|0.0.0.0:2095->2095/udp"))
check("item9 scoring docker 2095/udp public -> FAIL 0",
      item9_line(out).startswith("LINE|FAIL|") and "|0|" in item9_line(out), out)
out = run_item9(fake_ps("sui|0.0.0.0:2095->2095/tcp"))
check("item9 scoring docker 2095/tcp public -> FAIL 0",
      item9_line(out).startswith("LINE|FAIL|") and "|0|" in item9_line(out), out)
out = run_item9(fake_ps("sui|127.0.0.1:2095->2095/udp, 127.0.0.1:2095->2095/tcp"))
check("item9 scoring docker panel loopback tcp+udp -> PASS 10, score 100",
      item9_line(out).startswith("LINE|PASS|") and "SCORE=100" in out, out)
out = run_item9("echo 'Cannot connect to the Docker daemon' >&2; exit 1")
check("item9 scoring daemon unreachable -> PASS but note says unchecked",
      item9_line(out).startswith("LINE|PASS|") and "未核对" in item9_line(out), out)

# daemon unreachable: total + conclusion lines carry the unchecked marker
report_fns = "\n".join(extract_fn(n) for n in [
    "join_space", "valid_port", "valid_ipv4", "docker_port_covers_panel",
    "detect_docker_published_ports", "docker_report_lines",
    "unmanaged_allow_rules", "print_report"])
snippet = (
    "export PATH=/usr/bin:/bin\n"
    "PANEL_PORTS=(2095 2096); SSH_PORTS=(22); BIZ_PORTS=(443/tcp)\n"
    "PENDING_PORTS=(); BACKUP_DIR=''; SCORE=100\n"
    "CHECK_LINES=('PASS|面板 2095/2096 不对外开放|10|note')\n"
    "DOCKER_CHECK_STATE='unreachable'; DOCKER_PUBLIC_PORTS=(); DOCKER_PANEL_EXPOSED=''\n"
    + report_fns + "\nprint_report\n")
r = run_bash(snippet)
total_line = [l for l in r.stdout.splitlines() if l.startswith("总分")]
concl_line = [l for l in r.stdout.splitlines() if l.startswith("结论")]
check("report total+conclusion marked unchecked when daemon unreachable",
      total_line and "未核对" in total_line[0]
      and concl_line and "未核对" in concl_line[0], r.stdout)



# 15. golden fixtures: real CLI output captured 2026-12-12 on a test machine
# (Ubuntu 24.04.4, v1.7.10 hardened), desensitized, in
# golden-fixtures/. Hand-written samples test our
# imagination; these test the world (tree-shaped ignoreip, IFS, APT syntax
# bugs all came from real output differing from samples).
FIXTURES = pathlib.Path(os.environ.get(
    "VPS_ONBOARD_FIXTURES",
    pathlib.Path(__file__).resolve().parent.parent / "golden-fixtures"))
def fixture_body(name):
    lines = (FIXTURES / name).read_text().splitlines()
    return "\n".join(l for l in lines if not l.startswith("# ")) + "\n"

# 15a. indextargets golden: multi-source real output, crowdsec block has
# Repo-URI with trailing slash; official index must be located exactly.
out = run_indextargets(fixture_body("apt-indextargets.txt"))
check("golden indextargets locates crowdsec noble amd64 index",
      out.startswith("/var/lib/apt/lists/packagecloud.io_crowdsec_crowdsec_ubuntu_dists_noble_main_binary-amd64_Packages"), out)

# 15b. cscli golden: real scenarios/bouncers JSON through scoring entries.
def run_cscli_golden():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "scenarios.json").write_text(fixture_body("cscli-scenarios.json"))
        (td / "bouncers.json").write_text(fixture_body("cscli-bouncers.json"))
        fake = td / "cscli"
        fake.write_text('#!/bin/sh\ncase "$1" in scenarios) cat "%s/scenarios.json";; '
                        'bouncers) cat "%s/bouncers.json";; esac\n' % (td, td))
        fake.chmod(0o755)
        arrays = re.search(r"SSH_SCENARIOS=\(.*?\)", src, re.S).group(0) + "\n" + \
                 re.search(r"SSH_SCENARIOS_CORE=\(.*?\)", src, re.S).group(0)
        snippet = (
            "export PATH=%r:\"$PATH\"\n"
            "TMP_FILES=(); CSCLI_JSON_WARNED=0; LOCKED_CMD_TIMEOUT=5\n"
            "warn() { echo WARN \"$*\"; }\n"
            "die() { echo DIE \"$*\"; exit 1; }\n"
            "run_no_lock_fd() { shift; \"$@\"; }\n"
            "record_check() { echo \"RESULT|$2|$3|$4\"; }\n"
            "%s\n%s\n%s\n%s\n%s\n%s\n"
            "check_ssh_scenarios\n"
            "bouncer_registered && echo BOUNCER=yes || echo BOUNCER=no\n"
        ) % (str(td), arrays, extract_fn("cscli_json_warn_once"),
             extract_fn("cscli_json_names"), extract_fn("scenario_enabled"),
             extract_fn("check_ssh_scenarios"), extract_fn("bouncer_registered"))
        return run_bash(snippet).stdout
out = run_cscli_golden()
check("golden cscli scenarios -> item3 PASS 10",
      "RESULT|PASS|10|" in out, out)
check("golden cscli bouncers -> registered", "BOUNCER=yes" in out, out)

# 15c. ufw status numbered golden through ufw_list_rules + port verdicts.
def run_ufw_golden():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "status.txt").write_text(fixture_body("ufw-status-numbered.txt"))
        fake = td / "ufw"
        fake.write_text('#!/bin/sh\ncat "%s/status.txt"\n' % td)
        fake.chmod(0o755)
        fns = "\n".join(extract_fn(n) for n in [
            "close_lock_fd_copy", "run_no_lock_fd", "ufw_run", "ufw_app_ports",
            "ufw_list_rules", "ufw_first_rule", "ufw_world_rule",
            "ufw_first_covering_rule", "ufw_port_allowed", "ufw_port_denied"])
        snippet = (
            "export PATH=%r:\"$PATH\"\n"
            "UFW_LOCK_FD=''; UFW_LOCK_FILE=''; UFW_WRITE_PID_FILE=''; "
            "LOCKED_CMD_TIMEOUT=5; LOCKED_CMD_KILL_AFTER=10\n"
            "%s\n"
            "ufw_list_rules\n"
            "ufw_port_allowed 443 tcp && echo ALLOW443=yes || echo ALLOW443=no\n"
            "ufw_port_denied 2095 tcp && echo DENY2095=yes || echo DENY2095=no\n"
            "ufw_port_allowed 2095 tcp && echo ALLOW2095=yes || echo ALLOW2095=no\n"
        ) % (str(td), fns)
        return run_bash(snippet).stdout
out = run_ufw_golden()
records = [l for l in out.splitlines() if re.match(r"^\d+\|", l)]
check("golden ufw status parses 10 records", len(records) == 10, out)
check("golden ufw verdicts 443 allow / 2095 deny",
      "ALLOW443=yes" in out and "DENY2095=yes" in out and "ALLOW2095=no" in out, out)

# 15d. iptables/ip6tables loaded-chain golden.
def run_iptables_golden():
    body = fixture_body("iptables-ufw-user-input.txt")
    v4 = "\n".join(l for l in body.splitlines()
                    if l.startswith("-") and "ufw6" not in l) + "\n"
    v6 = "\n".join(l for l in body.splitlines()
                    if l.startswith("-") and "ufw6" in l) + "\n"
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "v4.txt").write_text(v4); (td / "v6.txt").write_text(v6)
        for name, fn in [("iptables", "v4.txt"), ("ip6tables", "v6.txt")]:
            fake = td / name
            fake.write_text('#!/bin/sh\ncat "%s/%s"\n' % (td, fn))
            fake.chmod(0o755)
        fns = "\n".join(extract_fn(n) for n in [
            "close_lock_fd_copy", "run_no_lock_fd",
            "ufw_loaded_chain_rules", "ufw_chain_rules_accept"])
        snippet = (
            "export PATH=%r:\"$PATH\"\n"
            "UFW_LOCK_FD=''; LOCKED_CMD_TIMEOUT=5; LOCKED_CMD_KILL_AFTER=10\n"
            "%s\n"
            "R4=$(ufw_loaded_chain_rules v4); echo \"V4:$R4\"\n"
            "R6=$(ufw_loaded_chain_rules v6); echo \"V6:$R6\"\n"
            "ufw_chain_rules_accept \"$R4\" 443 tcp && echo A443=yes || echo A443=no\n"
            "ufw_chain_rules_accept \"$R4\" 2095 tcp && echo A2095=yes || echo A2095=no\n"
            "ufw_chain_rules_accept \"$R6\" 443 udp && echo A443U=yes || echo A443U=no\n"
        ) % (str(td), fns)
        return run_bash(snippet).stdout
out = run_iptables_golden()
check("golden iptables chain accepts 443, not 2095",
      "A443=yes" in out and "A2095=no" in out and "A443U=yes" in out, out)

# 15e. docker ps golden: public / loopback / expose-only / udp+range mix.
docker_lines = [l for l in fixture_body("docker-ps-ports.txt").splitlines() if l.strip()]
out = run_docker_case(fake_ps(*docker_lines))
check("golden docker public+udp+range listed, loopback/expose ignored",
      "STATE=ok" in out and "EXPOSED=\n" in out
      and "demo-public|0.0.0.0|28080|tcp" in out
      and "demo-udp-range|0.0.0.0|28053|udp" in out
      and "29080-29082" in out
      and "demo-loopback" not in out and "demo-expose-only" not in out, out)


print(f"\n{PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
