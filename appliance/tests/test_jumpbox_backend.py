"""#83 per-identity BACKEND image entry (image/hoss-backend-entry + sshd_config.backend): unit checks. UNRUN by the implementer (no bash/python
in the agent job); fixture-level only: the real script is sourced (HOSS_SOURCE_ONLY) with every path re-rooted under a tmp prefix. Not k3s/Flatcar."""
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import ROOT

IMG = os.path.join(ROOT, "jumpbox", "image")
ENTRY = os.path.join(IMG, "hoss-backend-entry")
GOODKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexamplerelaykeyexamplerelaykeyexamplerelay relay@x"
TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlc2lnbmF0dXJl"
CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen"), "bash and ssh-keygen required")
class BackendEntry(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-be-")
        self.addCleanup(shutil.rmtree, self.t, True)
        for d in ("run/hoss/cred", "run/hoss/etc", "home/op", "tmp", "usr/share/hoss"):
            os.makedirs(os.path.join(self.t, d))
        self.w("usr/share/hoss/passwd", "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:d:/:/sbin/nologin\n")
        self.w("usr/share/hoss/group", "root:x:0:\ndaemon:x:1:\nhoss-operators:x:20000:\n")
        self.w("usr/share/hoss/shadow", "root:*:19000:0:99999:7:::\n")
        self.w("run/hoss/cred/token", TOKEN + "\n")
        self.w("run/hoss/cred/ca.crt", CA)
        self.w("run/hoss/cred/relay.pub", GOODKEY + "\n")
        self.w("run/hoss/cred/authorized_keys", "ssh-ed25519 AAAAOPERATORKEYSHOULDNEVERBEACCEPTEDHERE alice@laptop\n")
        self.keygen("run/hoss/cred/hostkey")
        os.chmod(os.path.join(self.t, "run/hoss/etc"), 0o700)

    def w(self, rel, text):
        p = os.path.join(self.t, rel)
        open(p, "w").write(text)
        os.chmod(p, 0o600)

    def keygen(self, rel, passphrase=""):
        p = os.path.join(self.t, rel)
        if os.path.exists(p):
            os.unlink(p)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-C", "hossjb", "-f", p], check=True)
        os.unlink(p + ".pub")

    def fn(self, body, **env):
        e = dict(os.environ, HOSS_SOURCE_ONLY="1", HOSS_BE_PREFIX=self.t, HOSS_UID="20001", HOSS_GEN="gen-one-aaaa")
        e.update(env)
        return subprocess.run(["bash", "-c", f'source "{ENTRY}"\n{body}\n'], env=e, capture_output=True, text=True, timeout=60)

    # --- identity env -------------------------------------------------------------------------------------------------------------
    def test_env_validation(self):
        self.assertEqual(self.fn("validate_env").returncode, 0)
        for k, v in (("HOSS_UID", ""), ("HOSS_UID", "0"), ("HOSS_UID", "20000"), ("HOSS_UID", "abc"), ("HOSS_UID", "2000;id"),
                     ("HOSS_UID", "99999999999"), ("HOSS_GEN", ""), ("HOSS_GEN", "short"), ("HOSS_GEN", "gen with space 1")):
            with self.subTest(k=k, v=v):
                self.assertEqual(self.fn("validate_env", **{k: v}).returncode, 64)

    # --- credentials fail closed ---------------------------------------------------------------------------------------------------
    def test_hostkey_check_needs_base_accounts_seeded_first(self):
        # Production: /etc/passwd -> /run/hoss/etc/passwd, EMPTY at start; real ssh-keygen then fails "No user exists for uid 0" for
        # every key. Shim reproduces that prerequisite (fails unless the etc volume already holds passwd with root) then delegates.
        b = os.path.join(self.t, "kgbin"); os.makedirs(b)
        real = shutil.which("ssh-keygen")
        etc = os.path.join(self.t, "run/hoss/etc")
        open(os.path.join(b, "ssh-keygen"), "w").write(
            f'#!/bin/bash\ngrep -q "^root:" "{etc}/passwd" 2>/dev/null || {{ echo "No user exists for uid 0" >&2; exit 255; }}\nexec "{real}" "$@"\n')
        os.chmod(os.path.join(b, "ssh-keygen"), 0o755)
        self.assertFalse(os.path.exists(os.path.join(etc, "passwd")))
        r = self.fn(f'PATH="{b}:$PATH"; validate_cred')
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("root:", open(os.path.join(etc, "passwd")).read())
        self.assertEqual(oct(os.stat(os.path.join(etc, "shadow")).st_mode & 0o777), "0o600")
        self.assertNotIn("operator", open(os.path.join(etc, "passwd")).read())   # no operator account before validation completes
        # fail closed is retained: a garbage key is still refused with the same shim
        self.w("run/hoss/cred/hostkey", "not a key\n")
        self.assertEqual(self.fn(f'PATH="{b}:$PATH"; validate_cred').returncode, 65)

    def test_containerfile_installs_keygen_explicitly(self):
        self.assertIn("openssh-keygen", open(os.path.join(IMG, "Containerfile")).read())

    def test_good_credentials_accepted(self):
        r = self.fn("validate_cred")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

    def test_missing_empty_or_malformed_credentials_refused(self):
        cases = {
            "no-token": lambda: os.unlink(os.path.join(self.t, "run/hoss/cred/token")),
            "empty-token": lambda: self.w("run/hoss/cred/token", ""),
            "bad-token": lambda: self.w("run/hoss/cred/token", "not a token with spaces\n"),
            "bad-ca": lambda: self.w("run/hoss/cred/ca.crt", "garbage\n"),
            "ca-with-private-key": lambda: self.w("run/hoss/cred/ca.crt", CA + "-----BEGIN PRIVATE KEY-----\n"),
            "no-relay": lambda: os.unlink(os.path.join(self.t, "run/hoss/cred/relay.pub")),
            "two-relay-keys": lambda: self.w("run/hoss/cred/relay.pub", GOODKEY + "\n" + GOODKEY + "\n"),
            "rsa-relay": lambda: self.w("run/hoss/cred/relay.pub", "ssh-rsa AAAAB3NzaC1yc2E x\n"),
            "relay-with-options": lambda: self.w("run/hoss/cred/relay.pub", 'command="x" ' + GOODKEY + "\n"),
            "garbage-hostkey": lambda: self.w("run/hoss/cred/hostkey", "not a key\n"),
            "no-hostkey": lambda: os.unlink(os.path.join(self.t, "run/hoss/cred/hostkey")),
            "encrypted-hostkey": lambda: self.keygen("run/hoss/cred/hostkey", passphrase="secret-pass"),
            "oversized-token": lambda: self.w("run/hoss/cred/token", "a" * 20000 + "\n"),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                self.setUp()
                mutate()
                r = self.fn("validate_cred")
                self.assertEqual(r.returncode, 65, (label, r.stderr))
                self.assertNotIn(TOKEN, r.stdout + r.stderr)

    def test_unmounted_secret_refused(self):
        shutil.rmtree(os.path.join(self.t, "run/hoss/cred"))
        self.assertEqual(self.fn("validate_cred").returncode, 65)

    # --- slot -------------------------------------------------------------------------------------------------------------------------
    def test_shared_filesystem_slot_refused_in_production_mode(self):
        r = self.fn("slot_ok")          # everything lives on one tmp filesystem: not a dedicated slot
        self.assertEqual(r.returncode, 66, r.stderr)
        self.assertEqual(self.fn("slot_ok", HOSS_BE_ALLOW_SHARED="1").returncode, 0)

    def test_missing_slot_or_tmp_refused(self):
        shutil.rmtree(os.path.join(self.t, "home/op"))
        self.assertEqual(self.fn("slot_ok", HOSS_BE_ALLOW_SHARED="1").returncode, 66)
        self.setUp()
        shutil.rmtree(os.path.join(self.t, "tmp"))
        self.assertEqual(self.fn("slot_ok", HOSS_BE_ALLOW_SHARED="1").returncode, 66)

    def test_slot_mode_is_fixed_to_0700_before_handover(self):
        home = os.path.join(self.t, "home/op")
        os.chmod(home, 0o755)
        # a recording chown shim proves the mode is already 0700 when ownership transfers
        b = os.path.join(self.t, "bin"); os.makedirs(b)
        log = os.path.join(self.t, "chown.log")
        open(os.path.join(b, "chown"), "w").write(f'#!/bin/bash\necho "mode=$(stat -c %a "$2")" >> "{log}"\n')
        os.chmod(os.path.join(b, "chown"), 0o755)
        # the entry resets PATH when sourced (production behaviour, unchanged): put the shim dir first AFTER sourcing, before the functions run
        r = self.fn(f'PATH="{b}:$PATH"; UID_=20001; fix_mode "$HOMED" && hand_over "$HOMED"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(log).read().strip(), "mode=700")

    # --- accounts / authorization -------------------------------------------------------------------------------------------------
    def test_accounts_and_only_the_relay_key_is_authorized(self):
        r = self.fn("validate_env; setup_accounts")
        self.assertEqual(r.returncode, 0, r.stderr)
        etc = os.path.join(self.t, "run/hoss/etc")
        self.assertIn("op:x:20001:20001:operator:/home/op:/bin/bash", open(os.path.join(etc, "passwd")).read())
        self.assertIn("hoss-operators:x:20000:op", open(os.path.join(etc, "group")).read())
        ak = open(os.path.join(etc, "authorized_keys")).read()
        self.assertEqual(ak, "restrict,pty " + GOODKEY + "\n")
        self.assertNotIn("OPERATORKEY", ak)                      # operator keys in the Secret are never accepted by the backend
        self.assertEqual(oct(os.stat(os.path.join(etc, "shadow")).st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(etc).st_mode & 0o777), "0o755")

    def test_account_collisions_refused(self):
        self.w("usr/share/hoss/passwd", "root:x:0:0:root:/root:/bin/sh\nop:x:5:5:o:/:/bin/sh\n")
        self.assertEqual(self.fn("validate_env; setup_accounts").returncode, 74)
        self.setUp()
        self.w("usr/share/hoss/passwd", "root:x:0:0:root:/root:/bin/sh\nother:x:20001:20001:o:/:/bin/sh\n")
        self.assertEqual(self.fn("validate_env; setup_accounts").returncode, 74)

    def test_missing_etc_volume_refused(self):
        shutil.rmtree(os.path.join(self.t, "run/hoss/etc"))
        self.assertEqual(self.fn("validate_env; setup_accounts").returncode, 74)

    def test_per_operator_credential_copy_is_group_restricted(self):
        log = os.path.join(self.t, "chown.log")
        b = os.path.join(self.t, "bin"); os.makedirs(b)
        open(os.path.join(b, "chown"), "w").write(f'#!/bin/bash\necho "$1 $2" >> "{log}"\n')
        os.chmod(os.path.join(b, "chown"), 0o755)
        shim = f'PATH="{b}:$PATH"; '    # after sourcing: the entry resets PATH at source time (production behaviour)
        r = self.fn(shim + "validate_env; publish_creds")
        self.assertEqual(r.returncode, 0, r.stderr)
        d =os.path.join(self.t, "run/hoss/etc/cred")
        self.assertEqual(open(os.path.join(d, "token")).read().strip(), TOKEN)
        self.assertEqual(oct(os.stat(os.path.join(d, "token")).st_mode & 0o777), "0o440")
        self.assertEqual(oct(os.stat(d).st_mode & 0o777), "0o750")
        self.assertIn("0:20001", open(log).read())
        os.unlink(os.path.join(self.t, "run/hoss/cred/token"))   # a vanished/invalid refresh fails and keeps the previous copy
        self.assertNotEqual(self.fn(shim + "validate_env; publish_creds").returncode, 0)
        self.assertEqual(open(os.path.join(d, "token")).read().strip(), TOKEN)

    def test_blocked_kubeconfig_is_bounded_inside_operator_context(self):
        # fake `su` runs the -c script as the current user (the unit tier cannot switch uid); the fake kubectl blocks forever.
        # The deadline must come from `timeout` inside the script, not from the (capability-less) supervisor.
        b = os.path.join(self.t, "bin2"); os.makedirs(b)
        # faithful to the production call `su -s /bin/bash "$ACCT" -c SCRIPT`: parse -s SHELL, USER, -c SCRIPT (SCRIPT is $5, not $4);
        # any other shape fails loudly so a wrong shim can never masquerade as timeout coverage
        open(os.path.join(b, "su"), "w").write(
            '#!/bin/bash\n[ "$1" = -s ] && [ "$#" -eq 5 ] && [ "$4" = -c ] || { echo "su shim: unexpected argv: $*" >&2; exit 97; }\n'
            'exec "$2" -c "$5"\n')
        entered = os.path.join(self.t, "kubectl.entered")
        open(os.path.join(b, "kubectl"), "w").write(f'#!/bin/bash\necho $$ >> "{entered}"\nexec sleep 300\n')
        for n in ("su", "kubectl"):
            os.chmod(os.path.join(b, n), 0o755)
        os.makedirs(os.path.join(self.t, "h"))
        t0 = __import__("time").monotonic()
        # the entry resets PATH when sourced: restore the shim dir AFTER sourcing, before the function runs
        r = self.fn(f'PATH="{b}:$PATH"; write_kubeconfig; echo rc=$?', HOME=os.path.join(self.t, "h"), HOSS_KUBECONFIG_TIMEOUT="5")
        dt = __import__("time").monotonic() - t0
        self.assertTrue(os.path.exists(entered), "blocking kubectl was never entered: not timeout coverage\n" + r.stderr)
        self.assertNotIn("rc=0", r.stdout, r.stderr)
        self.assertRegex(r.stdout, r"rc=(?!0)\d+")
        self.assertGreaterEqual(dt, 0.9)       # the deadline (per-call 1s) actually elapsed
        self.assertLess(dt, 20)
        pid = open(entered).read().split()[0]
        self.assertFalse(os.path.exists(f"/proc/{pid}") and "sleep" in open(f"/proc/{pid}/cmdline").read(), "blocked kubectl survived the deadline")

    def test_real_length_token_passes_validation(self):
        # musl regcomp rejects {20,8192} (RE_DUP_MAX=255): a real >255-char TokenRequest JWT must validate regardless of the regex engine
        big = "eyJhbGciOiJSUzI1NiJ9." + "A" * 900 + "." + "B" * 340
        self.w("run/hoss/cred/token", big + "\n")
        self.assertEqual(self.fn("validate_cred").returncode, 0)
        self.w("run/hoss/cred/token", "a" * 8193 + "\n")
        self.assertEqual(self.fn("validate_cred").returncode, 65)
        self.w("run/hoss/cred/token", "short.tok\n")
        self.assertEqual(self.fn("validate_cred").returncode, 65)
        self.assertNotIn("run_bounded", open(ENTRY).read())

    def test_real_entry_requires_pid1(self):
        r = subprocess.run(["bash", ENTRY], capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, HOSS_UID="20001", HOSS_GEN="gen-one-aaaa"))
        self.assertEqual(r.returncode, 78, r.stderr)

    # --- source posture ---------------------------------------------------------------------------------------------------------------
    def test_main_order_validates_everything_before_sshd(self):
        s = open(ENTRY).read()
        main = s[s.index("\nrequire_pid1\n"):]
        order = [main.index(x) for x in ("require_pid1\n", "validate_env\n", "validate_cred\n", "slot_ok\n", "setup_accounts\n", "fix_mode",
                                          "hand_over", "publish_creds", "write_kubeconfig", "( start_sshd_limited ) &")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(s.count("exec /usr/sbin/sshd"), 1)

    def test_no_secret_logging_no_kill_cap_no_operator_key_use(self):
        s = open(ENTRY).read()
        self.assertNotRegex(s, r'log .*\$tok|log .*token\)')
        # actual capability configuration (not comments): the pod template adds exactly these, never KILL
        import yaml
        tmpl = open(os.path.join(ROOT, "jumpbox", "host", "backend.yaml.tmpl")).read()
        tmpl = tmpl.replace("@NAME@", "alice").replace("@UID@", "20001").replace("@GEN@", "gen0123456789")
        pod = [d for d in yaml.safe_load_all(tmpl) if d and d.get("kind") == "Pod"][0]
        caps = pod["spec"]["containers"][0]["securityContext"]["capabilities"]
        self.assertEqual(sorted(caps["add"]), ["CHOWN", "SETGID", "SETUID", "SYS_CHROOT"])
        self.assertEqual(caps["drop"], ["ALL"])
        code = [l for l in s.splitlines() if not l.lstrip().startswith("#")]
        self.assertFalse([l for l in code if "CAP_KILL" in l or "capsh" in l or "setcap" in l])
        self.assertNotIn('"$CRED/authorized_keys"', s)          # the Secret's operator keys are never read

    def test_sshd_config_backend(self):
        t = open(os.path.join(IMG, "sshd_config.backend")).read()
        lines = [l.strip() for l in t.splitlines() if l.strip() and not l.startswith("#")]
        for want in ("PasswordAuthentication no", "PermitRootLogin no", "AuthenticationMethods publickey", "AllowTcpForwarding no",
                     "PermitUserEnvironment no", "AllowUsers op", "StrictModes yes", "AuthorizedKeysFile /run/hoss/etc/authorized_keys",
                     "HostKey /run/hoss/cred/hostkey", "ForceCommand /usr/local/bin/hoss-session"):
            self.assertIn(want, lines)
        self.assertNotIn("AcceptEnv", lines)                      # an argumentless AcceptEnv is a fatal sshd config error
        self.assertFalse([l for l in lines if l.startswith("AcceptEnv")])

    def test_image_ships_entry_and_config_and_no_key_material(self):
        cf = open(os.path.join(IMG, "Containerfile")).read()
        self.assertIn("COPY hoss-backend-entry /usr/local/bin/hoss-backend-entry", cf)
        self.assertIn("COPY sshd_config.backend /etc/hoss/sshd_config.backend", cf)
        self.assertIn("rm -f /etc/ssh/ssh_host_*", cf)
        b = open(os.path.join(IMG, "build-image.sh")).read()
        self.assertIn("hoss-backend-entry", b); self.assertIn("sshd_config.backend", b)
        for f in ("hoss-backend-entry", "sshd_config.backend"):
            # no embedded key BLOCK (the entry legitimately mentions the words "PRIVATE KEY" when rejecting a malformed CA)
            self.assertNotRegex(open(os.path.join(IMG, f)).read(), r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

    def test_template_command_exists_in_the_image(self):
        t = open(os.path.join(ROOT, "jumpbox", "host", "backend.yaml.tmpl")).read()
        self.assertIn('command: ["/usr/local/bin/hoss-backend-entry"]', t)
        self.assertTrue(os.path.isfile(ENTRY))


if __name__ == "__main__":
    unittest.main()
