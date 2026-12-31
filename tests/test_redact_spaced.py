"""'password X' with a space and password['x'] = value are masked; sentences and code stay. Made-up values only."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwc_sp", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(vwc)

V, W = "Zq7Fake" + "Val9xKp2", "hunter" + "fake"
# any value: a line or a device or server setting
ANY = ("password {v}", "  password {v};", "password {v} # main", "requirepass {v}", "ALERT: requirepass {v}", "masterauth {v}", "wpa_passphrase {v}",
       "config set requirepass {v}", "enable password {v}", "enable secret 0 {v}", "username bob password 7 {v}",
       "neighbor 10.0.0.1 password {v}", "ppp chap password 0 {v}", "ansible_password {v}", "db_password {v}",
       "password['x'] = '{v}'", 'passwords["admin"] = "{v}"', "$password['db'] = '{v}';", "password[0] = '{v}'",
       "password[key] := '{v}'", "password['a']['b'] = '{v}'", "config['password']['x'] = '{v}'", "password[:db] = '{v}'",
       "secret['x'] => '{v}'", "password['x'] += '{v}'", "password [ 'x' ] = '{v}'")
# in the middle of a line, or bare in code: only a value with letters and digits
SHAPED = ("set password {v}", "mytool password {v} --verbose", "$ password {v}", "login then password {v} sent",
          "password['x']={v}", "set password['x'] = {v} now")
KEEP = ("The password is required", "password must be at least 8 characters", "password reset link sent",
        "Enter your password to continue", "password field is empty", "password policy", "  password required",
        "password authentication failed for user", "passwd file is world-readable", "use a password manager",
        "password requisite pam_pwquality.so retry=3", "password sufficient pam_unix.so sha512 shadow",
        "auth required pam_unix.so", "Password Authentication yes", "requirepass is not set", "db_password is missing",
        "set a password on redis (requirepass)", "passwords['x'] == other", "password['x'] = input()", "password[0] = value",
        "password['x'] = os.environ['X']", "password['x'] = None", "password['x'] = form.data")
bad = []
for f in (vwc.redact_secrets, vwc.redact):
    for lines, values in ((ANY, (V, W)), (SHAPED, (V,))):
        bad += ["%s leaks %r" % (f.__name__, l.replace("{v}", v)) for l in lines for v in values
                if v in f(l.replace("{v}", v))]
    bad += ["%s changes %r -> %r" % (f.__name__, k, f(k)) for k in KEEP if f(k) != k]
# redact() (for models) has an older, wider rule for these two
bad += ["changes %r" % k for k in ("see password CVE-2024-12345", "wrong password library2.py:14") if vwc.redact_secrets(k) != k]
for b in bad:
    print("FAIL", b)
print("%d failure(s)" % len(bad))
sys.exit(1 if bad else 0)
