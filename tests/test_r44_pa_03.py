"""An XML setting named in one attribute and given in another (<add key="DbPassword" value="x"/> in web.config,
<property name="password" value="x"/> in Spring or Ant files), or between the tags (<entry key="password">x</entry>),
was printed. Fake values only."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwc_pa03", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(vwc)

V = "Zq7Fake" + "Val9xKp2"
LINES = ("<add key=\"Password\" value=\"%s\" />", "<add key=\"DbPassword\" value=\"%s\"/>", "<add key=\"ApiKey\" value=\"%s\" />",
         "<add key=\"ClientSecret\" value='%s' />", "<property name=\"password\" value=\"%s\"/>",
         "<param name=\"jdbc.password\" value=\"%s\"/>", "<entry key=\"password\">%s</entry>",
         "<setting name=\"Password\" serializeAs=\"String\"><value>%s</value></setting>")
failed = [l for l in LINES for f in (vwc.redact_secrets, vwc.redact) if V in f(l % V)]
for keep in ("<add key=\"Timeout\" value=\"30\"/>", "<property name=\"url\" value=\"jdbc:x\"/>", "<entry key=\"user\">bob</entry>",
             "<add key=\"Password\" value=\"\"/>"):
    if vwc.redact_secrets(keep) != keep:
        failed.append(keep)
print("FAIL %s" % failed if failed else "ok   XML settings named for a secret are masked")
sys.exit(1 if failed else 0)
