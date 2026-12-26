"""Java XMLDecoder on request input is an unsafe deserialization sink; a fixed local file is not flagged."""
import importlib.machinery, importlib.util, os, sys
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
path = os.path.join(HERE, "..", "bin", "vorwatch-coderules-more")
loader = importlib.machinery.SourceFileLoader("cm", path)
cm = importlib.util.module_from_spec(importlib.util.spec_from_loader("cm", loader))
loader.exec_module(cm)

BAD = ("import java.beans.XMLDecoder;\nclass B { Object r(HttpServletRequest req) throws Exception {\n"
       "  XMLDecoder d = new XMLDecoder(req.getInputStream()); return d.readObject(); } }\n")
GOOD = ("import java.beans.XMLDecoder;\nclass G { Object r() throws Exception {\n"
        "  XMLDecoder d = new XMLDecoder(new FileInputStream(\"config.xml\")); return d.readObject(); } }\n")

def hits(text):
    return {r for r, _ in cm.scan_text(text, "java")}

assert "unsafe-load" in hits(BAD), "positive: XMLDecoder on request input must be flagged"
assert "unsafe-load" not in hits(GOOD), "safe: XMLDecoder on a fixed local file must stay quiet"
print("ok: XMLDecoder positive flagged, local-file form quiet")
