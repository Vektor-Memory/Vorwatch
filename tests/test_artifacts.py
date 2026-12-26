"""Artifact integrity rules on small planted files."""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-artifactscan")
loader = importlib.machinery.SourceFileLoader("art", TOOL)
art = importlib.util.module_from_spec(importlib.util.spec_from_loader("art", loader))
loader.exec_module(art)
failed = []
URL = "https://h/o/r/releases/download/v1/tool.tar.gz"
D = "@sha256:" + "0" * 64


def check(name, kind, text, rule, want=True):
    ok = (rule in {r for r, _ in art.check(kind, text)}) is want
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)


check("tag without digest", "dockerfile", "FROM python:3.12\n", "digest")
check("digest is fine", "dockerfile", "FROM python:3.12%s\n" % D, "digest", False)
check("stage name is fine", "dockerfile", "FROM a:1%s AS b\nFROM b\n" % D, "digest", False)
check("compose tag", "yaml", "services:\n  w:\n    image: nginx:1.27\n", "digest")
check("other yaml is fine", "yaml", "page:\n  title: x\nimage_alt: a:b\n", "digest", False)
check("unchecked download", "dockerfile", "RUN curl -L %s -o t.tgz\n" % URL, "download")
check("checked download", "dockerfile", "RUN curl -L %s -o t.tgz && \\\n  echo \"abc  t.tgz\" | sha256sum -c -\n" % URL, "download", False)
check("a check in another step does not count", "pipeline", "steps:\n  - run: wget %s\n  - run: sha256sum -c x\n" % URL, "download")
check("a check later in the same step", "pipeline", "steps:\n  - run: |\n      wget %s\n      sha256sum -c x\n" % URL, "download", False)
check("an API call is not a program", "shell", "curl https://h/api/v1/status\n", "download", False)
check("image push without signing", "pipeline", "steps:\n  - uses: docker/build-push-action@v6\n    with:\n      push: true\n", "unsigned-image")
check("image push with cosign", "pipeline", "steps:\n  - run: docker push a/b:1\n  - run: cosign sign a/b@d\n", "unsigned-image", False)
check("build without push", "pipeline", "steps:\n  - uses: docker/build-push-action@v6\n    with:\n      push: false\n", "unsigned-image", False)
check("release without checksums", "pipeline", "steps:\n  - uses: softprops/action-gh-release@v2\n", "unsigned-release")
check("release with checksums", "pipeline", "steps:\n  - run: sha256sum dist/* > SHA256SUMS\n  - run: gh release create v1 dist/*\n",
      "unsigned-release", False)
tmp = tempfile.mkdtemp(prefix="vwart-")
with open(os.path.join(tmp, "Dockerfile"), "w") as f:
    f.write("FROM a:1\n")
out = subprocess.run([sys.executable, TOOL], capture_output=True, text=True, env=dict(os.environ, VORWATCH_PAR_ROOTS=tmp)).stdout
shutil.rmtree(tmp)
ok = out.startswith("OK\tself-test") and "FIND\tartifacts\tLOW\t" in out
print("%s  command line" % ("ok  " if ok else "FAIL"))
sys.exit(1 if failed or not ok else 0)
