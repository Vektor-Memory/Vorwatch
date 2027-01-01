"""runs one function of bin/vorwatch in a scratch data folder, with nothing outside it touched"""
import os
import shutil
import subprocess

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch").replace("\\", "/")
GIT_BASH = os.path.join(os.environ.get("ProgramFiles", ""), "Git", "bin", "bash.exe")
BASH = (GIT_BASH if os.path.isfile(GIT_BASH) else None) if os.name == "nt" else shutil.which("bash")
LOAD = ('eval "$(sed \'/^case "${1:-help}" in$/,$d\' "$0")"; _SELF_DIR="${0%%/*}"; DIR=.; BASELINE=./baseline.txt; '
        'BLOCKLIST=./blocklist-cache.txt; PASSWD_SNAPSHOT=./p; SHADOW_SNAPSHOT=./s; CRITICAL_FILES=; '
        'sudo() { return 1; }; docker() { :; }; ps() { :; }; %s')


def run(folder, command):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_")}
    env.update(HOME=folder.replace("\\", "/"), VORWATCH_DIR=".", VORWATCH_CONFIG="./none.conf", VORWATCH_CLOUD_CONF="./cloud.conf")
    return subprocess.run([BASH, "-c", LOAD % command, BIN], cwd=folder, env=env, capture_output=True, text=True,
                          errors="replace", timeout=120)
