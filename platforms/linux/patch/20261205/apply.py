#!/usr/bin/env python3
"""Close the KODA /koda/ready authentication bypass on an installed KODA Suite.

Only tracker/gateway/gateway.conf.template changes, and only the gateway
container restarts. The public KODA locations stop forwarding client-supplied
identity headers, and the exact-match ones always send their own fixed path
upstream. Images, databases and other settings are not touched.
"""
import argparse
import difflib
import fcntl
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

GATEWAY = Path("tracker/gateway/gateway.conf.template")
BACKUPS = Path("backups/hotfix-20261205")
MOUNTED_AS = "/etc/nginx/templates/default.conf.template"
PROOF = "X-KODA-Gateway-Proof"
IDENTITY = ("Authorization", "X-KODA-Identity-ID", "X-KODA-Identity-Expires", "X-KODA-Identity-Display")
READY = "= /koda/ready"
# Public location -> the path it always sends upstream (None keeps the request path).
PUBLIC = {"= /koda/login": "/koda/login", "^~ /koda/assets/": None, "= /koda/live": "/koda/live", READY: "/koda/ready"}
AUTHENTICATED = ("^~ /koda/api/", "^~ /koda/")
UPSTREAM = r"https?://(?:\$\{[A-Z0-9_]+\}|[A-Za-z0-9._-]+(?::\d+)?)"
# Normalises to /koda/ready inside nginx; a vulnerable gateway forwards it as written.
TRICK = "/koda/api/v1/me;%2F..%2F..%2F..%2F..%2Fkoda%2Fready"
# Renders the template the way the nginx image does at start and tests it,
# without touching the configuration the running gateway uses.
PRETEST = r"""set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/template"
defined=$(awk 'END { for (name in ENVIRON) printf "${%s} ", name }' </dev/null)
envsubst "$defined" < "$work/template" > "$work/default.conf"
sed "s#/etc/nginx/conf.d/\*\.conf#$work/default.conf#" /etc/nginx/nginx.conf > "$work/nginx.conf"
grep -q "$work/default.conf" "$work/nginx.conf"
nginx -t -q -c "$work/nginx.conf"
"""


def run(*args, capture=False, text_input=None):
    return subprocess.run(args, check=True, text=True, input=text_input,
                          stdin=None if text_input is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else None).stdout


def regular(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"일반 파일이 필요합니다 ({path})")
    return path


def block_span(config, selector):
    tokens = r"[ \t]+".join(map(re.escape, selector.split()))
    found = list(re.finditer(rf"^[ \t]*location[ \t]+{tokens}[ \t]*\{{", config, re.MULTILINE))
    if len(found) != 1:
        raise LookupError(f"게이트웨이 경로를 확인할 수 없습니다 (location {selector}: {len(found)}개)")
    depth, end = 1, found[0].end()
    while depth:
        if end == len(config):
            raise ValueError(f"게이트웨이 경로의 닫는 괄호가 없습니다 (location {selector})")
        depth += (config[end] == "{") - (config[end] == "}")
        end += 1
    return found[0].start(), end


def harden_block(block, selector, pinned):
    cleared = IDENTITY if selector == READY else IDENTITY + (PROOF,)
    indent = re.match(r"[ \t]*", block)[0]
    opening = block.index("{") + 1
    head, body = block[:opening], block[opening:block.rindex("}")]
    if "\n" in body:
        first, *lines, last = body.split("\n")
        head += first
        if last.strip():
            lines.append(last.rstrip())
    else:
        lines = [f"{indent}    {part.strip()};" for part in body.split(";") if part.strip()]
    names = {name.lower() for name in cleared}
    kept = []
    for line in lines:
        setter = re.match(r"[ \t]*proxy_set_header[ \t]+(\S+)[ \t]", line)
        if setter and setter[1].lower() in names:
            if line.count(";") != 1:
                raise ValueError(f"한 줄에 지시어가 여러 개라 자동 수정할 수 없습니다 (location {selector})")
            continue
        kept.append(line)
    passes = [index for index, line in enumerate(kept) if re.match(r"[ \t]*proxy_pass[ \t]", line)]
    if len(passes) != 1:
        raise ValueError(f"proxy_pass를 확인할 수 없습니다 (location {selector})")
    at = passes[0]
    if pinned:
        kept[at], changed = re.subn(rf"^([ \t]*proxy_pass[ \t]+{UPSTREAM})(?:/[^;\s$]*)?([ \t]*;.*)$",
                                    lambda match: match[1] + pinned + match[2], kept[at])
        if changed != 1:
            raise ValueError(f"proxy_pass 형식을 자동 수정할 수 없습니다 (location {selector})")
    pad = re.match(r"[ \t]*", kept[at])[0]
    kept[at + 1:at + 1] = [f'{pad}proxy_set_header {name} "";' for name in cleared]
    block = head + "\n" + "\n".join(kept) + "\n" + indent + "}"
    verify_block(block, selector, pinned, cleared)
    return block


def uncommented(text):
    return re.sub(r"#[^\n]*", "", text)


def verify_block(block, selector, pinned, cleared):
    """Refuse a result the line-by-line edit could have got wrong."""
    text = uncommented(block)
    raw = block.lower()  # comments and quoted names included: whatever the parse below could miss
    setters = [(name.lower(), value.strip())
               for name, value in re.findall(r"proxy_set_header\s+(\S+)\s+([^;]*);", text, re.IGNORECASE)]
    plain = (re.search(r"(?:^|[;{}])\s*(?:rewrite|if|set|include)\b", text, re.MULTILINE) is None
             and len(re.findall(r"\bproxy_pass\b", text)) == 1
             and all([value for name, value in setters if name == header.lower()] == ['""'] for header in cleared)
             and all(raw.count(header.lower()) == 1 for header in cleared)
             and sum(name == PROOF.lower() for name, _ in setters) <= 1
             and (not pinned or re.search(rf"proxy_pass\s+{UPSTREAM}{re.escape(pinned)}\s*;", text)))
    if not plain:
        raise ValueError(f"사용자 지정 내용 때문에 자동 수정할 수 없습니다 (location {selector})")


def harden_config(config):
    """Return the hardened template and the optional public locations it does not have."""
    missing = []
    for selector, pinned in PUBLIC.items():
        try:
            first, last = block_span(config, selector)
        except LookupError:
            if selector == READY:
                raise ValueError("location = /koda/ready 를 찾을 수 없습니다. 이 설치의 게이트웨이 구성이 핫픽스 대상과 다릅니다.")
            missing.append(selector)
            continue
        config = config[:first] + harden_block(config[first:last], selector, pinned) + config[last:]
    return config, missing


def other_proof_locations(config):
    """True when a location outside the known three attaches the gateway proof."""
    for selector in (READY, *AUTHENTICATED):
        try:
            first, last = block_span(config, selector)
        except LookupError:
            continue
        config = config[:first] + config[last:]
    # Comments are searched too: a "#" inside a quoted value must not hide a setter after it.
    return any(value.strip() not in ('""', "''")
               for value in re.findall(rf"{PROOF}[\"']?\s+([^;]*);", config, re.IGNORECASE))


def gateway_container(prefix):
    template = (prefix / GATEWAY).resolve()
    matches = []
    for container in run("docker", "ps", "--quiet", "--no-trunc", "--filter",
                         "label=com.docker.compose.service=gateway", capture=True).split():
        mounts = json.loads(run("docker", "inspect", "--format", "{{json .Mounts}}", container, capture=True))
        if any(mount.get("Destination") == MOUNTED_AS and Path(mount.get("Source", "")).resolve() == template
               for mount in mounts):
            matches.append(container)
    if len(matches) != 1:
        raise ValueError("이 설치의 게이트웨이 컨테이너를 찾을 수 없습니다. Suite가 실행 중인지 확인하세요.")
    return matches[0]


def pretest(container, config):
    try:
        run("docker", "exec", "-i", container, "sh", "-c", PRETEST, text_input=config)
    except subprocess.CalledProcessError:
        raise ValueError("새 게이트웨이 설정이 문법 검사를 통과하지 못했습니다. 아무것도 바꾸지 않았습니다.")


def fetch(host, port, path):
    connection = http.client.HTTPConnection(host, port, timeout=15)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def exposure(container, patience=90):
    """'blocked' or 'exposed' for the running gateway, or 'unknown: <why>'."""
    try:
        published = run("docker", "port", container, "8080/tcp", capture=True).split()
        host, _, port = published[0].rpartition(":")
        if host in ("", "0.0.0.0", "::", "[::]"):
            host = "127.0.0.1"
        deadline = time.monotonic() + patience
        while True:
            ready = fetch(host.strip("[]"), int(port), "/koda/ready")
            if ready[0] == 200:
                return "blocked" if fetch(host.strip("[]"), int(port), TRICK) == ready else "exposed"
            if time.monotonic() > deadline:
                return f"unknown: /koda/ready 응답이 HTTP {ready[0]}"
            time.sleep(3)
    except (OSError, ValueError, IndexError, subprocess.CalledProcessError, http.client.HTTPException) as exc:
        return f"unknown: {exc}"


STATE_TEXT = {"blocked": "차단됨", "exposed": "열려 있음 (취약)"}


def describe(state):
    return STATE_TEXT.get(state, f"확인하지 못함 ({state.partition(': ')[2]})")


def write(path, text):
    mode = path.stat().st_mode & 0o777
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(text.encode())
            handle.flush()
            os.fsync(handle.fileno())
            temporary.chmod(mode)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def restart(container):
    run("docker", "restart", container, capture=True)
    deadline = time.monotonic() + 180
    while True:
        state = run("docker", "inspect", "--format",
                    "{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                    container, capture=True).split()
        if state in (["true", "healthy"], ["true", "none"]):
            break
        if time.monotonic() > deadline:
            raise ValueError("게이트웨이가 정상 상태로 돌아오지 않았습니다.")
        time.sleep(3)
    run("docker", "exec", container, "nginx", "-t", "-q")


def backup(prefix):
    root = prefix / BACKUPS
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    folder = Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-"), dir=root))
    shutil.copy2(prefix / GATEWAY, folder / GATEWAY.name)
    return folder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--apply", action="store_true")
    action.add_argument("--rollback", type=Path, metavar="BACKUP")
    args = parser.parse_args()
    prefix = args.prefix.resolve(strict=True)
    if os.uname().sysname != "Linux":
        raise ValueError("핫픽스 대상은 Linux 서버입니다.")
    if prefix.stat().st_uid != os.geteuid():
        raise ValueError("설치 디렉터리의 소유자 계정으로 실행하세요.")
    template = regular(prefix / GATEWAY)
    with (prefix / ".koda-suite-operation.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("다른 KODA Suite 작업이 실행 중입니다.")
        container = gateway_container(prefix)
        old = template.read_bytes().decode("utf-8")
        if args.rollback:
            folder = args.rollback.resolve(strict=True)
            if folder.parent != (prefix / BACKUPS).resolve():
                raise ValueError("이 설치에서 만든 핫픽스 설정 복구 경로를 지정하세요.")
            saved = regular(folder / GATEWAY.name).read_bytes().decode("utf-8")
            pretest(container, saved)
            write(template, saved)
            restart(container)
            print(f"이전 게이트웨이 설정으로 되돌렸습니다. 우회 경로: {describe(exposure(container))}")
            return
        new, missing = harden_config(old)
        for selector in missing:
            print(f"참고: location {selector} 이 설정에 없어 건너뜁니다.")
        custom = other_proof_locations(new)
        if custom:
            print("주의: 알려진 경로 외에 gateway proof를 붙이는 사용자 지정 location이 있습니다. 직접 확인하세요.")
        pretest(container, new)
        before = exposure(container, patience=15)
        if args.check:
            if new == old:
                print("설정 파일: 이미 수정되어 있습니다.")
            else:
                sys.stdout.writelines(difflib.unified_diff(
                    old.splitlines(keepends=True), new.splitlines(keepends=True), "현재 설정", "핫픽스 적용 후"))
                print("새 설정 문법 검사 통과. 위 변경을 적용할 수 있습니다.")
            print(f"실행 중인 게이트웨이의 우회 경로: {describe(before)}")
            return
        if new == old and before == "blocked":
            print("이미 적용되어 있습니다. 우회 경로: 차단됨")
        else:
            folder = backup(prefix) if new != old else None
            if folder:
                print(f"설정 복구 경로 {folder}", flush=True)
            try:
                if folder:
                    write(template, new)
                restart(container)
            except (ValueError, OSError, subprocess.CalledProcessError) as exc:
                if folder:
                    print(f"게이트웨이 기동 실패, 보관한 설정으로 복구합니다 ({exc})", file=sys.stderr)
                    write(template, old)
                    try:
                        restart(container)
                    except (ValueError, OSError, subprocess.CalledProcessError):
                        raise ValueError("복구한 설정으로도 게이트웨이가 올라오지 않았습니다. "
                                         f"README의 수동 복구를 따르세요 (설정 복구 경로 {folder})")
                raise
            after = exposure(container)
            print(f"핫픽스를 적용하고 게이트웨이를 재시작했습니다. 우회 경로: {describe(after)}")
            if after != "blocked":
                raise ValueError("설정은 적용했지만 우회 차단을 확인하지 못했습니다. README의 수동 확인을 실행하세요.")
        if custom:
            raise ValueError("핫픽스는 적용되어 있지만, gateway proof를 붙이는 사용자 지정 location은 고치지 않았습니다. 직접 확인하세요.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
