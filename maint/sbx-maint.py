#!/usr/bin/env python3
"""sbx-maint.py — scheduled maintenance for browser sandboxes (runs on the sandbox host via launchd).

  patrol   daily: container state, leak check of every running sandbox, disk/memory/backup age.
           A real leak (wrong exit IP, China DNS, eth0 bypass, UDP/IPv6 reaching out) stops that
           sandbox (fail closed). An unreachable exit (node down -> REJECT) is only a warning.
  backup   nightly: tar.gz of definitions + secrets + browser profiles (caches excluded), keep 14.
  update   weekly: pull images; recreate changed sandboxes one by one; leak check each;
           on failure roll that sandbox back to the previous image.

State for the panel: ~/browser-sandbox/maint/status.json. Log: maint/maint.log.
"""
import fcntl, json, os, shutil, subprocess, sys, tarfile, time
from pathlib import Path

HOME = Path.home()
ROOT = Path(os.environ.get("SBX_ROOT") or HOME / "browser-sandbox")
MAINT = ROOT / "maint"
BK = HOME / "browser-sandbox-backups"
STATUS = MAINT / "status.json"
KEEP = 14
SBX_IMAGES = ["ghcr.io/sagernet/sing-box:latest", "lscr.io/linuxserver/chromium:latest"]
os.environ["PATH"] = f"{HOME}/.orbstack/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
os.environ["DOCKER_HOST"] = f"unix://{HOME}/.orbstack/run/docker.sock"
CACHE_PARTS = {".cache", "Cache", "Code Cache", "GPUCache", "GrShaderCache", "ShaderCache",
               "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "CacheStorage", "ScriptCache",
               "Crashpad", "component_crx_cache", "optimization_guide_model_store", "archive"}


def log(msg):
    MAINT.mkdir(exist_ok=True)
    line = f"{time.strftime('%F %T')} {msg}"
    print(line, flush=True)
    p = MAINT / "maint.log"
    with open(p, "a") as f:
        f.write(line + "\n")
    if p.stat().st_size > 512_000:  # keep it small
        p.write_text("".join(p.read_text().splitlines(True)[-2000:]))


def sh(*cmd, check=True, timeout=900, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:4])}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r


def registry():
    return json.loads((ROOT / "sandboxes.json").read_text())


def save_status(job, result):
    MAINT.mkdir(exist_ok=True)
    st = json.loads(STATUS.read_text()) if STATUS.exists() else {}
    st[job] = {"at": int(time.time()), **result}
    tmp = STATUS.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, ensure_ascii=False, indent=1))
    # in place, the manager bind-mounts the directory (not the file), so rename is fine
    tmp.replace(STATUS)


def cstate(name):
    r = sh("docker", "inspect", "-f", "{{.State.Status}}", name, check=False)
    return r.stdout.strip() if r.returncode == 0 else "missing"


def manager(name, action, timeout=150):
    key = (ROOT / "secrets" / "gate_key").read_text().strip()
    r = sh("curl", "-s", "-m", str(timeout), "-X", "POST", "-H", f"X-Sbx-Gate: {key}",
           f"http://127.0.0.1:13000/api/sbx/{name}/{action}", check=False, timeout=timeout + 10)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"error": (r.stdout or r.stderr)[-200:] or "manager unreachable"}


def classify(res):
    """-> ('ok'|'unreachable'|'leak'|'error', summary)"""
    if "exit_ip" not in res:
        return "error", res.get("error", "no result")
    fails = [k for k, v in res.items() if isinstance(v, dict) and not v.get("pass")]
    if not fails:
        return "ok", "all 5 passed"
    ex = res["exit_ip"].get("detail") or {}
    if fails == ["exit_ip"] and not ex.get("ip"):
        return "unreachable", "exit unreachable (node down? traffic is rejected, not leaked)"
    if fails == ["exit_ip", "dns"] and not ex.get("ip"):
        return "unreachable", "exit unreachable, DNS probe failed with it"
    detail = {k: (res[k].get("detail") if not isinstance(res[k].get("detail"), dict)
                  else res[k]["detail"].get("ip")) for k in fails}
    return "leak", f"failed: {detail}"


def check_sandbox(name):
    res = manager(name, "check")
    kind, msg = classify(res)
    if kind not in ("ok",):  # one retry: probes go over the internet and can flake
        time.sleep(20)
        res = manager(name, "check")
        kind, msg = classify(res)
    return kind, msg


# ---------------------------------------------------------------- patrol
def patrol():
    items, worst = [], "ok"
    rank = {"ok": 0, "info": 1, "warn": 2, "bad": 3}

    def add(level, what, msg):
        nonlocal worst
        items.append({"level": level, "what": what, "msg": msg})
        worst = level if rank[level] > rank[worst] else worst
        log(f"patrol {level:<4} {what}: {msg}")

    if sh("docker", "info", check=False, timeout=30).returncode:
        add("bad", "docker", "OrbStack/Docker not responding (watchdog should restart it)")
        save_status("patrol", {"level": worst, "items": items})
        return 1
    for svc in ("sbx-gateway", "sbx-manager"):
        s = cstate(svc)
        if s != "running":
            add("bad", svc, s)
    for sb in registry():
        n = sb["name"]
        gw, br = cstate(f"{n}-gw"), cstate(f"{n}-browser")
        if gw != "running" or br != "running":
            # restart policy is unless-stopped: crashes come back by themselves, so this is a deliberate stop
            add("info", n, f"not running (gw={gw}, browser={br}); skipped")
            continue
        kind, msg = check_sandbox(n)
        if kind == "ok":
            add("ok", n, msg)
        elif kind == "unreachable":
            add("warn", n, msg)
        elif kind == "leak":
            manager(n, "stop", timeout=60)
            add("bad", n, msg + " -> sandbox STOPPED (fail closed)")
        else:
            add("warn", n, f"check error: {msg}")
    du = shutil.disk_usage(HOME)
    free_gb = du.free / 2**30
    add("ok" if free_gb > 20 else "warn", "disk", f"{free_gb:.0f} GB free")
    backups = sorted(BK.glob("sbx-*.tar.gz"))
    if not backups:
        add("warn", "backup", "no backup yet")
    else:
        age_h = (time.time() - backups[-1].stat().st_mtime) / 3600
        add("ok" if age_h < 36 else "warn", "backup", f"latest {backups[-1].name}, {age_h:.0f} h old")
    try:
        mem = json.loads(sh("docker", "info", "--format", "{{json .MemTotal}}").stdout)
        st = sh("docker", "stats", "--no-stream", "--format", "{{.MemUsage}}").stdout
        used = 0.0  # MiB
        unit = {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}
        for line in st.splitlines():
            v = line.split("/")[0].strip()
            u = next(k for k in ("GiB", "MiB", "KiB", "B") if v.endswith(k))
            used += float(v[: -len(u)]) * unit[u]
        pct = used / (mem / 2**20) * 100
        add("ok" if pct < 85 else "warn", "memory", f"containers use {used / 1024:.1f} of {mem / 2**30:.1f} GB ({pct:.0f}%)")
    except Exception as e:  # noqa: BLE001
        add("warn", "memory", f"could not read: {e}")
    save_status("patrol", {"level": worst, "items": items})
    return 0 if worst in ("ok", "info") else 1


# ---------------------------------------------------------------- backup
def backup():
    BK.mkdir(mode=0o700, exist_ok=True)
    dst = BK / f"sbx-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz"
    tmp = dst.with_suffix(".partial")

    def filt(ti):
        parts = set(Path(ti.name).parts)
        if parts & CACHE_PARTS or ti.name.endswith((".sock", "SingletonLock", "SingletonSocket", "SingletonCookie")):
            return None
        if ti.isfifo() or ti.ischr() or ti.isblk() or (ti.type == tarfile.SYMTYPE and "Singleton" in ti.name):
            return None
        return ti

    try:
        with tarfile.open(tmp, "w:gz", compresslevel=6) as tf:
            tf.add(ROOT, arcname="browser-sandbox", filter=filt)
        os.chmod(tmp, 0o600)
        tmp.rename(dst)
    except Exception as e:  # noqa: BLE001
        tmp.unlink(missing_ok=True)
        log(f"backup FAILED: {e}")
        save_status("backup", {"level": "bad", "msg": str(e)[:300]})
        return 1
    pruned = []  # destroyed profiles (archive/) 14 days, cookie exports (exports/) 7 days
    for sub, days in (("archive", 14), ("exports", 7)):
        for x in (ROOT / sub).glob("*") if (ROOT / sub).exists() else []:
            if time.time() - x.stat().st_mtime > days * 86400:
                shutil.rmtree(x) if x.is_dir() else x.unlink()
                pruned.append(f"{sub}/{x.name}")
    if pruned:
        log(f"pruned {pruned}")
    old = sorted(BK.glob("sbx-*.tar.gz"))[:-KEEP]
    for o in old:
        o.unlink()
    size = dst.stat().st_size / 2**20
    log(f"backup ok {dst.name} {size:.0f} MB, pruned {len(old)}")
    save_status("backup", {"level": "ok", "msg": f"{dst.name} · {size:.0f} MB · 保留 {KEEP} 份", "file": dst.name})
    return 0


# ---------------------------------------------------------------- update
def image_id(ref):
    r = sh("docker", "image", "inspect", "-f", "{{.Id}}", ref, check=False)
    return r.stdout.strip() if r.returncode == 0 else ""


def container_image(cname):
    r = sh("docker", "inspect", "-f", "{{.Image}}", cname, check=False)
    return r.stdout.strip() if r.returncode == 0 else ""


def update():
    items, worst = [], "ok"
    rank = {"ok": 0, "info": 1, "warn": 2, "bad": 3}

    def add(level, what, msg):
        nonlocal worst
        items.append({"level": level, "what": what, "msg": msg})
        worst = level if rank[level] > rank[worst] else worst
        log(f"update {level:<4} {what}: {msg}")

    # 1. keep the current images as :sbx-prev so a rollback target always exists
    for ref in SBX_IMAGES:
        if image_id(ref):
            sh("docker", "tag", ref, ref.rsplit(":", 1)[0] + ":sbx-prev")
    changed = []
    for ref in SBX_IMAGES:
        before = image_id(ref)
        r = sh("docker", "pull", "-q", ref, check=False, timeout=1800)
        if r.returncode:
            add("warn", ref, "pull failed: " + (r.stderr or r.stdout).strip()[-200:])
            continue
        after = image_id(ref)
        if after != before:
            changed.append(ref)
            add("info", ref, f"new image {after[7:19]} (was {before[7:19]})")
    if not changed:
        add("ok", "images", "no new images")

    # 2. recreate sandboxes whose containers are not on the current image
    want = {ref: image_id(ref) for ref in SBX_IMAGES}
    for sb in registry():
        n = sb["name"]
        d = ROOT / n
        stale = container_image(f"{n}-gw") != want[SBX_IMAGES[0]] or \
            container_image(f"{n}-browser") != want[SBX_IMAGES[1]]
        if not stale:
            continue
        running = cstate(f"{n}-gw") == "running" and cstate(f"{n}-browser") == "running"
        if not running:
            sh("docker", "compose", "up", "--no-start", "--force-recreate", cwd=d, check=False)
            add("info", n, "stopped sandbox: containers recreated on new image, left stopped")
            continue
        sh("docker", "compose", "up", "-d", "--force-recreate", cwd=d, check=False)
        time.sleep(25)
        kind, msg = check_sandbox(n)
        if kind == "ok":
            add("ok", n, "updated, leak check passed")
            continue
        add("warn", n, f"after update: {kind}: {msg}; rolling back")
        for ref in SBX_IMAGES:
            sh("docker", "tag", ref.rsplit(":", 1)[0] + ":sbx-prev", ref)
        sh("docker", "compose", "up", "-d", "--force-recreate", cwd=d, check=False)
        time.sleep(25)
        kind2, msg2 = check_sandbox(n)
        if kind2 == "ok":
            add("warn", n, "rolled back to previous image, leak check passed; :latest now points to the old image")
        else:
            manager(n, "stop", timeout=60)
            add("bad", n, f"rollback also failed ({kind2}: {msg2}) -> sandbox STOPPED")
        want = {ref: image_id(ref) for ref in SBX_IMAGES}  # later sandboxes stay on the rolled-back image

    # 3. gateway + manager images
    r = sh("docker", "compose", "build", "--pull", "-q", "manager", cwd=ROOT / "manager", check=False, timeout=1800)
    r2 = sh("docker", "compose", "pull", "-q", "gateway", cwd=ROOT / "manager", check=False, timeout=900)
    sh("docker", "compose", "up", "-d", cwd=ROOT / "manager", check=False)
    time.sleep(5)
    ok = cstate("sbx-gateway") == "running" and cstate("sbx-manager") == "running"
    add("ok" if ok and not r.returncode and not r2.returncode else "warn", "manager",
        "gateway/manager up to date" if ok else "gateway/manager not running after update")
    sh("docker", "image", "prune", "-f", check=False)
    save_status("update", {"level": worst, "items": items})
    return 0 if worst in ("ok", "info") else 1


def main():
    job = sys.argv[1] if len(sys.argv) > 1 else ""
    fn = {"patrol": patrol, "backup": backup, "update": update}.get(job)
    if not fn:
        sys.exit(__doc__)
    MAINT.mkdir(exist_ok=True)
    with open(MAINT / ".lock", "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)  # never run two jobs at once (update + patrol would fight)
        log(f"=== {job} start")
        try:
            rc = fn()
        except Exception as e:  # noqa: BLE001
            log(f"{job} crashed: {e}")
            save_status(job, {"level": "bad", "items": [{"level": "bad", "what": job, "msg": f"crashed: {e}"[:300]}]})
            rc = 1
        log(f"=== {job} end rc={rc}")
    sys.exit(rc)


if __name__ == "__main__":
    main()
