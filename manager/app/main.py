"""sbx manager: status, traffic, lifecycle and cookies for browser sandboxes.

Auth: requests through Zoraxy SSO carry X-Sbx-Gate (checked again here); programs use
`Authorization: Bearer <token>` (sha256 of each token in secrets/api_tokens.json), /api/* only.
Data sources: Docker (state, CPU/mem, exec), sing-box clash_api inside each gw (traffic),
OpenWrt Mihomo API (node latency). Lifecycle and cookie I/O live in sbxcore.py.
"""
import asyncio
import hashlib
import hmac
import json
import secrets as pysecrets
import threading
import time
import urllib.parse
from collections import deque
from pathlib import Path

import httpx
from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response

import sbxcore as core
from sbxcore import SbxError

SEC = core.SEC
CLASH = json.loads((SEC / "clash.json").read_text())
GATE = (SEC / "gate_key").read_text().strip()
AUDIT = core.ROOT / "maint" / "audit.log"
app = FastAPI(title="sbx manager")
STATE: dict[str, dict] = {}
EXPIRING: set[str] = set()
JOBS: dict[str, dict] = {}
registry = core.registry


def audit(who: str, what: str):
    AUDIT.parent.mkdir(exist_ok=True)
    with open(AUDIT, "a") as f:
        f.write(f"{time.strftime('%F %T')} {who} {what}\n")


def who(request: Request) -> str:
    g = request.headers.get("x-sbx-gate", "")
    if g and hmac.compare_digest(g, GATE):
        return "sso"
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        h = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
        try:
            toks = json.loads((SEC / "api_tokens.json").read_text())
        except (OSError, ValueError):
            toks = []
        for t in toks:
            if hmac.compare_digest(t["sha256"], h):
                return "token:" + t["name"]
    raise HTTPException(401, "missing or invalid credentials")


def start_job(kind: str, target: str, fn, actor="system") -> str:
    jid = pysecrets.token_hex(6)
    job = {"id": jid, "kind": kind, "target": target, "state": "running", "log": [], "result": None,
           "started": int(time.time()), "actor": actor}
    JOBS[jid] = job
    for old in sorted(JOBS.values(), key=lambda j: j["started"])[:-50]:
        JOBS.pop(old["id"], None)

    def log(msg):
        job["log"].append(f"{time.strftime('%H:%M:%S')} {msg}")

    def run():
        audit(actor, f"{kind} {target} start job={jid}")
        try:
            job["result"] = fn(log)
            job["state"] = "ok"
        except SbxError as e:
            log(f"失败：{e}")
            job["state"], job["error"] = "failed", str(e)
        except Exception as e:  # noqa: BLE001
            log(f"内部错误：{e!r}")
            job["state"], job["error"] = "failed", repr(e)
        job["ended"] = int(time.time())
        audit(actor, f"{kind} {target} {job['state']} job={jid}")
        STATE.pop(target, None)   # fresh exit / traffic numbers on the next poll
        STATE.pop("mac:" + target, None)

    threading.Thread(target=run, daemon=True).start()
    return jid


def singbox_conns(sb: dict) -> dict | None:
    f = SEC / f"singbox_api_{sb['name']}"
    if not f.exists():
        return None
    code, out = core.exec_text(f"{sb['name']}-gw", [
        "timeout", "8", "wget", "-qO-", "--header", f"Authorization: Bearer {f.read_text().strip()}",
        "http://127.0.0.1:9090/connections"])
    if code != 0:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def cstats(cname: str) -> dict | None:
    c = core.container(cname)
    if c is None or c.status != "running":
        return None
    try:
        s = c.stats(stream=False)   # raises if the container goes away mid-call (e.g. being destroyed)
    except Exception:  # noqa: BLE001
        return None
    try:
        cpu_d = s["cpu_stats"]["cpu_usage"]["total_usage"] - s["precpu_stats"]["cpu_usage"]["total_usage"]
        sys_d = s["cpu_stats"]["system_cpu_usage"] - s["precpu_stats"]["system_cpu_usage"]
        ncpu = s["cpu_stats"].get("online_cpus") or 1
        cpu = (cpu_d / sys_d) * ncpu * 100 if sys_d > 0 else 0.0
    except (KeyError, TypeError):
        cpu = 0.0
    mem = s.get("memory_stats", {})
    used = mem.get("usage", 0) - mem.get("stats", {}).get("inactive_file", 0)
    return {"cpu": round(cpu, 1), "mem_mb": round(used / 1048576)}


def cinfo(cname: str) -> dict:
    c = core.container(cname)
    if c is None:
        return {"status": "missing"}
    st = c.attrs.get("State", {})
    return {"status": c.status, "started": st.get("StartedAt"), "restarts": c.attrs.get("RestartCount", 0)}


async def clash_node(sb: dict) -> dict:
    h = {"Authorization": f"Bearer {CLASH['secret']}"}
    grp = urllib.parse.quote(sb["clash_group"], safe="")
    async with httpx.AsyncClient(timeout=8) as cl:
        try:
            g = (await cl.get(f"{CLASH['url']}/proxies/{grp}", headers=h)).json()
            now = g.get("now")
            d = (await cl.get(f"{CLASH['url']}/proxies/{urllib.parse.quote(now, safe='')}/delay",
                              params={"url": "https://www.gstatic.com/generate_204", "timeout": 5000},
                              headers=h)).json()
            return {"node": now, "delay_ms": d.get("delay"), "error": d.get("message")}
        except Exception as e:  # noqa: BLE001
            return {"node": None, "error": str(e)[:120]}


def summarize(conns: dict, prev: dict | None, now: float) -> dict:
    down, up = conns.get("downloadTotal", 0), conns.get("uploadTotal", 0)
    rate_d = rate_u = 0.0
    if prev and now > prev["t"]:
        dt = now - prev["t"]
        rate_d = max(0.0, (down - prev["down"]) / dt)
        rate_u = max(0.0, (up - prev["up"]) / dt)
    hosts: dict[str, dict] = {}
    for c in conns.get("connections") or []:
        m = c.get("metadata", {})
        key = m.get("host") or m.get("destinationIP") or "?"
        h = hosts.setdefault(key, {"host": key, "n": 0, "down": 0, "up": 0})
        h["n"] += 1
        h["down"] += c.get("download", 0)
        h["up"] += c.get("upload", 0)
    top = sorted(hosts.values(), key=lambda x: x["down"] + x["up"], reverse=True)[:10]
    return {"down_total": down, "up_total": up, "rate_down": rate_d, "rate_up": rate_u,
            "conns": len(conns.get("connections") or []), "top_hosts": top}


async def poll_loop():
    """Never let one bad poll end monitoring: an exception here used to kill the task, freezing every card."""
    tick = 0
    while True:
        t0 = time.time()
        try:
            await poll_once(tick)
        except Exception as e:  # noqa: BLE001
            print(f"poll error (tick {tick}): {e!r}", flush=True)
        tick += 1
        await asyncio.sleep(max(1.0, 5 - (time.time() - t0)))


async def poll_once(tick: int):
    for sb in registry():
        n = sb["name"]
        st = STATE.setdefault(n, {"history": deque(maxlen=120), "_prev": None})
        st["gw"] = await asyncio.to_thread(cinfo, f"{n}-gw")
        st["browser"] = await asyncio.to_thread(cinfo, f"{n}-browser")
        conns = await asyncio.to_thread(singbox_conns, sb)
        now = time.time()
        if conns is not None:
            s = summarize(conns, st["_prev"], now)
            st["_prev"] = {"t": now, "down": s["down_total"], "up": s["up_total"]}
            st["traffic"] = s
            st["history"].append([int(now), round(s["rate_down"]), round(s["rate_up"])])
        else:
            st["traffic"] = None
            st["_prev"] = None
        if tick % 3 == 0:
            st["res_browser"] = await asyncio.to_thread(cstats, f"{n}-browser")
            st["res_gw"] = await asyncio.to_thread(cstats, f"{n}-gw")
        if tick % 12 == 0:
            st["node"] = await clash_node(sb)
        if tick % 60 == 0 or "exit" not in st:
            st["exit"] = await asyncio.to_thread(core.exit_ip, sb)
            st["exit"]["at"] = int(time.time())
        exp = sb.get("expires_at")
        if exp and time.time() >= exp and n not in EXPIRING:
            EXPIRING.add(n)
            start_job("expire", n, lambda log, n=n, e=bool(sb.get("export_on_expire")):
                      core.destroy(n, log, archive=False, export=e))
    await mac_poll(tick)
    for n in list(STATE):
        if n not in {x["name"] for x in registry()} | {"mac:" + m["name"] for m in core.mac_registry()}:
            STATE.pop(n, None)
            EXPIRING.discard(n)


def mac_conns(m: dict) -> dict | None:
    f = SEC / m["api_secret"]
    try:
        r = httpx.get(f"http://host.docker.internal:{m['api_port']}/connections",
                      headers={"Authorization": f"Bearer {f.read_text().strip()}"}, timeout=5)
        return r.json() if r.status_code == 200 else None
    except Exception:  # noqa: BLE001
        return None


def mac_exit(m: dict) -> dict:
    try:
        d = httpx.get("https://ipinfo.io/json", proxy=f"http://host.docker.internal:{m['proxy_port']}", timeout=15).json()
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": "unreachable: " + str(e)[:80]}
    return {"ok": d.get("ip") == m.get("expected_ip"), "ip": d.get("ip"), "city": d.get("city"),
            "country": d.get("country"), "org": d.get("org")}


CRASH_WINDOW, CRASH_LAUNCHES = 180, 4   # >= 4 launches within 3 min = crash loop
UNIT_NAMES = {"proxy": "代理", "display": "虚拟屏", "vnc": "画面服务(VNC)", "novnc": "noVNC", "chrome": "Chrome"}


def crash_alerts(st: dict, units: dict, now: float) -> list[str]:
    """Flag launchd units that keep restarting. macVNC also exits on purpose after a remote resize, so a single
    relaunch is normal; only a burst counts. Logged once per episode to the audit log."""
    hist = st.setdefault("_runs", {})
    out = []
    for k, u in units.items():
        if u.get("runs") is None:
            continue
        h = hist.setdefault(k, deque(maxlen=60))
        h.append((now, u["runs"]))
        while h and now - h[0][0] > CRASH_WINDOW:
            h.popleft()
        n = h[-1][1] - h[0][1]
        if n >= CRASH_LAUNCHES:
            out.append(f"{UNIT_NAMES.get(k, k)} 在 {round((now - h[0][0]) / 60) or 1} 分钟内重启了 {n} 次"
                       f"（最近退出：{u.get('last_exit') or '?'}），疑似反复崩溃")
    was = st.get("_alerting", False)
    st["_alerting"] = bool(out)
    if out and not was:
        audit("monitor", "ALERT " + "; ".join(out))
    return out


def mac_up(port: int) -> dict:
    try:
        r = httpx.get(f"http://host.docker.internal:{port}/vnc.html", timeout=4)
        return {"status": "running" if r.status_code == 200 else "error"}
    except Exception:  # noqa: BLE001
        return {"status": "missing"}


async def mac_poll(tick: int):
    units = {}
    try:
        units = (await asyncio.to_thread(core.macd, "/status", None, 8)).get("sandboxes", {})
    except Exception:  # noqa: BLE001
        units = None
    for m in core.mac_registry():
        n = "mac:" + m["name"]
        st = STATE.setdefault(n, {"history": deque(maxlen=120), "_prev": None})
        st["desk"] = await asyncio.to_thread(mac_up, m["ws_port"])
        raw = None if units is None else units.get(m["name"], {})
        st["units"] = None if raw is None else {k: v.get("state") for k, v in raw.items()}
        st["alerts"] = [] if raw is None else crash_alerts(st, raw, time.time())
        conns = await asyncio.to_thread(mac_conns, m)
        now = time.time()
        if conns is not None:
            s = summarize(conns, st["_prev"], now)
            st["_prev"] = {"t": now, "down": s["down_total"], "up": s["up_total"]}
            st["traffic"] = s
            st["history"].append([int(now), round(s["rate_down"]), round(s["rate_up"])])
        else:
            st["traffic"], st["_prev"] = None, None
        if tick % 60 == 0 or "exit" not in st:
            st["exit"] = await asyncio.to_thread(mac_exit, m)
            st["exit"]["at"] = int(time.time())


@app.on_event("startup")
async def _start():
    asyncio.create_task(poll_loop())


@app.get("/")
async def index(request: Request):
    who(request)
    # no-cache: browsers must revalidate, otherwise a deploy is invisible until a hard refresh
    return FileResponse("/app/index.html", headers={"Cache-Control": "no-cache"})


@app.get("/api/status")
async def status(request: Request):
    who(request)
    out = []
    for sb in registry():
        st = STATE.get(sb["name"], {})
        out.append({**{k: sb.get(k) for k in ("name", "node", "expected_ip", "tz", "note", "expires_at",
                                              "export_on_expire", "created_at")},
                    "url": f"/{sb['name']}/",
                    **{k: st.get(k) for k in ("gw", "browser", "traffic", "res_browser", "res_gw", "node", "exit")},
                    "pinned_node": sb.get("node"),
                    "history": list(st.get("history", []))})
    maint = {}
    try:
        maint = json.loads((core.ROOT / "maint" / "status.json").read_text())
    except (OSError, ValueError):
        pass
    running = [{k: j[k] for k in ("id", "kind", "target", "state", "started")} for j in JOBS.values()
               if j["state"] == "running"]
    for m in core.mac_registry():
        st = STATE.get("mac:" + m["name"], {})
        n = m["name"]
        out.append({"name": n, "kind": "mac", "note": m.get("note"), "tz": m.get("tz"), "expected_ip": m.get("expected_ip"),
                    "url": f"/{n}/vnc.html?autoconnect=1&reconnect=1&reconnect_delay=300&resize=remote&show_dot=1&path={n}/websockify",
                    **{k: st.get(k) for k in ("desk", "traffic", "exit", "units", "alerts")},
                    **{k: m.get(k) for k in ("slot", "node", "cdp", "cdp_port", "width", "height", "created_at")},
                    "cdp_path": f"/api/cdp/{n}" if m.get("cdp", True) else None,
                    "history": list(st.get("history", []))})
    return {"at": int(time.time()), "sandboxes": out, "maint": maint, "jobs": running}


def _sb(name: str) -> dict:
    for sb in registry():
        if sb["name"] == name:
            return sb
    raise HTTPException(404, "unknown sandbox")


@app.get("/api/nodes")
async def list_nodes(request: Request):
    who(request)
    try:
        ns = await asyncio.to_thread(core.nodes)
    except SbxError as e:
        raise HTTPException(502, str(e))
    return [{**n, "usable": core.node_usable(n) is None, "why": core.node_usable(n)} for n in ns]


@app.post("/api/sandboxes")
async def create(request: Request, spec: dict = Body(...)):
    actor = who(request)
    if spec.get("kind") == "mac":
        mspec = {k: spec.get(k) for k in ("name", "node", "note", "width", "height", "cdp", "allow_shared")}
        jid = start_job("create-mac", mspec.get("name") or "(auto)", lambda log: core.mac_create(mspec, log), actor)
        return {"job": jid}
    spec = {k: spec.get(k) for k in ("name", "node", "note", "ttl_minutes", "export_on_expire",
                                     "allow_shared", "cookies")}
    if spec.get("ttl_minutes") is not None and not (5 <= int(spec["ttl_minutes"]) <= 60 * 24 * 30):
        raise HTTPException(400, "ttl_minutes must be 5..43200")
    jid = start_job("create", spec.get("name") or "(auto)", lambda log: core.create(spec, log), actor)
    return {"job": jid}


@app.delete("/api/sandboxes/{name}")
async def destroy(request: Request, name: str, archive: bool = True, export_cookies: bool = False):
    actor = who(request)
    if _mac(name):
        jid = start_job("destroy", name, lambda log: core.mac_destroy(name, log, archive=archive), actor)
        return {"job": jid}
    _sb(name)
    jid = start_job("destroy", name, lambda log: core.destroy(name, log, archive=archive, export=export_cookies), actor)
    return {"job": jid}


@app.get("/api/jobs/{jid}")
async def job(request: Request, jid: str):
    who(request)
    if jid not in JOBS:
        raise HTTPException(404, "unknown job")
    return JOBS[jid]


@app.post("/api/sbx/{name}/ttl")
async def set_ttl(request: Request, name: str, body: dict = Body(...)):
    actor = who(request)
    sb = _sb(name)
    if body.get("minutes") is None:
        core.update_entry(name, expires_at=None, export_on_expire=None)
    else:
        m = int(body["minutes"])
        if not 5 <= m <= 60 * 24 * 30:
            raise HTTPException(400, "minutes must be 5..43200")
        base = max(time.time(), sb.get("expires_at") or 0) if body.get("extend") else time.time()
        core.update_entry(name, expires_at=int(base + 60 * m),
                          export_on_expire=bool(body.get("export_on_expire", sb.get("export_on_expire", False))))
    audit(actor, f"ttl {name} {body}")
    return {"ok": True, "expires_at": _sb(name).get("expires_at")}


@app.get("/api/sbx/{name}/cookies")
async def export_cookies(request: Request, name: str, format: str = "json", domain: str = "",
                         profile: str = "Default"):
    actor = who(request)
    _sb(name)
    try:
        cs = await asyncio.to_thread(core.read_cookies, name, profile, domain)
        body, media, ext = core.format_cookies(cs, format)
    except SbxError as e:
        raise HTTPException(400, str(e))
    audit(actor, f"cookie-export {name} format={format} domain={domain or '*'} n={len(cs)}")
    fn = f"{name}-cookies{('-' + domain) if domain else ''}-{time.strftime('%Y%m%d-%H%M')}.{ext}"
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{fn}"',
                                                     "Cache-Control": "no-store"})


@app.post("/api/sbx/{name}/cookies")
async def import_cookies(request: Request, name: str, replace_domains: bool = False, profile: str = "Default"):
    actor = who(request)
    _sb(name)
    text = (await request.body()).decode("utf-8", errors="replace")
    try:
        n = len(core.parse_cookies(text))
    except (SbxError, ValueError, KeyError) as e:
        raise HTTPException(400, f"无法解析：{e}")
    jid = start_job("cookie-import", name, lambda log: {"imported": core.import_cookies(
        name, text, profile, replace_domains, log)}, actor)
    return {"job": jid, "cookies": n}


@app.post("/api/sync")
async def sync(request: Request):
    actor = who(request)
    jid = start_job("sync", "clash", lambda log: core.clash_sync(core.registry()), actor)
    return {"job": jid}


def _mac(name: str) -> dict | None:
    return next((m for m in core.mac_registry() if m["name"] == name), None)


@app.get("/api/authz")
async def authz(request: Request):
    """forward_auth target for the gateway (CDP websocket): 200 iff SSO gate header or Bearer token."""
    who(request)
    return PlainTextResponse("ok")


def _cdp_rewrite(request: Request, name: str, port: int, data):
    proto = request.headers.get("x-forwarded-proto", "http")
    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    base = f"{'wss' if proto == 'https' else 'ws'}://{host}/api/cdp/{name}/"
    txt = json.dumps(data).replace(f"ws://127.0.0.1:{port}/", base).replace(f"ws=127.0.0.1:{port}/", f"ws={host}/api/cdp/{name}/")
    return json.loads(txt)


@app.get("/api/cdp/{name}/json{rest:path}")
async def cdp_json(request: Request, name: str, rest: str = ""):
    """CDP discovery (/json/version, /json/list, /json) with websocket URLs rewritten to this gateway."""
    actor = who(request)
    m = _mac(name)
    if not m:
        raise HTTPException(404, "unknown mac sandbox")
    if not m.get("cdp", True):
        raise HTTPException(409, "CDP is disabled for this sandbox")
    if rest not in ("", "/", "/version", "/list"):
        raise HTTPException(404, "only /json, /json/list, /json/version are proxied")
    port = int(m["cdp_port"])
    try:
        async with httpx.AsyncClient(timeout=8) as cl:
            r = await cl.get(f"http://host.docker.internal:{port}/json{rest}", headers={"Host": f"127.0.0.1:{port}"})
        data = r.json()
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"Chrome DevTools unreachable: {e}")
    if rest == "/version":
        audit(actor, f"cdp-discover {name}")
    return _cdp_rewrite(request, name, port, data)


@app.post("/api/sbx/{name}/cdp")
async def set_cdp(request: Request, name: str, body: dict = Body(...)):
    actor = who(request)
    if not _mac(name):
        raise HTTPException(404, "unknown mac sandbox")
    on = bool(body.get("enabled"))
    try:
        await asyncio.to_thread(core.mac_update, name, cdp=on)
    except SbxError as e:
        raise HTTPException(500, str(e))
    audit(actor, f"cdp {name} {'on' if on else 'off'}")
    return {"ok": True, "cdp": on}


@app.post("/api/sbx/{name}/node")
async def set_node(request: Request, name: str, body: dict = Body(...)):
    """Switch the sandbox's private exit node (body: node = exact name | partial | 'auto[:keyword]')."""
    actor = who(request)
    if not _mac(name):
        _sb(name)
    spec = str(body.get("node") or "").strip()
    if not spec:
        raise HTTPException(400, "node required")
    jid = start_job("node", name, lambda log: core.change_node(name, spec, log, bool(body.get("allow_shared"))), actor)
    return {"job": jid}


@app.post("/api/sbx/{name}/{action}")
async def action(request: Request, name: str, action: str):
    actor = who(request)
    m = _mac(name)
    if m:
        if action == "check":
            return await asyncio.to_thread(mac_exit, m)
        if action not in ("restart", "restart-vnc"):
            raise HTTPException(400, "Mac 沙盒支持 restart / restart-vnc / check")
        try:
            await asyncio.to_thread(core.mac_restart, name, "chrome" if action == "restart" else "vnc")
        except SbxError as e:
            raise HTTPException(500, str(e))
        audit(actor, f"{action} {name}")
        return {"ok": True}
    sb = _sb(name)
    fns = {"restart": core.restart, "stop": core.stop, "start": core.start}
    if action == "check":
        return await asyncio.to_thread(core.leak_check, sb)
    if action not in fns:
        raise HTTPException(400, "unknown action")
    await asyncio.to_thread(fns[action], name)
    audit(actor, f"{action} {name}")
    STATE.pop(name, None)
    return {"ok": True}
