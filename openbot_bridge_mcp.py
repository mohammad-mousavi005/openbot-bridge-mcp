# OpenBot bridge MCP server (stdio).
# Exposes OpenBot's real tools (openbot + openbot_browser namespaces) to any
# MCP client such as Cline. It discovers the live LocalMcpBridge endpoint and
# per-session bearer tokens by scanning OpenBot provider processes' memory,
# then proxies MCP JSON-RPC over streamable HTTP.

import ctypes, json, os, re, sys, threading, time, urllib.request
from ctypes import wintypes

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_TTL = 900
_CACHE_FILE = None

def cache_file():
    """Per-session cache file: keyed by the nearest provider-runtime ancestor
    (the provider session that spawned this MCP server), so each agent keeps
    its own token instead of sharing one global cache."""
    global _CACHE_FILE
    if _CACHE_FILE is None:
        key = str(os.getpid())
        try:
            procs = list_processes()
            for pid in ancestor_pids(procs):
                path = image_path(pid)
                if path and 'provider-runtimes' in path.lower():
                    key = str(pid)
                    break
        except Exception:
            pass
        _CACHE_FILE = os.path.join(HERE, 'bridge_cache_%s.json' % key)
    return _CACHE_FILE

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
TH32CS_SNAPPROCESS = 0x2
MEM_COMMIT = 0x1000
PAGE_READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_char * 260)]

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("PartitionId", wintypes.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]

def list_processes():
    """Return {pid: (exe_name, ppid)} for all processes."""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == ctypes.c_void_p(-1).value or snap == -1 or not snap:
        return {}
    pe = PROCESSENTRY32(); pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
    procs = {}
    if kernel32.Process32First(snap, ctypes.byref(pe)):
        while True:
            procs[pe.th32ProcessID] = (pe.szExeFile.decode(errors='replace'),
                                       pe.th32ParentProcessID)
            if not kernel32.Process32Next(snap, ctypes.byref(pe)):
                break
    kernel32.CloseHandle(snap)
    return procs

def ancestor_pids(procs):
    """PIDs of our own process's ancestors, nearest first."""
    chain, pid, seen = [], os.getpid(), set()
    while pid in procs and pid not in seen and len(chain) < 12:
        seen.add(pid)
        ppid = procs[pid][1]
        if not ppid or ppid == pid or ppid not in procs:
            break
        chain.append(ppid)
        pid = ppid
    return chain

def image_path(pid):
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    size = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(1024)
    ok = kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size))
    kernel32.CloseHandle(h)
    return buf.value if ok else None

def scan_process(pid):
    """Return (urls, tokens) found in process memory."""
    h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return [], []
    urls, tokens = set(), set()
    mbi = MEMORY_BASIC_INFORMATION()
    addr = 0
    buf = ctypes.create_string_buffer(1 << 20)
    while addr < 0x7FFFFFFFFFFF:
        r = kernel32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not r:
            break
        base, size = mbi.BaseAddress or 0, mbi.RegionSize or 0
        if mbi.State == MEM_COMMIT and mbi.Protect in PAGE_READABLE and 0 < size < (1 << 30):
            off = 0
            while off < size:
                chunk = min(1 << 20, size - off)
                n = ctypes.c_size_t(0)
                if kernel32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, chunk, ctypes.byref(n)) and n.value:
                    data = buf.raw[:n.value]
                    for m in re.finditer(rb'127\.0\.0\.1:\d{2,6}/mcp', data):
                        urls.add('http://' + m.group(0).decode())
                    for m in re.finditer(rb'Bearer ([A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])', data):
                        tokens.add(m.group(1).decode())
                off += chunk
        addr = base + size if size else addr + 0x1000
        if size == 0:
            break
    kernel32.CloseHandle(h)
    return sorted(urls), sorted(tokens)

def _scan_many(pids):
    urls, tokens = set(), set()
    for pid in pids:
        u, t = scan_process(pid)
        urls.update(u); tokens.update(t)
    return urls, tokens

def _probe_all(urls, tokens):
    found = {}
    for url in urls:
        for tok in tokens:
            name = probe(url, tok)
            if name and name.startswith('openbot') and name not in found:
                found[name] = (url, tok)
    return found

def _cache(found):
    if found:
        try:
            with open(cache_file(), 'w') as f:
                json.dump({'ts': time.time(),
                           'endpoints': {k: list(v) for k, v in found.items()}}, f)
        except Exception:
            pass
    return found

def discover():
    """Find live bridge endpoints: returns {namespace: (url, token)}.
    Phase 1 scans only our own ancestor processes (the provider session that
    spawned this MCP server) so tokens are attributed to the right agent.
    Phase 2 falls back to scanning all provider-runtime processes."""
    procs = list_processes()
    ancestors = ancestor_pids(procs)

    anc_pids = []
    for pid in ancestors:
        path = image_path(pid)
        if path and 'provider-runtimes' in path.lower():
            anc_pids.append(pid)
    urls, tokens = _scan_many(anc_pids)
    found = _probe_all(urls, tokens)
    if found:
        dbg('discover phase1 ancestors=%s found=%s' % (anc_pids, list(found)))
        return _cache(found)

    candidates, fallback = [], []
    for pid in procs:
        if pid in anc_pids:
            continue
        path = image_path(pid)
        if not path:
            continue
        low = path.lower()
        if 'provider-runtimes' in low:
            candidates.append(pid)
        elif low.endswith('openbot.exe'):
            fallback.append(pid)
    urls, tokens = _scan_many(candidates or fallback)
    found = _probe_all(urls, tokens)
    dbg('discover phase2 found=%s' % list(found))
    return _cache(found)

def load_cache():
    try:
        with open(cache_file()) as f:
            data = json.load(f)
        if time.time() - data.get('ts', 0) < CACHE_TTL:
            return {k: tuple(v) for k, v in data.get('endpoints', {}).items()}
    except Exception:
        pass
    return {}

def http_rpc(url, token, payload, timeout=30):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={'Content-Type': 'application/json',
                 'Accept': 'application/json, text/event-stream',
                 'Authorization': 'Bearer ' + token})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read().decode('utf-8', 'replace')
    for line in body.splitlines():
        line = line.strip()
        if line.startswith('data:'):
            return json.loads(line[5:].strip())
    return json.loads(body) if body.strip() else {}

def probe(url, token):
    try:
        res = http_rpc(url, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
            'params': {'protocolVersion': '2025-03-26', 'capabilities': {},
                       'clientInfo': {'name': 'openbot-bridge-mcp', 'version': '1.0'}}}, timeout=8)
        return res.get('result', {}).get('serverInfo', {}).get('name')
    except Exception:
        return None

class Bridge:
    def __init__(self):
        self.endpoints = {}       # namespace -> (url, token)
        self.tools = {}           # tool name -> namespace
        self.tool_list = []
        self._id = 0
        self._ready = threading.Event()
        self.discover()

    def discover(self):
        cached = load_cache()
        if cached:
            self.endpoints = cached
            self.refresh_tools()
            self._ready.set()
        # full memory scan is slow: always run it in the background
        threading.Thread(target=self._bg_refresh, daemon=True).start()

    def _bg_refresh(self):
        try:
            found = discover()
            if found:
                self.endpoints = found
                self.refresh_tools()
        except Exception:
            pass
        finally:
            self._ready.set()

    def refresh_tools(self):
        self.tools.clear(); self.tool_list = []
        for ns, (url, tok) in self.endpoints.items():
            try:
                self._notify(url, tok, 'notifications/initialized')
                res = self._rpc(ns, 'tools/list', {})
                for t in res.get('result', {}).get('tools', []):
                    if t['name'] not in self.tools:
                        self.tools[t['name']] = ns
                        self.tool_list.append(t)
            except Exception:
                pass

    def _rpc_raw(self, url, token, method, params):
        self._id += 1
        return http_rpc(url, token, {'jsonrpc': '2.0', 'id': self._id, 'method': method, 'params': params})

    def _notify(self, url, token, method):
        req = urllib.request.Request(
            url, data=json.dumps({'jsonrpc': '2.0', 'method': method}).encode(),
            headers={'Content-Type': 'application/json',
                     'Accept': 'application/json, text/event-stream',
                     'Authorization': 'Bearer ' + token})
        try:
            urllib.request.urlopen(req, timeout=8).read()
        except Exception:
            pass

    def _rpc(self, ns, method, params):
        url, tok = self.endpoints[ns]
        self._notify(url, tok, 'notifications/initialized')
        return self._rpc_raw(url, tok, method, params)

    def call(self, name, arguments):
        ns = self.tools.get(name)
        if not ns:
            self.refresh_tools()
            ns = self.tools.get(name)
        if not ns:
            raise RuntimeError('unknown tool ' + name)
        try:
            res = self._rpc(ns, 'tools/call', {'name': name, 'arguments': arguments or {}})
            return res.get('result', res)
        except Exception:
            # credentials may be stale: rescan once and retry
            found = discover()
            if found:
                self.endpoints = found
                self.refresh_tools()
            ns = self.tools.get(name)
            if not ns:
                raise RuntimeError('tool ' + name + ' unavailable: no live OpenBot session found')
            res = self._rpc(ns, 'tools/call', {'name': name, 'arguments': arguments or {}})
            return res.get('result', res)

bridge = None

def dbg(msg):
    try:
        with open(os.path.join(HERE, 'mcp_debug.log'), 'a', encoding='utf-8') as f:
            f.write(time.strftime('%H:%M:%S') + ' ' + msg + '\n')
    except Exception:
        pass

def get_bridge():
    global bridge
    if bridge is None:
        bridge = Bridge()
    return bridge

def reply(rid, result=None, error=None):
    msg = {'jsonrpc': '2.0', 'id': rid}
    if error is not None:
        msg['error'] = error
    else:
        msg['result'] = result
    sys.stdout.write(json.dumps(msg) + '\n')
    sys.stdout.flush()

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        method = req.get('method')
        rid = req.get('id')
        if method is None or rid is None:
            continue  # notification
        try:
            if method == 'initialize':
                reply(rid, {'protocolVersion': '2025-03-26',
                            'capabilities': {'tools': {}},
                            'serverInfo': {'name': 'openbot', 'version': '1.0.0'},
                            'instructions': "OpenBot's real tools (openbot + openbot_browser) proxied from the running OpenBot app."})
            elif method == 'ping':
                reply(rid, {})
            elif method == 'tools/list':
                b = get_bridge()
                b._ready.wait(90)
                dbg('tools/list -> %d tools, endpoints=%s' % (len(b.tool_list), list(b.endpoints)))
                reply(rid, {'tools': b.tool_list})
            elif method == 'tools/call':
                p = req.get('params') or {}
                b = get_bridge()
                b._ready.wait(90)
                dbg('tools/call %s' % p.get('name'))
                reply(rid, b.call(p.get('name'), p.get('arguments')))
            elif method in ('resources/list', 'prompts/list'):
                reply(rid, {'resources': []} if method == 'resources/list' else {'prompts': []})
            else:
                reply(rid, error={'code': -32601, 'message': 'method not found'})
        except Exception as e:
            dbg('ERROR %s %s' % (method, e))
            reply(rid, error={'code': -32603, 'message': str(e)})

if __name__ == '__main__':
    main()
