#!/usr/bin/env python3
"""Waybridge: a small terminal front end for Xray."""
import argparse
import base64
import gzip
import hashlib
import concurrent.futures
from contextlib import ExitStack
import http.client
import io
import json
import os
import platform
import re
import shutil
import signal
import socket
import ssl
import time
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

# sudo normally changes HOME; keep using the invoking user's subscriptions.
OWNER_UID = None
OWNER_GID = None
USER_HOME = Path.home()
if os.name == 'posix' and os.geteuid() == 0 and os.environ.get('SUDO_UID'):
    import pwd
    OWNER_UID = int(os.environ['SUDO_UID'])
    OWNER_GID = int(os.environ['SUDO_GID'])
    USER_HOME = Path(pwd.getpwuid(OWNER_UID).pw_dir)
DATA = Path(os.environ.get('WAYBRIDGE_HOME', Path(__file__).resolve().parent))
LEGACY_DATA = None
if 'WAYBRIDGE_HOME' not in os.environ:
    LEGACY_DATA = Path(os.environ.get('XDG_DATA_HOME', USER_HOME/'.local/share'))/'waybridge'

def restore_owner(path):
    if OWNER_UID is not None:
        os.chown(path, OWNER_UID, OWNER_GID)

STATE = DATA/'state.json'
LIMIT = 4 * 1024 * 1024

def save(state):
    if not DATA.exists():
        DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
        restore_owner(DATA)
    fd, name = tempfile.mkstemp(dir=DATA, prefix='.state-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(state, f, indent=2, ensure_ascii=False)
        restore_owner(name)
        os.replace(name, STATE)
    finally:
        if os.path.exists(name): os.unlink(name)

def load():
    state = {'sources': [], 'nodes': [], 'selected': 0, 'listen': '0.0.0.0',
             'socks': 10808, 'http': 10809, 'ping_limit': 500, 'check_interval': 60,
             'auto_switch': False, 'start_tun': False}
    path = STATE
    if not path.exists() and LEGACY_DATA:
        path = LEGACY_DATA/'state.json'
    if path.exists():
        state.update(json.loads(path.read_text(encoding='utf-8')))
    state.setdefault('start_connect', not state['start_tun'])
    return state

def download(url):
    url = urllib.parse.quote(url, safe=":/?#[]@!$&'()*+,;=%")
    req = urllib.request.Request(url, headers={'User-Agent': 'Waybridge/1.0', 'Accept-Encoding': 'gzip'})
    # Windows system proxy settings may point to a stopped local proxy.
    # Prefer a direct connection, then try the configured proxy if needed.
    try:
        resp = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30)
    except urllib.error.HTTPError:
        raise
    except (urllib.error.URLError, TimeoutError):
        resp = urllib.request.urlopen(req, timeout=30)
    with resp:
        body = resp.read(LIMIT+1)
        if len(body)>LIMIT: raise ValueError('Subscription is too large')
        if resp.headers.get('Content-Encoding', '').lower() == 'gzip' or body.startswith(b'\x1f\x8b'):
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as gz: body = gz.read(LIMIT+1)
        if len(body)>LIMIT: raise ValueError('Subscription is too large')
        return body

def decode_subscription(body):
    text = body.decode('utf-8-sig').strip()
    if not text.startswith('vless://'):
        text = base64.urlsafe_b64decode(''.join(text.split()) + '=' * (-len(''.join(text.split())) % 4)).decode('utf-8-sig')
    links = [line.strip() for line in text.splitlines() if line.strip()]
    if not links: raise ValueError('Subscription contains no links')
    return links

def parse(link):
    u = urllib.parse.urlsplit(link)
    if u.scheme != 'vless' or not u.username or not u.hostname or not u.port: raise ValueError('Expected a VLESS link with UUID, host and port')
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    net = q.get('type', 'tcp').lower()
    net = {'tcp':'raw', 'splithttp':'xhttp', 'websocket':'ws'}.get(net, net)
    if net not in ('raw','xhttp','grpc','ws','httpupgrade'): raise ValueError('Unsupported transport: '+net)
    security = q.get('security','none')
    if security not in ('none','tls','reality'): raise ValueError('Unsupported security: '+security)
    known = {'type','security','sni','fp','pbk','sid','spx','pqv','path','host','mode','serviceName','authority','encryption','flow','alpn','allowInsecure','headerType','extra','mux','muxConcurrency','concurrency','support-x25519mlkem768','x_padding_bytes'}
    unknown = [x for x in q if x not in known and not x.startswith('x-durev-')]
    if unknown: raise ValueError('Unsupported link parameters: '+', '.join(unknown))
    if 'support-x25519mlkem768' in q and (security != 'reality' or q['support-x25519mlkem768'].lower() != 'true'):
        raise ValueError('Unsupported REALITY X25519MLKEM768 hint')
    if 'x_padding_bytes' in q and net != 'xhttp': raise ValueError('XHTTP padding requires XHTTP transport')
    user = {'id': urllib.parse.unquote(u.username), 'encryption': q.get('encryption','none')}
    if q.get('flow'): user['flow'] = q['flow']
    stream = {'network': net, 'security': security}
    if security == 'reality':
        if not q.get('pbk'): raise ValueError('REALITY public key is missing')
        stream['realitySettings'] = {'serverName': q.get('sni',u.hostname), 'fingerprint': q.get('fp','chrome'), 'publicKey': q['pbk'], 'shortId': q.get('sid',''), 'spiderX': q.get('spx','/')}
        if q.get('pqv'): stream['realitySettings']['mldsa65Verify'] = q['pqv']
    if security == 'tls':
        tls = {'serverName':q.get('sni',u.hostname), 'fingerprint':q.get('fp','chrome')}
        if q.get('alpn'): tls['alpn']=q['alpn'].split(',')
        if q.get('allowInsecure') in ('1','true'): tls['allowInsecure']=True
        stream['tlsSettings']=tls
    if net == 'xhttp':
        settings = {'path':q.get('path','/'), 'mode':q.get('mode','auto')}
        if q.get('host'): settings['host']=q['host']
        extra = json.loads(q['extra']) if q.get('extra') else {}
        if not isinstance(extra,dict): raise ValueError('XHTTP extra must be a JSON object')
        if q.get('x_padding_bytes'):
            if 'xPaddingBytes' in extra and str(extra['xPaddingBytes']) != q['x_padding_bytes']: raise ValueError('Conflicting XHTTP padding settings')
            extra['xPaddingBytes'] = q['x_padding_bytes']
        if extra: settings['extra'] = extra
        stream['xhttpSettings']=settings
    elif net == 'grpc':
        stream['grpcSettings']={'serviceName':q.get('serviceName',q.get('path','')), 'multiMode':q.get('mode') == 'multi'}
        if q.get('authority'): stream['grpcSettings']['authority']=q['authority']
    elif net in ('ws','httpupgrade'):
        settings={'path':q.get('path','/')}
        if q.get('host'): settings['host']=q['host']
        stream[('wsSettings' if net == 'ws' else 'httpupgradeSettings')]=settings
    elif q.get('headerType','none') != 'none': raise ValueError('RAW header type not supported: '+q['headerType'])
    outbound={'protocol':'vless','settings':{'vnext':[{'address':u.hostname,'port':u.port,'users':[user]}]},'streamSettings':stream}
    if q.get('mux','').lower() in ('true','1'):
        outbound['mux']={'enabled':True,'concurrency':int(q.get('muxConcurrency',q.get('concurrency','8')))}
    return outbound

def refresh(state):
    if not state['sources']: raise ValueError('Add a subscription first')
    nodes=[]
    old_nodes={(n.get('source'), n['link']):n for n in state['nodes']}
    for source_index, source in enumerate(state['sources']):
        links = [source] if source.startswith('vless://') else decode_subscription(download(source))
        for link in links:
            try:
                outbound=parse(link)
                u=urllib.parse.urlsplit(link)
                node={'name':urllib.parse.unquote(u.fragment) or u.hostname, 'link':link, 'transport':outbound['streamSettings']['network'], 'security':outbound['streamSettings']['security'], 'source':source}
                previous=old_nodes.get((source,link), old_nodes.get((None,link), {}))
                if 'ping' in previous: node['ping']=previous['ping']
                nodes.append(node)
            except Exception as e:
                print('Skipped entry:', str(e), file=sys.stderr)
    if not nodes: raise ValueError('No supported VLESS entries found; previous list kept')
    old = state['nodes'][state['selected']] if state['nodes'] and state['selected'] < len(state['nodes']) else None
    selected=find_node(nodes,old,0)
    save(dict(state,nodes=nodes,selected=selected))
    state.update(nodes=nodes,selected=selected)
    print('Loaded',len(nodes),'servers.')

def find_node(nodes,old,default):
    if not old: return default
    matches=[i for i,n in enumerate(nodes) if n['link']==old['link']]
    return next((i for i in matches if nodes[i].get('source')==old.get('source')),
                matches[0] if matches else default)

def xray(update=False):
    if not update and os.environ.get('XRAY_BIN'): return os.environ['XRAY_BIN']
    system=platform.system()
    exe='xray.exe' if system == 'Windows' else 'xray'
    dest=DATA/'bin'/exe
    if not update:
        if dest.exists(): return str(dest)
        if LEGACY_DATA and (LEGACY_DATA/'bin'/exe).exists():
            return str(LEGACY_DATA/'bin'/exe)
        found=shutil.which('xray')
        if found: return found
    arch={'x86_64':'64','amd64':'64','aarch64':'arm64-v8a','arm64':'arm64-v8a','armv7l':'arm32-v7a'}.get(platform.machine().lower())
    platforms={'Linux':'linux','Windows':'windows','Darwin':'macos'}
    if system not in platforms or not arch or (system in ('Windows','Darwin') and arch == 'arm32-v7a'): raise ValueError('Install Xray manually and set XRAY_BIN for this platform')
    print('Downloading the official Xray release...')
    api='https://api.github.com/repos/XTLS/Xray-core/releases/latest'
    with urllib.request.urlopen(urllib.request.Request(api,headers={'User-Agent':'Waybridge/1.0'}),timeout=30) as r: release=json.load(r)
    name='Xray-'+platforms[system]+'-'+arch+'.zip'
    assets={a['name']:a['browser_download_url'] for a in release['assets']}
    if name not in assets or name+'.dgst' not in assets: raise ValueError('Official release archive or digest unavailable')
    def fetch(url):
        with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'Waybridge/1.0'}),timeout=90) as r: return r.read(100*1024*1024)
    archive=fetch(assets[name]); digest=fetch(assets[name+'.dgst']).decode()
    expected=re.search(r'SHA2?-?256(?:\([^\n]*\))?\s*=\s*([a-fA-F0-9]{64})',digest,re.I)
    if not expected or hashlib.sha256(archive).hexdigest().lower()!=expected.group(1).lower(): raise ValueError('Xray archive SHA256 verification failed')
    dest.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
    restore_owner(dest.parent)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        if exe not in z.namelist(): raise ValueError('Xray executable is missing from the archive')
        for item in ('geoip.dat','geosite.dat',exe):
            if item in z.namelist():
                fd,temporary=tempfile.mkstemp(dir=dest.parent,prefix='.download-')
                try:
                    with os.fdopen(fd,'wb') as f: f.write(z.read(item))
                    if item==exe and system != 'Windows': os.chmod(temporary,0o700)
                    restore_owner(temporary)
                    os.replace(temporary,dest.parent/item)
                finally:
                    if os.path.exists(temporary): os.unlink(temporary)
    if system != 'Windows': dest.chmod(0o700)
    return str(dest)

def config(state, tun=False):
    if not state['nodes']: raise ValueError('No servers yet: add and refresh a subscription')
    if state['socks']==state['http'] or not all(1<=int(state[k])<=65535 for k in ('socks','http')): raise ValueError('Choose two different ports between 1 and 65535')
    proxy=parse(state['nodes'][state['selected']]['link'])
    proxy['tag']='proxy'
    local_ips=['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8',
               '169.254.0.0/16','100.64.0.0/10','::1/128','fc00::/7','fe80::/10']
    cfg = {'log':{'loglevel':'warning'},
            'inbounds':[{'listen':state['listen'],'port':int(state['socks']),'protocol':'socks','settings':{'auth':'noauth','udp':True}}, {'listen':state['listen'],'port':int(state['http']),'protocol':'http'}],
            'outbounds':[proxy,{'tag':'direct','protocol':'freedom'}],
            'routing':{'domainStrategy':'IPIfNonMatch','rules':[
                {'type':'field','domain':['full:localhost','domain:local'], 'outboundTag':'direct'},
                {'type':'field','ip':local_ips,'outboundTag':'direct'}]}}
    if tun:
        system=platform.system()
        if system not in ('Linux','Windows','Darwin'): raise ValueError('TUN is not supported on this platform')
        settings={'gateway':['10.245.0.1/30','fd42:4d42:1::1/126'], 'autoSystemRoutingTable':['0.0.0.0/1','128.0.0.0/1','::/1','8000::/1'], 'autoOutboundsInterface':'auto'}
        if system=='Linux': settings['name']='waybridge0'
        elif system=='Windows': settings['name']='Waybridge'
        cfg['inbounds'].append({'protocol':'tun','tag':'tun','settings':settings})
    return cfg

# Latency is elapsed time until an HTTPS response through the actual proxy.
PROBE_URL = 'https://www.cloudflare.com/cdn-cgi/trace'
PROBE_TIMEOUT = 8
SCAN_INTERVAL = 600

def probe_http(host, port, scan, timeout=PROBE_TIMEOUT):
    url=urllib.parse.urlsplit(PROBE_URL)
    context=ssl.create_default_context()
    conn=http.client.HTTPConnection(host, port, timeout=timeout)
    conn.set_tunnel(url.hostname, url.port or 443)
    with scan.lock:
        if scan.cancelled: return -1
        scan.connections.add(conn)
    started=time.monotonic()
    try:
        conn.connect()
        # Publish the TLS socket before the handshake so Esc can interrupt it.
        with scan.lock:
            if scan.cancelled: return -1
            conn.sock=context.wrap_socket(conn.sock,server_hostname=url.hostname,do_handshake_on_connect=False)
        conn.sock.do_handshake()
        conn.request('GET', url.path or '/', headers={'Host':url.netloc, 'Connection':'close'})
        response=conn.getresponse()
        if not 200 <= response.status < 400: return -1
        return max(1, round((time.monotonic()-started)*1000))
    except (OSError, http.client.HTTPException, ValueError): return -1
    finally:
        with scan.lock: scan.connections.remove(conn)
        conn.close()

def write_config(cfg):
    import copy
    cfg = copy.deepcopy(cfg)
    for outbound in cfg['outbounds']:
        if outbound.get('protocol') == 'vless':
            settings = outbound['settings']
            if 'vnext' in settings:
                server = settings['vnext'][0]
                outbound['settings'] = {
                    'address': server['address'],
                    'port': server['port'],
                    **server['users'][0]
                }
    DATA.mkdir(parents=True,mode=0o700,exist_ok=True)
    fd,path=tempfile.mkstemp(dir=DATA,prefix='.xray-',suffix='.json')
    with os.fdopen(fd,'w') as f: json.dump(cfg,f)
    return path

def require_free_proxy_ports(state):
    host=state['listen'].strip('[]')
    for key in ('socks','http'):
        addresses=socket.getaddrinfo(host,int(state[key]),type=socket.SOCK_STREAM)
        family,socktype,proto,_,address=addresses[0]
        try:
            with socket.socket(family,socktype,proto) as probe:
                # Match Xray's Unix listeners so closed sessions in TIME_WAIT
                # don't block a switch. Windows allows sharing live ports with this flag.
                if os.name=='posix':
                    probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                probe.bind(address)
        except OSError as e:
            setting=2 if key=='socks' else 3
            raise ValueError('%s %s unavailable · S → %d to change port' % (key.upper(),state[key],setting)) from e

def require_tun_xray(binary):
    result=subprocess.run([binary,'version'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    match=re.search(r'Xray (\d+)\.(\d+)\.(\d+)',result.stdout)
    if result.returncode or not match or tuple(map(int,match.groups())) < (26,11,9):
        raise ValueError('TUN requires Xray 26.11.9 or newer; run update-xray and restart Waybridge')

def require_tun_privileges():
    if platform.system() == 'Windows':
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise ValueError('TUN needs administrator privileges. Start start.bat as administrator.')
    elif os.geteuid() != 0:
        raise ValueError('TUN needs administrator privileges. Run: sudo ./start.sh tun')

def ensure_wintun(binary):
    if platform.system() != 'Windows': return
    target=Path(binary).resolve().parent/'wintun.dll'
    if target.exists(): return
    arch={'amd64':'amd64','x86_64':'amd64','arm64':'arm64','aarch64':'arm64'}.get(platform.machine().lower())
    if not arch: raise ValueError('Install the correct wintun.dll next to Xray for this architecture')
    print('Downloading the official Wintun driver...',flush=True)
    request=urllib.request.Request('https://www.wintun.net/builds/wintun-0.14.1.zip',headers={'User-Agent':'Waybridge/1.0'})
    with urllib.request.urlopen(request,timeout=60) as response: archive=response.read(10*1024*1024)
    if hashlib.sha256(archive).hexdigest() != '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51':
        raise ValueError('Wintun archive SHA256 verification failed')
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        dll=z.read('wintun/bin/'+arch+'/wintun.dll')
    fd,tmp=tempfile.mkstemp(dir=target.parent,prefix='.wintun-')
    try:
        with os.fdopen(fd,'wb') as f: f.write(dll)
        os.replace(tmp,target)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def compatible_xray(binary, cfg, path, announce=False):
    # Recent Xray releases reject unencrypted VLESS to public servers.
    # Keep an existing legacy profile usable when an older system core accepts it.
    outbound=cfg['outbounds'][0]
    user=outbound['settings']['vnext'][0]['users'][0]
    if outbound['streamSettings']['security'] != 'none' or user.get('encryption','none') != 'none': return binary
    tun=any(inbound.get('protocol') == 'tun' for inbound in cfg.get('inbounds',[]))
    fallback=shutil.which('xray')
    if not tun and (os.environ.get('XRAY_BIN') or not fallback or os.path.realpath(fallback)==os.path.realpath(binary)): return binary
    result=subprocess.run([binary,'run','-test','-c',path],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if result.returncode == 0: return binary
    if b'vless without TLS or other encryption is prohibited' not in result.stdout: return binary
    if tun:
        raise ValueError('This unencrypted server is not supported in TUN mode; select a TLS or REALITY server')
    previous=subprocess.run([fallback,'run','-test','-c',path],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if previous.returncode: return binary
    if announce: print('This unencrypted server requires the older system Xray; using it for this connection.',flush=True)
    return fallback

class MacScopedRoutes:
    """Keep Xray's upstream reachable through the physical macOS interface."""
    def __init__(self):
        self.added=[]

    def prepare(self, cfg):
        result=subprocess.run(['netstat','-rn','-f','inet'],capture_output=True,text=True,check=True)
        rows=[line.split() for line in result.stdout.splitlines() if line.split()]
        header=next((row for row in rows if row[0]=='Destination' and 'Netif' in row),None)
        if not header: raise ValueError('Cannot find macOS routing table columns')
        index=header.index('Netif')
        route=next((row for row in rows if row[0]=='default' and len(row)>index and not row[index].startswith('utun')),None)
        if not route: raise ValueError('Cannot find a physical IPv4 default route on macOS')
        gateway,interface=route[1],route[index]
        outbound=cfg['outbounds'][0]
        server=outbound['settings']['vnext'][0]
        host,port=server['address'],server['port']
        try:
            entries=socket.getaddrinfo(host,port,socket.AF_INET,socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ValueError('Cannot resolve the proxy server to an IPv4 address for macOS TUN') from e
        addresses=list(dict.fromkeys(entry[4][0] for entry in entries))
        if not addresses: raise ValueError('macOS TUN needs an IPv4 address for the proxy server')
        try:
            for address in addresses:
                existing=subprocess.run(['route','-n','get','-ifscope',interface,address],capture_output=True,text=True)
                match=re.search(r'^\s*interface:\s*(\S+)',existing.stdout,re.M)
                destination=re.search(r'^\s*destination:\s*(\S+)',existing.stdout,re.M)
                scoped='IFSCOPE' in existing.stdout
                # An unscoped default route works before TUN starts, but is shadowed
                # by the tunnel's /1 routes. Only reuse a scoped host route.
                if scoped and destination and destination.group(1)==address:
                    if match and match.group(1)==interface: continue
                    raise ValueError('A scoped route already exists on another interface')
                args=['route','-n','add','-ifscope',interface,'-host',address,gateway]
                added=subprocess.run(args,capture_output=True,text=True)
                if added.returncode or 'add host ' not in added.stdout:
                    raise ValueError('Could not add a scoped macOS route: '+(added.stderr or added.stdout).strip())
                self.added.append((interface,address,gateway))
            # Pin DNS to the addresses with routes without changing TLS SNI or HTTP Host.
            if not re.fullmatch(r'\d+\.\d+\.\d+\.\d+',host):
                cfg.setdefault('dns',{}).setdefault('hosts',{})[host]=addresses
                outbound['streamSettings'].setdefault('sockopt',{})['domainStrategy']='ForceIPv4'
            print('macOS: routed the proxy server through '+interface,flush=True)
        except Exception:
            self.close()
            raise

    def close(self):
        while self.added:
            interface,address,gateway=self.added.pop()
            result=subprocess.run(['route','-n','delete','-ifscope',interface,'-host',address,gateway],capture_output=True,text=True)
            if result.returncode or 'delete host ' not in result.stdout:
                print('Could not remove macOS scoped route for %s: %s' % (address,(result.stderr or result.stdout).strip()),file=sys.stderr,flush=True)

def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try: process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill(); process.wait()

def wait_for_listener(process,host,port):
    deadline=time.monotonic()+3
    while time.monotonic()<deadline:
        if process.poll() is not None: raise ValueError('Xray exited during startup. Check the server and ports.')
        try:
            with socket.create_connection((host,port),timeout=.2): return
        except OSError: time.sleep(.05)
    raise ValueError('Xray did not open the HTTP listener')

def probe_node(node, binary, scan):
    # Xray binds a loopback-only temporary HTTP listener for each test.
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    cfg={'log':{'loglevel':'none'}, 'inbounds':[{'listen':'127.0.0.1','port':port,'protocol':'http'}], 'outbounds':[parse(node['link'])]}
    with ExitStack() as cleanup:
        process=launch_xray(cfg,binary,cleanup,quiet=True)
        wait_for_listener(process,'127.0.0.1',port)
        return probe_http('127.0.0.1',port,scan)

class Scan:
    """Only the dashboard thread publishes results, including partial scans."""
    def __init__(self,state,binary,listener=None,active_only=False):
        self.pool=concurrent.futures.ThreadPoolExecutor(max_workers=6)
        self.jobs={}
        self.results=[]
        self.lock=threading.Lock()
        self.connections=set()
        self.cancelled=False
        self.active_only=active_only
        for i,node in enumerate(state['nodes']):
            if listener and i==state['selected']:
                future=self.pool.submit(probe_http,listener_host(listener),int(listener['http']),self)
            elif active_only:
                continue
            else:
                future=self.pool.submit(probe_node,node,binary,self)
            self.jobs[future]=i

    def progress(self):
        return len(self.results),len(self.results)+len(self.jobs)

    def collect(self,state):
        previous=len(self.results)
        for future in list(self.jobs):
            if not future.done(): continue
            i=self.jobs.pop(future)
            try: ping=future.result()
            except Exception: ping=-1
            state['nodes'][i]['ping']=ping
            self.results.append((i,ping))
        return len(self.results)!=previous

    def finish(self,state):
        if self.jobs:
            concurrent.futures.wait(self.jobs)
            self.collect(state)
        if not self.active_only:
            state['last_scan']=time.time()
            save(state)

    def close(self):
        for job in self.jobs: job.cancel()
        # Interrupt only the scan's HTTP requests. Each probe owns its own cleanup.
        with self.lock:
            self.cancelled=True
            for conn in self.connections:
                sock=conn.sock
                if sock is not None:
                    try: sock.shutdown(socket.SHUT_RDWR)
                    except OSError: pass
        self.pool.shutdown(wait=False)

def ping_all(state):
    if not state['nodes']: raise ValueError('No servers to check')
    scan=Scan(state,xray())
    try:
        for done,_ in enumerate(concurrent.futures.as_completed(scan.jobs),1):
            print('\rChecked %d/%d' % (done,len(scan.jobs)),end='',flush=True)
        print()
        scan.finish(state)
    finally:
        scan.close()

def best_alternative(state, current_ping):
    candidates=[(n.get('ping',-1),i) for i,n in enumerate(state['nodes']) if i != state['selected'] and n.get('ping',-1)>0]
    if not candidates: return None
    ping,i=min(candidates)
    if current_ping > 0 and ping >= current_ping: return None
    return i

def listener_host(state):
    host=state['listen']
    return {'0.0.0.0':'127.0.0.1','::':'::1','[::]':'::1'}.get(host,host)

class ProxyMonitor:
    """Use the same check schedule for interactive and headless connections."""
    def __init__(self,state,binary):
        self.state=state
        self.binary=binary
        self.listener={key:state[key] for key in ('listen','socks','http')}
        self.reset()

    def reset(self):
        now=time.monotonic()
        self.full=now+SCAN_INTERVAL
        self.check=now+self.state['check_interval']

    def delay(self):
        deadline=min(self.check,self.full) if self.state['auto_switch'] else self.full
        return max(0,deadline-time.monotonic())

    def start(self,manual=False):
        early=not manual and self.state['auto_switch'] and self.check<self.full and time.monotonic()<self.full
        return Scan(self.state,self.binary,self.listener,active_only=early)

    def finish(self,scan):
        state=self.state
        try: scan.finish(state)
        finally:
            if scan.active_only: self.check=time.monotonic()+state['check_interval']
            else: self.reset()
        ping=state['nodes'][state['selected']]['ping']
        if state['auto_switch'] and (ping<0 or ping>=state['ping_limit']):
            if scan.active_only: self.full=time.monotonic()
            else: return best_alternative(state,ping)

def monitor_proxy(state, binary, process):
    monitor=ProxyMonitor(state,binary)
    while True:
        timeout=monitor.delay()
        if timeout>0:
            try: return process.wait(timeout=timeout)
            except subprocess.TimeoutExpired: pass
        scan=monitor.start()
        try:
            candidate=monitor.finish(scan)
        except Exception as e:
            print('Could not check servers: %s' % e,flush=True)
            continue
        finally:
            scan.close()
        if scan.active_only: continue
        if sys.stdout.isatty(): show(state)
        current=state['nodes'][state['selected']]
        print('Proxy: %s  %s' % (current['name'],latency_label(current['ping'])),flush=True)
        if candidate is not None:
            state['selected']=candidate
            save(state)
            return None

def launch_xray(cfg,binary,cleanup,quiet=False):
    path=write_config(cfg)
    cleanup.callback(os.unlink,path)
    selected_binary=compatible_xray(binary,cfg,path,announce=not quiet)
    output=subprocess.DEVNULL if quiet else None
    flags=subprocess.CREATE_NO_WINDOW if quiet and os.name=='nt' else 0
    process=subprocess.Popen([selected_binary,'run','-c',path],stdout=output,stderr=output,creationflags=flags)
    cleanup.callback(stop_process,process)
    return process

def run(state, test=False, tun=False, interactive=False):
    cfg=config(state,tun=tun); binary=xray()
    if tun:
        require_tun_xray(binary)
        if not test:
            require_tun_privileges()
            require_free_proxy_ports(state)
            ensure_wintun(binary)
    if test:
        path=write_config(cfg)
        try:
            selected_binary=compatible_xray(binary,cfg,path,announce=True)
            result=subprocess.run([selected_binary,'run','-test','-c',path])
            if result.returncode: raise ValueError('Xray exited with status '+str(result.returncode))
        finally: os.unlink(path)
        return
    while True:
        with ExitStack() as cleanup:
            if tun and platform.system()=='Darwin':
                mac_routes=MacScopedRoutes()
                cleanup.callback(mac_routes.close)
                mac_routes.prepare(cfg)
            process=launch_xray(cfg,binary,cleanup,quiet=interactive)
            if interactive:
                import terminal_ui
                wait_for_listener(process,listener_host(state),int(state['http']))
                return Dashboard(state,tunnel=process).run(terminal_ui)
            if sys.stdout.isatty(): show(state)
            print('Connecting: '+state['nodes'][state['selected']]['name'],flush=True)
            if tun: print('Starting system-wide TUN; local network routes remain direct.',flush=True)
            else:
                switching='on (experimental)' if state['auto_switch'] else 'off'
                print('Scan every %d min  |  Auto-switch: %s' % (SCAN_INTERVAL//60,switching))
            show_listeners(state)
            print('Ctrl+C to stop',flush=True)
            # Standalone probes would traverse TUN. Never pause it for a scan.
            code=process.wait() if tun else monitor_proxy(state,binary,process)
            if code is not None:
                raise ValueError('Xray exited with status %s; check listener ports and Xray output' % code)
        print('Switching servers (experimental). Active connections will be interrupted.',flush=True)
        cfg=config(state)

def category(state,node):
    source=node.get('source')
    if source is None and len(state['sources'])==1: source=state['sources'][0]
    if source in state['sources']:
        index=state['sources'].index(source)
        label=state.get('source_names',{}).get(source)
        return index, label or ('Link %d' % (index+1) if source.startswith('vless://') else 'Subscription %d (%s)' % (index+1,urllib.parse.urlsplit(source).hostname))
    return len(state['sources']), 'Other'

def latency_label(ping):
    if ping is None: return 'untested'
    return 'failed' if ping < 0 else '%d ms' % ping

def show_listeners(state):
    print('%s  |  SOCKS5 %s  HTTP %s' % (state['listen'],state['socks'],state['http']))

def server_order(state):
    # Sort the view only. Menu numbers always refer to the saved list.
    def order(i):
        ping=state['nodes'][i].get('ping')
        return -ping if ping is not None and ping >= 0 else float('-inf')

    return sorted(range(len(state['nodes'])),key=order)

def show(state):
    if not state['nodes']:
        print('No servers yet. Choose 4 in the menu to add a link.')
        return
    print('\nServers  (* selected, fastest last)')
    width=shutil.get_terminal_size().columns if sys.stdout.isatty() else None
    for i in server_order(state):
        node=state['nodes'][i]
        marker='*' if i==state['selected'] else ' '
        row='%s %3d. %8s  %s  %s' % (
            marker,i+1,latency_label(node.get('ping')),node['name'],category(state,node)[1])
        details='  [%s / %s]' % (node['transport'],node['security'])
        print(row+details if width is None or (width>=60 and len(row+details)<=width) else row)

def settings_menu(state):
    while True:
        print('\nSETTINGS')
        print('1. Listen address:       %s' % state['listen'])
        print('2. SOCKS5 port:          %s' % state['socks'])
        print('3. HTTP port:            %s' % state['http'])
        print('4. Switch threshold:     %s ms' % state['ping_limit'])
        print('5. Switch checks:        %s seconds' % state['check_interval'])
        print('6. Auto-switch:          %s (experimental)' % ('on' if state['auto_switch'] else 'off'))
        print('7. Proxy on startup:     %s' % ('on' if state['start_connect'] else 'off'))
        print('8. TUN on startup:       %s' % ('on' if state.get('start_tun',False) else 'off'))
        print('9. Background startup (OS)')
        print('0. Back')
        choice=input('> ').strip()
        if choice=='0': return
        if choice=='9':
            import autostart
            autostart.menu(DATA,Path(__file__).resolve())
            continue
        if choice in ('6','7','8'):
            key={'6':'auto_switch','7':'start_connect','8':'start_tun'}[choice]
            state[key]=not state.get(key,False)
            if state[key] and key in ('start_connect','start_tun'):
                state['start_tun' if key=='start_connect' else 'start_connect']=False
            save(state)
            continue
        keys={'1':'listen','2':'socks','3':'http','4':'ping_limit','5':'check_interval'}
        if choice not in keys: print('Choose a setting from the list.'); continue
        key=keys[choice]
        value=input('New value (Enter to cancel): ').strip()
        if not value: continue
        try:
            if key!='listen':
                value=int(value)
                if value < 1: raise ValueError('Value must be positive')
                if key in ('socks','http'):
                    if value>65535: raise ValueError('Port must be between 1 and 65535')
                    other='http' if key=='socks' else 'socks'
                    if value==state[other]: raise ValueError('SOCKS5 and HTTP ports must differ')
            state[key]=value; save(state)
        except ValueError as e: print('Error:',e,file=sys.stderr)

def connect_tun(state,interactive=False):
    if os.name == 'posix' and os.geteuid() != 0:
        print('TUN needs administrator privileges; sudo may ask for your password.',flush=True)
        args=['sudo','--','env']
        if 'WAYBRIDGE_HOME' in os.environ: args.append('WAYBRIDGE_HOME='+str(DATA.resolve()))
        elif 'XDG_DATA_HOME' in os.environ: args.append('XDG_DATA_HOME='+os.environ['XDG_DATA_HOME'])
        if os.environ.get('XRAY_BIN'): args.append('XRAY_BIN='+os.environ['XRAY_BIN'])
        args.extend([sys.executable,os.path.abspath(__file__),'tun'])
        if interactive: args.append('--interactive')
        result=subprocess.run(args)
        state.clear(); state.update(load())
        if result.returncode not in (0,-2,130): raise ValueError('TUN process exited with status '+str(result.returncode))
    else:
        run(state,tun=True,interactive=interactive)

def add_source(state):
    url=input('Subscription URL or VLESS link: ').strip()
    if not url: return
    if not (url.startswith('https://') or url.startswith('http://') or url.startswith('vless://')): raise ValueError('Expected an HTTP(S) subscription or VLESS link')
    label=input('Category name (Enter for automatic): ').strip()
    candidate=dict(state); candidate['sources']=state['sources']+[url]
    candidate['source_names']=dict(state.get('source_names',{}))
    if label: candidate['source_names'][url]=label
    refresh(candidate); state.clear(); state.update(candidate)

def remove_source(state):
    for i,s in enumerate(state['sources']): print('%d. %s' % (i+1,'VLESS link' if s.startswith('vless://') else urllib.parse.urlsplit(s).hostname))
    n=input('Remove subscription number (Enter to cancel): ').strip()
    if n:
        i=int(n)-1
        if not 0<=i<len(state['sources']): raise ValueError('Invalid subscription number')
        candidate=dict(state); candidate['sources']=state['sources'][:i]+state['sources'][i+1:]
        if candidate['sources']: refresh(candidate)
        else:
            candidate.update(nodes=[],selected=0)
            candidate.pop('last_scan',None)
            save(candidate)
        state.clear(); state.update(candidate)

def menu(state):
    while True:
        print('\nWAYBRIDGE  /  terminal proxy')
        if state['nodes']:
            current=state['nodes'][state['selected']]
            print('Selected: %s  |  Last check: %s' % (current['name'],latency_label(current.get('ping'))))
        else:
            print('No servers yet. Choose 4 to add a subscription or VLESS link.')
        show_listeners(state)
        print('\n1 Proxy           2 TUN        3 Servers')
        print('4 Add link        5 Refresh    6 Settings')
        print('7 Subscriptions   8 Ping all   0 Exit')
        try:
            choice=input('> ').strip()
            if choice=='0': return
            if choice=='1': run(state)
            elif choice=='2': connect_tun(state)
            elif choice=='3':
                show(state)
                if state['nodes']:
                    n=input('Server number (Enter to cancel): ').strip()
                    if n:
                        i=int(n)-1
                        if not 0<=i<len(state['nodes']): raise ValueError('Invalid server number')
                        state['selected']=i; save(state)
            elif choice=='4': add_source(state)
            elif choice=='5': refresh(state)
            elif choice=='6': settings_menu(state)
            elif choice=='8': ping_all(state); show(state)
            elif choice=='7': remove_source(state)
        except KeyboardInterrupt: print('\nStopped.')
        except EOFError: print(); return
        except Exception as e: print('Error:',e,file=sys.stderr)

class Dashboard:
    def __init__(self,state,tunnel=None,use_worker=False):
        self.use_worker=use_worker
        self.session=None
        self.state=state
        self.process=tunnel
        self.tun=tunnel is not None
        self.cleanup=ExitStack()
        self.monitor=None
        self.scan=None
        self.pending=[]
        self.notice=''
        self.cursor=state['selected']
        self.reorder()

    def serve(self,client):
        version=0
        sent=0
        while True:
            action,index=client.read(256)
            if action in ('stop','detach'):
                if action=='stop': self.disconnect()
                client.send('ok')
                return action=='detach'
            try:
                previous=self.scan
                if action=='connect':
                    if not isinstance(index,int) or not 0<=index<len(self.order):
                        raise ValueError('Unknown server')
                    self.connect(index)
                    version+=1
                elif action=='reload':
                    updated=load()
                    if updated['nodes']!=self.state['nodes']: self.cancel_scan()
                    self.state.clear()
                    self.state.update(updated)
                    self.reorder()
                    version+=1
                elif action=='scan':
                    self.rescan()
                elif action=='cancel':
                    self.stop_scan()
                    version+=1
                elif action!='status':
                    raise ValueError('Unknown request')
                before=self.scan
                self.tick()
                if before and before!=self.scan: version+=1
                if self.monitor is None: raise ValueError('No proxy is running')
                # On attach include all results so far, then send only new samples.
                if self.scan is not previous: sent=0
                results=self.scan.results if self.scan else []
                reply=dict(version=version,listener=self.monitor.listener,full=self.monitor.full,
                           updates=results[sent:],
                           progress=self.scan.progress() if self.scan else None)
                sent=len(results)
            except Exception as e:
                reply={'error':str(e),'running':self.active is not None}
            client.send(reply)
            if self.active is None: return False

    def sync(self,action='status',index=None):
        session=self.session
        try:
            changed=session.request(action,index)
        except (EOFError,OSError,ValueError) as error:
            if session.closed:
                self.session=self.monitor=self.scan=None
            raise ValueError(str(error) or 'Background connection lost') from error
        self.monitor=session
        self.scan=session if session.scanning else None
        if changed:
            focused=self.state['nodes'][self.cursor] if self.order else None
            self.state=load()
            self.cursor=find_node(self.state['nodes'],focused,self.state['selected'])
            self.reorder()
        if session.updates:
            for i,ping in session.updates: self.state['nodes'][i]['ping']=ping
            self.order=server_order(self.state)

    def attach(self,channel):
        import background
        self.session=background.Session(channel)
        self.sync()
        self.cursor=self.state['selected']

    def rescan(self):
        if self.session:
            self.sync('scan')
            return
        if self.scan and not self.scan.active_only: return
        self.cancel_scan()
        self.scan=self.monitor.start(manual=True) if self.monitor else Scan(self.state,xray())

    @property
    def active(self):
        return self.state['selected'] if self.session or self.process is not None else None

    def reorder(self):
        self.order=server_order(self.state)
        self.groups=[category(self.state,node)[1] for node in self.state['nodes']]

    def cancel_scan(self):
        if self.scan and not self.session:
            self.scan.close()
            # Running probes can finish after cancellation. Keep them out of TUN.
            self.pending=[f for f in self.pending+list(self.scan.jobs) if not f.done()]
            self.scan=None

    def stop_scan(self):
        if not self.scan: return
        if self.session:
            self.sync('cancel')
        else:
            self.scan.collect(self.state)
            measured=bool(self.scan.results)
            self.cancel_scan()
            if self.monitor: self.monitor.reset()
            if measured:
                self.order=server_order(self.state)
                save(self.state)

    def disconnect(self,detach=False):
        if self.session:
            session=self.session
            self.session=self.monitor=self.scan=None
            session.close(detach)
            return
        self.cancel_scan()
        self.process=None
        self.monitor=None
        self.cleanup.close()

    def connect(self,index):
        if self.use_worker:
            import background
            if not self.session:
                self.stop_scan()
                self.session=background.Session(background.start(Path(__file__).resolve(),DATA))
            self.sync('connect',index)
            return
        state=self.state
        cfg=config(dict(state,selected=index))
        binary=xray()
        self.disconnect()
        with ExitStack() as cleanup:
            require_free_proxy_ports(state)
            process=launch_xray(cfg,binary,cleanup,quiet=True)
            wait_for_listener(process,listener_host(state),int(state['http']))
            if index!=state['selected']:
                save(dict(state,selected=index))
                state['selected']=index
            self.monitor=ProxyMonitor(state,binary)
            self.process=process
            self.cleanup=cleanup.pop_all()
        if not any(node.get('ping') is not None for node in state['nodes']):
            self.scan=self.monitor.start(manual=True)

    def toggle(self):
        if not self.order: return
        if self.active==self.cursor: self.disconnect()
        else: self.connect(self.cursor)

    def tick(self):
        if self.session:
            self.sync()
            return
        if self.process is not None and self.process.poll() is not None:
            code=self.process.returncode
            self.disconnect()
            raise ValueError('Xray exited with status %s' % code)
        if self.scan:
            changed=self.scan.collect(self.state)
            if self.scan.jobs:
                if changed: self.order=server_order(self.state)
                return
            scan=self.scan
            self.scan=None
            candidate=None
            try:
                if self.monitor: candidate=self.monitor.finish(scan)
                else: scan.finish(self.state)
            finally:
                scan.close()
                self.reorder()
            if candidate is not None:
                self.connect(candidate)
                self.notice='Switched automatically (experimental)'
        if self.monitor and self.monitor.delay()<=0:
            self.scan=self.monitor.start()

    def move(self,key,page):
        if not self.order: return
        index=self.order.index(self.cursor)
        if key=='home': index=0
        elif key=='end': index=len(self.order)-1
        elif key=='pgup': index=max(0,index-page)
        elif key=='pgdn': index=min(len(self.order)-1,index+page)
        else: index=(index+(1 if key=='down' else -1))%len(self.order)
        self.cursor=self.order[index]

    def prompt(self,key):
        state=self.state
        if key=='t':
            if not self.order: return
            if self.active is not None or self.scan or any(not f.done() for f in self.pending):
                self.notice='Disconnect and finish scanning before TUN'
                return
            state['selected']=self.cursor
            save(state)
            connect_tun(state,interactive=True)
            self.cursor=state['selected']
            self.reorder()
        elif key=='s':
            settings_menu(state)
            if self.monitor and any(state[k]!=v for k,v in self.monitor.listener.items()):
                self.notice='New listener settings apply on reconnect'
        else:
            old=state['nodes'][self.active]['link'] if self.active is not None else None
            focused=state['nodes'][self.cursor] if self.order else None
            self.cancel_scan()
            {'a':add_source,'m':remove_source,'u':refresh}[key](state)
            self.cursor=find_node(state['nodes'],focused,state['selected'])
            self.reorder()
            if old and (not self.order or state['nodes'][self.active]['link']!=old):
                self.disconnect()
                self.notice='Active server removed'
        if self.session: self.sync('reload')

    def interact(self,ui):
        with ui.screen():
            previous=None
            while True:
                try: self.tick()
                except (ValueError,OSError,subprocess.SubprocessError) as e:
                    if self.tun: raise
                    self.notice=str(e)
                width,height=ui.geometry()
                lines=ui.frame(self,width,height)
                if lines!=previous:
                    ui.paint(lines)
                    previous=lines
                key=ui.read_key()
                if not key: continue
                self.notice=''
                if key=='q': return 'q'
                if key in ('up','down','home','end','pgup','pgdn'):
                    self.move(key,max(1,height-10))
                elif self.tun:
                    if key=='enter' and self.cursor==self.active: return 'q'
                    self.notice='Select the active server to disconnect'
                elif key in ('a','m','u','s','t'): return key
                elif self.order:
                    try:
                        if key=='enter':
                            if self.cursor!=self.active:
                                ui.write('\033[H\033[2KConnecting…')
                                previous=None
                            self.toggle()
                        elif key=='r':
                            self.rescan()
                        elif key=='esc' and self.scan:
                            self.stop_scan()
                            self.notice='Scan stopped'
                        elif key=='b' and self.use_worker:
                            if not self.session: self.connect(self.cursor)
                            self.disconnect(detach=True)
                            return 'background'
                    except (ValueError,OSError,subprocess.SubprocessError) as e:
                        self.notice=str(e)

    def run(self,ui,autostart=False):
        try:
            while True:
                try:
                    if autostart:
                        autostart=False
                        if self.state['start_tun']: self.prompt('t')
                        else:
                            print('Starting proxy…',flush=True)
                            self.connect(self.cursor)
                    key=self.interact(ui)
                    if key=='q': return
                    if key=='background':
                        print('Proxy running in background. Start Waybridge again to return.')
                        return
                    self.prompt(key)
                except KeyboardInterrupt:
                    if self.tun or self.active is None: return
                    self.disconnect()
                except EOFError: return
                except (ValueError,OSError,subprocess.SubprocessError) as e:
                    if self.tun: raise
                    self.notice=str(e)
        finally:
            self.disconnect()

def main():
    p=argparse.ArgumentParser(description='Waybridge terminal proxy manager')
    p.add_argument('command',nargs='?',choices=['menu','connect','tun','list','refresh','check','check-tun','ping','update-xray','background'])
    p.add_argument('--interactive',action='store_true',help=argparse.SUPPRESS)
    p.add_argument('--worker',action='store_true',help=argparse.SUPPRESS)
    p.add_argument('--home',help=argparse.SUPPRESS)
    args=p.parse_args()
    if args.home:
        global DATA,STATE,LEGACY_DATA
        DATA=Path(args.home).resolve()
        os.environ['WAYBRIDGE_HOME']=str(DATA)
        STATE=DATA/'state.json'
        LEGACY_DATA=None
    state=load()
    if args.worker:
        import background
        return background.serve(DATA,Dashboard(state))
    if args.command=='background':
        import background
        if not state['nodes']: raise ValueError('Add a server first')
        view=Dashboard(state,use_worker=True)
        channel=background.attach(DATA)
        if channel: view.attach(channel)
        else: view.connect(state['selected'])
        view.disconnect(detach=True)
        print('Proxy running in background.')
        return
    if args.command is None:
        autostart=bool(state['nodes']) and (state['start_connect'] or state['start_tun'])
        if sys.stdin.isatty() and sys.stdout.isatty():
            import terminal_ui
            with terminal_ui.console() as supported:
                if supported:
                    import background
                    view=Dashboard(state,use_worker=True)
                    channel=background.attach(DATA)
                    if channel: view.attach(channel)
                    return view.run(terminal_ui,autostart and not channel)
        if autostart:
            try:
                if state['start_tun']: connect_tun(state)
                else: run(state)
            except KeyboardInterrupt: print('\nStopped.')
            except Exception as e: print('Error:',e,file=sys.stderr)
        menu(state)
    elif args.command=='menu': menu(state)
    elif args.command=='connect': run(state)
    elif args.command=='tun': run(state,tun=True,interactive=args.interactive)
    elif args.command=='list': show(state)
    elif args.command=='refresh': refresh(state)
    elif args.command=='check': run(state,True)
    elif args.command=='check-tun': run(state,True,tun=True)
    elif args.command=='ping': ping_all(state); show(state)
    elif args.command=='update-xray': print('Xray installed at',xray(update=True))

if __name__=='__main__':
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'): stream.reconfigure(errors='backslashreplace')
    def terminate(_signal, _frame): raise SystemExit
    signal.signal(signal.SIGTERM, terminate)
    try: main()
    except KeyboardInterrupt: print('\nStopped.')
    except Exception as e: print('Error:',e,file=sys.stderr); sys.exit(1)
