"""One detached proxy per profile. Only the local terminal owns the keyboard."""
from contextlib import contextmanager
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time

def spawn(script):
    options={}
    if os.name=='nt':
        options['creationflags']=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options['start_new_session']=True
    return subprocess.Popen([sys.executable,str(script),'--worker'],
                            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,**options)

@contextmanager
def owner(data):
    """Keep the lock across startup and shutdown, including stale endpoint recovery."""
    data.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (data/'.waybridge.lock').open('a+b') as lock:
        try:
            if os.name=='nt':
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try: yield True
        finally: (data/'.waybridge-session').unlink(missing_ok=True)

def publish(data,port,token):
    with tempfile.NamedTemporaryFile('w',dir=data,prefix='.waybridge-',delete=False) as f:
        json.dump([port,token],f)
    os.replace(f.name,data/'.waybridge-session')

class Channel:
    def __init__(self,sock):
        self.socket=sock
        self.reader=sock.makefile('rb')

    def send(self,message):
        self.socket.sendall(json.dumps(message,ensure_ascii=False).encode()+b'\n')

    def read(self,limit=2**20):
        line=self.reader.readline(limit)
        if not line.endswith(b'\n'): raise EOFError
        return json.loads(line)

    def close(self):
        self.reader.close()
        self.socket.close()

def attach(data):
    endpoint=data/'.waybridge-session'
    if not endpoint.exists(): return None
    # A reboot releases the lock but leaves the old port and token on disk.
    # Only the lock owner may clear them. The port might already be reused.
    with owner(data) as claimed:
        if claimed: return None
    try:
        port,token=json.loads(endpoint.read_text())
        sock=socket.create_connection(('127.0.0.1',port),timeout=2)
    except (FileNotFoundError,ConnectionRefusedError):
        return None
    except socket.timeout as e:
        raise ValueError('Timed out connecting to the running Waybridge background process') from e
    channel=Channel(sock)
    try:
        channel.send(token)
        try: response=channel.read()
        except socket.timeout as e: raise ValueError('Waybridge is already open in another terminal') from e
        if response!='ready': raise ValueError('Waybridge is already open in another terminal')
        sock.settimeout(None)
        return channel
    except BaseException:
        channel.close()
        raise

def start(script,data):
    channel=attach(data)
    if channel: return channel
    child=spawn(script)
    deadline=time.monotonic()+6
    while time.monotonic()<deadline:
        time.sleep(.05)
        channel=attach(data)
        if channel: return channel
        if child.poll() not in (None,0): break
    raise ValueError('Could not start the Waybridge background process')

def serve(data,view):
    with owner(data) as claimed:
        if not claimed: return
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen(2)
            listener.settimeout(.2)
            token=secrets.token_hex(32)
            publish(data,listener.getsockname()[1],token)
            deadline=time.monotonic()+10
            try:
                while view.active is not None or time.monotonic()<deadline:
                    try:
                        sock,_=listener.accept()
                    except socket.timeout:
                        view.tick()
                        continue
                    client=Channel(sock)
                    try:
                        sock.settimeout(1)
                        key=client.read(256)
                        if not isinstance(key,str) or not key.isascii() or not secrets.compare_digest(key,token): continue
                        sock.settimeout(None)
                        client.send('ready')
                        if not view.serve(client): break
                    except (EOFError,OSError,ValueError):
                        if view.active is None: break
                    finally:
                        client.close()
                    deadline=0
            finally:
                view.disconnect()

class Session:
    """The terminal receives only progress and listener metadata. Nodes stay in state.json."""
    def __init__(self,channel):
        self.channel=channel
        self.version=None
        self.scanning=False
        self.closed=False

    def request(self,action,index=None):
        try:
            self.channel.send([action,index])
            reply=self.channel.read()
        except (OSError,ValueError,EOFError):
            self.channel.close()
            self.closed=True
            raise
        if 'error' in reply:
            if not reply['running']:
                self.channel.close()
                self.closed=True
            raise ValueError(reply['error'])
        self.listener=reply['listener']
        self.full=reply['full']
        self.updates=reply['updates']
        self.counts=reply['progress']
        self.scanning=self.counts is not None
        changed=self.version!=reply['version']
        self.version=reply['version']
        return changed

    def progress(self):
        return self.counts

    def close(self,detach=False):
        try:
            self.channel.send(['detach' if detach else 'stop',None])
            if self.channel.read()!='ok': raise ValueError('Background process did not confirm shutdown')
        finally: self.channel.close()
