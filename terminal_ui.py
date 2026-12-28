"""Small full-screen terminal view. No curses or external packages required."""
from contextlib import contextmanager
import os
import select
import shutil
import sys
import time
import unicodedata

RESET='\033[0m'
ACCENT='\033[1;36m'
GREEN='\033[1;32m'
DIM='\033[2m'
WARN='\033[33m'
FOCUS='\033[1;97;48;5;24m'

def write(text):
    sys.stdout.write(text)
    sys.stdout.flush()

@contextmanager
def console():
    """Enable Windows virtual terminal output, restoring the original flags on exit."""
    if os.name!='nt':
        yield os.environ.get('TERM')!='dumb'
        return
    import ctypes
    from ctypes import wintypes
    kernel=ctypes.windll.kernel32
    kernel.GetStdHandle.restype=wintypes.HANDLE
    handle=wintypes.HANDLE(kernel.GetStdHandle(-11))
    mode=wintypes.DWORD()
    if not kernel.GetConsoleMode(handle,ctypes.byref(mode)) or not kernel.SetConsoleMode(handle,mode.value|4):
        yield False
        return
    try: yield True
    finally: kernel.SetConsoleMode(handle,mode.value)

@contextmanager
def keyboard():
    if os.name=='nt':
        yield
        return
    import termios
    import tty
    fd=sys.stdin.fileno()
    saved=termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        yield
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,saved)

@contextmanager
def screen():
    with keyboard():
        try:
            write('\033[?1049h\033[?25l\033[2J')
            yield
        finally:
            write(RESET+'\033[?25h\033[?1049l')

def read_key(timeout=.12):
    if os.name=='nt':
        import msvcrt
        end=time.monotonic()+timeout
        while not msvcrt.kbhit():
            if time.monotonic()>=end: return None
            time.sleep(.015)
        key=msvcrt.getwch()
        if key in ('\x00','\xe0'):
            return {'H':'up','P':'down','G':'home','O':'end','I':'pgup','Q':'pgdn'}.get(msvcrt.getwch())
    else:
        fd=sys.stdin.fileno()
        if not select.select([fd],[],[],timeout)[0]: return None
        data=os.read(fd,1)
        if not data: raise EOFError
        key=data.decode('ascii','ignore')
        if key=='\033':
            seq=b''
            while len(seq)<8 and select.select([fd],[],[],.04)[0]:
                char=os.read(fd,1)
                if not char: break
                seq+=char
                if len(seq)>1 and 64<=seq[-1]<=126: break
            return {b'':'esc',b'[A':'up',b'OA':'up',b'[B':'down',b'OB':'down',
                    b'[H':'home',b'OH':'home',b'[F':'end',b'OF':'end',
                    b'[5~':'pgup',b'[6~':'pgdn'}.get(seq)
    if key=='\033': return 'esc'
    if key in ('\r','\n'): return 'enter'
    if key in ('\x03','\x04'): return 'q'
    return key.lower()

def cells(text):
    # Combining marks and variation selectors occupy no additional terminal cells.
    return sum(0 if unicodedata.category(c) in ('Mn','Me','Cf') else
               2 if unicodedata.east_asian_width(c) in 'WF' else 1 for c in text)

def fit(text,width,pad=False):
    # Subscription names and error messages must never inject terminal controls.
    text=''.join(c for c in str(text) if c.isprintable())
    if width<=0: return ''
    if cells(text)>width:
        used=0
        for i,c in enumerate(text):
            used+=cells(c)
            if used>=width:
                text=text[:i]+'…'
                break
    return text+' '*max(0,width-cells(text)) if pad else text

def geometry():
    cols,rows=shutil.get_terminal_size()
    return min(cols-1,104),rows

def duration(seconds):
    seconds=max(0,int(seconds))
    return '%d:%02d' % divmod(seconds,60)

def frame(view,width,height):
    """Render a single snapshot. Cursor and active connection are separate."""
    if width<30 or height<10:
        return [fit('Enlarge terminal · Q quit',width)]
    state=view.state
    nodes=state['nodes']
    active=view.active
    narrow=width<60
    title='WAYBRIDGE'
    status='Disconnected'
    if active is not None:
        status=('TUN' if view.tun else 'Proxy')+'  '+nodes[active]['name']
    status=fit(status,width-len(title)-4)
    header=ACCENT+title+RESET+' '*(width-len(title)-cells(status))+(GREEN if active is not None else DIM)+status+RESET
    listener=view.monitor.listener if view.monitor else state
    ports='SOCKS5 %s   HTTP %s' % (listener['socks'],listener['http'])
    if not narrow: ports=listener['listen']+'   '+ports
    if view.monitor and state['auto_switch']: ports+='   Auto-switch (experimental)'
    lines=[header,DIM+fit(ports,width)+RESET]
    if view.tun:
        timer='Scan paused during TUN'
    elif view.scan:
        done,total=view.scan.progress()
        timer='Checking %d / %d   Esc Stop' % (done,total)
    else:
        last=state.get('last_scan')
        timer='Last scan '+time.strftime('%H:%M',time.localtime(last)) if last else 'No scan yet'
        if view.monitor:
            timer+='   Next '+duration(view.monitor.full-time.monotonic())
    if view.tun:
        help_lines=['Enter  Disconnect TUN']
    else:
        action='Disconnect' if active==view.cursor else ('Switch' if active is not None else 'Connect')
        if narrow:
            help_lines=['↑↓ Move  Enter '+action+'  R Scan','B Background   M Subscriptions','A Add  U Update  S Setup  T TUN  Q Quit']
        else:
            help_lines=['↑↓ Move    Enter '+action+'    R Scan    T TUN    Q Quit',
                        'B Background   A Add   M Subscriptions   U Update   S Setup']
    if not nodes:
        help_lines=['A Add    S Settings    Q Quit']
    footer=[DIM+'─'*width+RESET]
    if not view.notice or view.scan:
        footer.append(ACCENT+fit(timer,width)+RESET)
    if view.notice: footer.append(WARN+fit(view.notice,width)+RESET)
    for line in help_lines:
        footer.append(fit(line,width))
    capacity=max(1,height-len(lines)-len(footer)-2)
    order=view.order
    index=order.index(view.cursor) if nodes else 0
    start=max(0,min(index-capacity//2,len(nodes)-capacity))
    end=min(len(nodes),start+capacity)
    count=('%d–%d / %d' % (start+1,end,len(nodes))) if len(nodes)>capacity else str(len(nodes))
    label='Servers  '+count
    sort='Fastest last'
    lines.extend([DIM+'─'*width+RESET,fit(label,width-len(sort)-1,True)+' '+DIM+sort+RESET])
    if not nodes:
        lines[-1]=''
        lines.append('  No servers yet')
        if capacity>=2: lines.append(ACCENT+fit('  A  Add a subscription or VLESS link',width)+RESET)
    group_width=min(26,width//3) if width>=45 else 0
    name_width=width-3-10-group_width
    for i in order[start:end]:
        node=nodes[i]
        focused=i==view.cursor
        style=FOCUS if focused else ''
        marker=' › ' if focused else '   '
        name=fit(node['name'],name_width-2)
        dot=''
        if i==active:
            dot=' '+GREEN+'●'+RESET+style
        name+=dot+' '*(name_width-cells(name)-(2 if dot else 0))
        group=fit(view.groups[i],group_width-1,True)+' ' if group_width else ''
        ping=node.get('ping')
        latency='—' if ping is None else 'failed' if ping<0 else '%d ms' % ping
        tint='' if focused else (DIM if ping is None or ping<0 else GREEN if i==order[-1] else '')
        lines.append(style+marker+name+group+tint+latency.rjust(9)+' '+RESET)
    lines+=['']*max(0,height-len(lines)-len(footer))
    return (lines+footer)[:height]

def paint(lines):
    write('\033[H'+'\r\n'.join(line+'\033[K' for line in lines)+'\033[J')
