"""Opt-in startup hooks for the current user's Waybridge profile."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

def configure(data,script,enable):
    name='Waybridge-'+hashlib.sha256(os.fsencode(data.resolve())).hexdigest()[:16]
    command=[sys.executable,str(script),'background']
    if 'WAYBRIDGE_HOME' in os.environ: command+=['--home',str(data.resolve())]
    if os.name=='nt':
        import winreg
        command[0]=str(Path(sys.executable).with_name('pythonw.exe'))
        location=r'Software\Microsoft\Windows\CurrentVersion\Run'
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER,location) as key:
            if enable:
                line=subprocess.list2cmdline(command)
                if len(line)>260: raise ValueError('Startup path too long. Move Waybridge to a shorter path.')
                winreg.SetValueEx(key,name,0,winreg.REG_SZ,line)
            else:
                try: winreg.DeleteValue(key,name)
                except FileNotFoundError: pass
        return
    line=shlex.join(command)
    if os.environ.get('XRAY_BIN'):
        line='XRAY_BIN='+shlex.quote(os.environ['XRAY_BIN'])+' '+line
    if sys.platform=='darwin':
        # A login item runs once, without a persistent launchd job.
        app=Path.home()/'Applications'/(name+'.app')
        if enable:
            app.parent.mkdir(parents=True,exist_ok=True)
            source='do shell script '+json.dumps(line,ensure_ascii=False)
            subprocess.run(['osacompile','-o',str(app),'-e',source],check=True)
        actions=['tell application "System Events"',
                 'if exists login item "'+name+'" then delete login item "'+name+'"']
        if enable:
            actions.append('make login item at end with properties {path:'+json.dumps(str(app),ensure_ascii=False)+', hidden:true}')
        subprocess.run(['osascript','-'],input='\n'.join(actions+['end tell']),text=True,check=True)
        return
    if not sys.platform.startswith('linux'): raise ValueError('Unsupported startup platform')
    if '\n' in line or '\r' in line: raise ValueError('Invalid startup path')
    current=subprocess.run(['crontab','-l'],capture_output=True,env=dict(os.environ,LC_ALL='C'))
    if current.returncode and not (current.returncode==1 and b'no crontab for' in current.stderr):
        raise ValueError('Could not read the user crontab. Check cron access.')
    marker=b' # '+name.encode()
    lines=[row for row in current.stdout.splitlines(keepends=True) if not row.rstrip().endswith(marker)]
    updated=b''.join(lines)
    if enable:
        if updated and not updated.endswith(b'\n'): updated+=b'\n'
        updated+=b'@reboot '+os.fsencode(line).replace(b'%',b'\\%')+b' >/dev/null 2>&1'+marker+b'\n'
    if updated!=current.stdout: subprocess.run(['crontab','-'],input=updated,check=True)

def menu(data,script):
    method={'linux':'at boot via your crontab (@reboot)',
            'darwin':'at login via macOS Login Items',
            'win32':'at sign-in via Windows Startup'}.get(sys.platform,'at login')
    print('\nStart the proxy in the background '+method+'?')
    print('This is separate from dashboard startup. Stop any existing Waybridge service first.')
    choice=input('1 Enable   2 Disable   Enter Cancel > ').strip()
    if choice not in ('1','2'): return
    configure(data,script,choice=='1')
    print('Background startup '+('enabled.' if choice=='1' else 'disabled.'))
