import base64
import gzip
import io
import json
import os
import re
import subprocess
import socket
import sys
import tempfile
import urllib.error
from pathlib import Path
from unittest.mock import patch, MagicMock, Mock, ANY
import unittest
import waybridge as w
import terminal_ui as ui

BASE='vless://11111111-1111-4111-8111-111111111111@example.com:443?'

class LinkTests(unittest.TestCase):
    def test_subscription_wrappers(self):
        link=BASE+'type=tcp#example'
        self.assertEqual(w.decode_subscription(base64.b64encode((link+'\n').encode())),[link])
        self.assertEqual(w.decode_subscription(gzip.decompress(gzip.compress(link.encode()))),[link])

    def test_reality_xhttp(self):
        out=w.parse(BASE+'type=xhttp&security=reality&pbk=public&sid=1234&path=%2Fa&mode=stream-one')
        self.assertEqual(out['streamSettings']['xhttpSettings']['path'],'/a')
        self.assertEqual(out['streamSettings']['realitySettings']['publicKey'],'public')

    def test_grpc_and_raw(self):
        self.assertEqual(w.parse(BASE+'type=grpc&serviceName=foo&mode=multi')['streamSettings']['grpcSettings'],{'serviceName':'foo','multiMode':True})
        self.assertEqual(w.parse(BASE+'type=tcp')['streamSettings']['network'],'raw')

    def test_panel_reality_hint_and_xhttp_padding(self):
        link=BASE+'type=xhttp&security=reality&pbk=public&support-x25519mlkem768=true&x_padding_bytes=100-1000&extra=%7B%22mode%22%3A%22auto%22%7D'
        extra=w.parse(link)['streamSettings']['xhttpSettings']['extra']
        self.assertEqual(extra['xPaddingBytes'],'100-1000')
        with self.assertRaises(ValueError):
            w.parse(link+'&x_padding_bytes=20-30&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D')

    def test_unknown_parameter_rejected(self):
        with self.assertRaisesRegex(ValueError,'Unsupported link parameters'): w.parse(BASE+'type=tcp&mystery=value')

    def test_ports_must_differ(self):
        s={'nodes':[{'link':BASE+'type=tcp'}],'selected':0,'listen':'127.0.0.1','socks':2080,'http':2080}
        with self.assertRaises(ValueError): w.config(s)

class StartupTests(unittest.TestCase):
    def setUp(self):
        terminal=patch.object(sys.stdin,'isatty',return_value=False)
        terminal.start()
        self.addCleanup(terminal.stop)
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.data=Path(directory.name)
        for setting,value in [('DATA',self.data),('STATE',self.data/'state.json'),('LEGACY_DATA',None)]:
            patcher=patch.object(w,setting,value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_first_launch_add_link_then_autoconnect_proxy(self):
        with patch.object(sys,'argv',['waybridge.py']), patch.object(w,'run') as run, \
                patch.object(w,'connect_tun') as tun, patch('builtins.input',side_effect=[
                    '4',BASE+'type=tcp&security=tls#Example','Demo','0','0','0']):
            w.main()
            run.assert_not_called()
            w.main()
            run.assert_called_once_with(w.load())
            state=run.call_args.args[0]
            self.assertEqual([i['port'] for i in w.config(state)['inbounds']],[10808,10809])
            self.assertFalse(state['auto_switch'])
            sys.argv.append('menu')
            w.main()
            run.assert_called_once()
            tun.assert_not_called()

    def test_empty_profile_skips_tun_even_when_enabled(self):
        w.save(dict(w.load(),start_tun=True,start_connect=False))
        with patch.object(sys,'argv',['waybridge.py']), patch.object(w,'connect_tun') as tun, \
                patch.object(w,'run') as run, patch('builtins.input',return_value='0'):
            w.main()
            tun.assert_not_called()
            run.assert_not_called()

    def test_legacy_settings_survive_first_local_save(self):
        legacy=self.data/'old'
        legacy.mkdir()
        old={'socks':2080,'http':2081,'auto_switch':True,'start_connect':False}
        (legacy/'state.json').write_text(json.dumps(old),encoding='utf-8')
        with patch.object(w,'LEGACY_DATA',legacy):
            state=w.load()
            self.assertEqual({key:state[key] for key in old},old)
            state['http']=8090
            w.save(state)
            self.assertEqual(w.load()['http'],8090)
            self.assertEqual(json.loads((legacy/'state.json').read_text(encoding='utf-8')),old)

    def test_portable_data_and_explicit_override_are_isolated(self):
        app=self.data/'app'
        app.mkdir()
        script=app/'waybridge.py'
        script.write_bytes(Path(w.__file__).read_bytes())
        env=dict(os.environ,XDG_DATA_HOME=str(self.data))
        env.pop('WAYBRIDGE_HOME',None)
        legacy=self.data/'waybridge'
        legacy.mkdir()
        (legacy/'state.json').write_text('{"http": 8090}',encoding='utf-8')
        for home,expected_http in [(app,8090),(self.data/'custom',10809)]:
            if home!=app: env['WAYBRIDGE_HOME']=str(home)
            subprocess.run([sys.executable,str(script),'menu'],cwd=self.data,env=env,
                           input='6\n2\n9090\n0\n0\n',text=True,capture_output=True,check=True)
            state=json.loads((home/'state.json').read_text(encoding='utf-8'))
            self.assertEqual((state['socks'],state['http']),(9090,expected_http))

    @unittest.skipUnless(os.name=='posix','POSIX file modes')
    def test_save_protects_file_without_changing_directory_permissions(self):
        self.data.chmod(0o755)
        w.save(w.load())
        self.assertEqual(self.data.stat().st_mode & 0o777,0o755)
        self.assertEqual(w.STATE.stat().st_mode & 0o777,0o600)

class SettingsTests(unittest.TestCase):
    def test_change_one_setting_and_toggle_startup(self):
        state={'listen':'127.0.0.1','socks':2080,'http':2081,'ping_limit':500,'check_interval':60,'auto_switch':True,'start_connect':False}
        with patch('builtins.input',side_effect=['2','2082','7','0']), patch.object(w,'save') as save:
            w.settings_menu(state)
        self.assertEqual(state['socks'],2082)
        self.assertEqual(state['http'],2081)
        self.assertTrue(state['start_connect'])
        self.assertEqual(save.call_count,2)

    def test_rejects_duplicate_port_without_changing_settings(self):
        state={'listen':'127.0.0.1','socks':2080,'http':2081,'ping_limit':500,'check_interval':60,'auto_switch':True,'start_connect':False}
        with patch('builtins.input',side_effect=['2','2081','0']), patch.object(w,'save') as save:
            w.settings_menu(state)
        self.assertEqual(state['socks'],2080)
        save.assert_not_called()

class SubscriptionDownloadTests(unittest.TestCase):
    def test_unicode_url_uses_direct_connection(self):
        response=MagicMock(); response.__enter__.return_value=response
        response.read.return_value=b'vless://example'; response.headers.get.return_value=''
        opener=MagicMock(); opener.open.return_value=response
        with patch.object(w.urllib.request,'build_opener',return_value=opener), patch.object(w.urllib.request,'urlopen') as fallback:
            self.assertEqual(w.download('https://example.com/Equa-PС'),b'vless://example')
        self.assertIn('Equa-P%D0%A1',opener.open.call_args.args[0].full_url)
        fallback.assert_not_called()

    def test_system_proxy_is_fallback_for_connection_failure(self):
        response=MagicMock(); response.__enter__.return_value=response
        response.read.return_value=b'vless://example'; response.headers.get.return_value=''
        opener=MagicMock(); opener.open.side_effect=urllib.error.URLError('unreachable')
        with patch.object(w.urllib.request,'build_opener',return_value=opener), patch.object(w.urllib.request,'urlopen',return_value=response) as fallback:
            self.assertEqual(w.download('https://example.com/sub'),b'vless://example')
        fallback.assert_called_once()

class XrayCompatibilityTests(unittest.TestCase):
    def test_legacy_core_used_only_when_new_core_rejects_unencrypted_vless(self):
        cfg={'outbounds':[{'streamSettings':{'security':'none'},'settings':{'vnext':[{'users':[{'encryption':'none'}]}]}}]}
        failure=Mock(returncode=1,stdout=b'vless without TLS or other encryption is prohibited')
        success=Mock(returncode=0)
        with patch.object(w.shutil,'which',return_value='/system/xray'), patch.object(w.subprocess,'run',side_effect=[failure,success]):
            self.assertEqual(w.compatible_xray('/private/xray',cfg,'/tmp/config.json'),'/system/xray')
        with patch.object(w.shutil,'which',return_value='/system/xray'), patch.object(w.subprocess,'run',return_value=Mock(returncode=1,stdout=b'other error')):
            self.assertEqual(w.compatible_xray('/private/xray',cfg,'/tmp/config.json'),'/private/xray')
    def test_tun_rejects_unsupported_unencrypted_server_clearly(self):
        cfg={'inbounds':[{'protocol':'tun'}], 'outbounds':[{'streamSettings':{'security':'none'},'settings':{'vnext':[{'users':[{'encryption':'none'}]}]}}]}
        failure=Mock(returncode=1,stdout=b'vless without TLS or other encryption is prohibited')
        with patch.object(w.shutil,'which',return_value=None), patch.object(w.subprocess,'run',return_value=failure):
            with self.assertRaisesRegex(ValueError,'select a TLS or REALITY server'):
                w.compatible_xray('/private/xray',cfg,'/tmp/config.json')


class TunTests(unittest.TestCase):
    def test_tun_is_opt_in_and_configures_both_ip_families(self):
        state={'nodes':[{'link':BASE+'type=tcp&security=tls'}], 'selected':0,'listen':'127.0.0.1','socks':2080,'http':2081}
        self.assertFalse(any(i['protocol']=='tun' for i in w.config(state)['inbounds']))
        with patch.object(w.platform,'system',return_value='Linux'):
            cfg=w.config(state,tun=True)
        tun=next(i for i in cfg['inbounds'] if i['protocol']=='tun')
        self.assertEqual(tun['settings']['autoSystemRoutingTable'],['0.0.0.0/1','128.0.0.0/1','::/1','8000::/1'])
        self.assertEqual(tun['settings']['autoOutboundsInterface'],'auto')
        self.assertTrue(any(rule.get('outboundTag')=='direct' and '192.168.0.0/16' in rule.get('ip',[]) for rule in cfg['routing']['rules']))

    def test_main_menu_option_two_starts_tun(self):
        state={'nodes':[],'selected':0,'listen':'127.0.0.1','socks':2080,'http':2081}
        with patch('builtins.input',side_effect=['2','0']), patch.object(w,'connect_tun') as connect:
            w.menu(state)
        connect.assert_called_once_with(state)

    def test_tun_autostart_replaces_proxy_autostart(self):
        state={'nodes':[{'link':BASE+'type=tcp'}],'listen':'127.0.0.1','socks':2080,'http':2081,'ping_limit':500,'check_interval':60,'auto_switch':True,'start_connect':True,'start_tun':False}
        with patch('builtins.input',side_effect=['8','0']), patch.object(w,'save'):
            w.settings_menu(state)
        self.assertTrue(state['start_tun'])
        self.assertFalse(state['start_connect'])
        with patch.object(sys.stdin,'isatty',return_value=False), patch.object(w,'load',return_value=state), patch.object(w,'connect_tun') as connect, patch.object(w,'menu'), patch.object(sys,'argv',['waybridge.py']):
            w.main()
        connect.assert_called_once_with(state)

    def test_proxy_autostart_replaces_tun_autostart(self):
        state={'listen':'127.0.0.1','socks':2080,'http':2081,'ping_limit':500,'check_interval':60,'auto_switch':True,'start_connect':False,'start_tun':True}
        with patch('builtins.input',side_effect=['7','0']), patch.object(w,'save'):
            w.settings_menu(state)
        self.assertTrue(state['start_connect'])
        self.assertFalse(state['start_tun'])

    def test_tun_rejects_an_occupied_proxy_port(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0)); listener.listen()
            state={'listen':'127.0.0.1','socks':listener.getsockname()[1],'http':2081}
            with self.assertRaisesRegex(ValueError,'unavailable'):
                w.require_free_proxy_ports(state)


class MacScopedRouteTests(unittest.TestCase):
    def test_scoped_route_is_added_and_removed_with_pinned_dns(self):
        cfg={'outbounds':[{'settings':{'vnext':[{'address':'vpn.example','port':443}]},'streamSettings':{}}]}
        calls=[]
        def command(args, **kwargs):
            calls.append(args)
            if args[0]=='netstat': return Mock(returncode=0,stdout='Destination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGSc en0\n',stderr='')
            if 'get' in args: return Mock(returncode=0,stdout='',stderr='route: not in table')
            if 'add' in args: return Mock(returncode=0,stdout='add host 203.0.113.8: gateway 192.168.1.1',stderr='')
            return Mock(returncode=0,stdout='delete host 203.0.113.8: gateway 192.168.1.1',stderr='')
        addr=(socket.AF_INET,socket.SOCK_STREAM,6,'',('203.0.113.8',443))
        with patch.object(w.subprocess,'run',side_effect=command), patch.object(w.socket,'getaddrinfo',return_value=[addr]):
            routes=w.MacScopedRoutes();routes.prepare(cfg);routes.close()
        self.assertEqual(cfg['dns']['hosts']['vpn.example'],['203.0.113.8'])
        self.assertEqual(cfg['outbounds'][0]['streamSettings']['sockopt']['domainStrategy'],'ForceIPv4')
        self.assertTrue(any('add' in c and '-ifscope' in c for c in calls))
        self.assertTrue(any('delete' in c and '-ifscope' in c for c in calls))

    def test_unscoped_default_route_does_not_prevent_host_route(self):
        cfg={'outbounds':[{'settings':{'vnext':[{'address':'vpn.example','port':443}]},'streamSettings':{}}]}
        calls=[]
        def command(args, **kwargs):
            calls.append(args)
            if args[0]=='netstat': return Mock(returncode=0,stdout='Destination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGSc en0\n',stderr='')
            if 'get' in args: return Mock(returncode=0,stdout='destination: default\ninterface: en0\nflags: <UP,GATEWAY,GLOBAL>\n',stderr='')
            if 'add' in args: return Mock(returncode=0,stdout='add host 203.0.113.8: gateway 192.168.1.1',stderr='')
            return Mock(returncode=0,stdout='delete host 203.0.113.8: gateway 192.168.1.1',stderr='')
        addr=(socket.AF_INET,socket.SOCK_STREAM,6,'',('203.0.113.8',443))
        with patch.object(w.subprocess,'run',side_effect=command), patch.object(w.socket,'getaddrinfo',return_value=[addr]):
            routes=w.MacScopedRoutes();routes.prepare(cfg);routes.close()
        self.assertTrue(any('add' in c for c in calls))

    def test_partial_route_failure_rolls_back_added_route(self):
        cfg={'outbounds':[{'settings':{'vnext':[{'address':'vpn.example','port':443}]},'streamSettings':{}}]}
        calls=[]
        def command(args, **kwargs):
            calls.append(args)
            if args[0]=='netstat': return Mock(returncode=0,stdout='Destination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGSc en0\n',stderr='')
            if 'get' in args: return Mock(returncode=0,stdout='',stderr='route: not in table')
            if 'add' in args and '203.0.113.8' in args: return Mock(returncode=0,stdout='add host 203.0.113.8: gateway 192.168.1.1',stderr='')
            if 'add' in args: return Mock(returncode=1,stdout='',stderr='route failed')
            return Mock(returncode=0,stdout='delete host 203.0.113.8: gateway 192.168.1.1',stderr='')
        addr=lambda ip:(socket.AF_INET,socket.SOCK_STREAM,6,'',(ip,443))
        with patch.object(w.subprocess,'run',side_effect=command), patch.object(w.socket,'getaddrinfo',return_value=[addr('203.0.113.8'),addr('203.0.113.9')]):
            routes=w.MacScopedRoutes()
            with self.assertRaisesRegex(ValueError,'route failed'): routes.prepare(cfg)
        self.assertTrue(any('delete' in c and '203.0.113.8' in c for c in calls))
        self.assertEqual(routes.added,[])

    def test_existing_scoped_route_is_not_deleted(self):
        cfg={'outbounds':[{'settings':{'vnext':[{'address':'vpn.example','port':443}]},'streamSettings':{}}]}
        def command(args, **kwargs):
            if args[0]=='netstat': return Mock(returncode=0,stdout='Destination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGSc en0\n',stderr='')
            if 'get' in args: return Mock(returncode=0,stdout='destination: 203.0.113.8\ninterface: en0\nflags: <UP,HOST,IFSCOPE>\n',stderr='')
            self.fail('Existing route must not be changed')
        addr=(socket.AF_INET,socket.SOCK_STREAM,6,'',('203.0.113.8',443))
        with patch.object(w.subprocess,'run',side_effect=command), patch.object(w.socket,'getaddrinfo',return_value=[addr]):
            routes=w.MacScopedRoutes();routes.prepare(cfg);routes.close()
        self.assertEqual(routes.added,[])

class WindowsCompatibilityTests(unittest.TestCase):
    def test_unicode_state_round_trip_and_legacy_console(self):
        with tempfile.TemporaryDirectory() as directory:
            data=Path(directory)
            with patch.object(w,'DATA',data), patch.object(w,'STATE',data/'state.json'), patch.object(w,'LEGACY_DATA',None):
                state=w.load()
                state['nodes']=[{'name':'Франция 🇫🇷','link':BASE+'type=tcp','transport':'raw','security':'none'}]
                w.save(state)
                self.assertEqual(w.load()['nodes'][0]['name'],'Франция 🇫🇷')
            env=dict(os.environ,WAYBRIDGE_HOME=directory,PYTHONIOENCODING='cp1252')
            result=subprocess.run([sys.executable,str(Path(w.__file__)),'list'],env=env,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)

class ScanTests(unittest.TestCase):
    def setUp(self):
        self.state={'selected':0,'listen':'127.0.0.1','socks':10808,'http':10809,
                    'auto_switch':False,'check_interval':60,'ping_limit':500,
                    'sources':['https://one.example','https://two.example'],
                    'nodes':[{'name':name,'link':BASE+'type=tcp&security=tls',
                              'source':source,'transport':'raw','security':'tls'}
                             for name,source in [('Paris','https://one.example'),('Berlin','https://two.example')]]}

    def test_cancel_interrupts_a_stalled_tls_handshake(self):
        with socket.socket() as proxy:
            proxy.bind(('127.0.0.1',0))
            proxy.listen()
            proxy.settimeout(3)
            self.state['http']=proxy.getsockname()[1]
            scan=w.Scan(self.state,'unused',self.state,active_only=True)
            self.addCleanup(scan.close)
            with proxy.accept()[0] as client:
                client.settimeout(3)
                request=b''
                while b'\r\n\r\n' not in request:
                    chunk=client.recv(4096)
                    self.assertTrue(chunk)
                    request+=chunk
                self.assertTrue(request.startswith(b'CONNECT '))
                client.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
                self.assertEqual(client.recv(1),b'\x16')
                scan.close()
                self.assertEqual(next(iter(scan.jobs)).result(timeout=2),-1)

    def test_periodic_scan_keeps_selected_proxy_even_on_failure(self):
        process=Mock()
        process.wait.side_effect=[subprocess.TimeoutExpired('xray',600),1]
        with patch.object(w.time,'monotonic',return_value=100), patch.object(w,'probe_http',return_value=-1) as active, \
                patch.object(w,'probe_node',return_value=25) as other, patch.object(w,'save') as save:
            self.assertEqual(w.monitor_proxy(self.state,'xray',process),1)
        self.assertEqual([c.kwargs['timeout'] for c in process.wait.call_args_list],[600,600])
        active.assert_called_once_with('127.0.0.1',10809,ANY)
        other.assert_called_once_with(self.state['nodes'][1],'xray',ANY)
        self.assertEqual([node['ping'] for node in self.state['nodes']],[-1,25])
        self.assertEqual(self.state['selected'],0)
        save.assert_called_once()

    def test_experimental_switch_is_opt_in(self):
        self.state['auto_switch']=True
        process=Mock()
        process.wait.side_effect=subprocess.TimeoutExpired('xray',60)
        with patch.object(w.time,'monotonic',return_value=100), patch.object(w,'probe_http',return_value=800), patch.object(w,'probe_node',return_value=25), patch.object(w,'save'):
            self.assertIsNone(w.monitor_proxy(self.state,'xray',process))
        self.assertEqual(self.state['selected'],1)
        process.wait.assert_called_once_with(timeout=60)

    def test_tun_never_scans_or_switches(self):
        self.state['auto_switch']=True
        with tempfile.TemporaryDirectory() as directory, patch.object(w,'DATA',Path(directory)), \
                patch.object(w,'xray',return_value='xray'), patch.object(w,'require_tun_xray'), \
                patch.object(w,'require_tun_privileges'), patch.object(w,'require_free_proxy_ports'), \
                patch.object(w,'ensure_wintun'), patch.object(w.platform,'system',return_value='Linux'), \
                patch.object(w.subprocess,'Popen') as launch, patch.object(w,'monitor_proxy') as monitor:
            launch.return_value.wait.side_effect=KeyboardInterrupt
            with self.assertRaises(KeyboardInterrupt): w.run(self.state,tun=True)
            launch.return_value.wait.assert_called_once_with()
            monitor.assert_not_called()
            self.assertEqual(list(Path(directory).iterdir()),[])

    def test_fastest_last_across_subscriptions_with_stable_numbers(self):
        nodes=self.state['nodes']
        nodes[0]['ping']=10
        nodes[1]['ping']=200
        nodes.extend([dict(nodes[0],name='Offline',ping=-1),dict(nodes[1],name='New',ping=None)])
        with patch('sys.stdout',new_callable=io.StringIO) as output:
            w.show(self.state)
        rows=output.getvalue().splitlines()[-4:]
        for row,name in zip(rows,['Offline','New','Berlin','Paris']):
            self.assertIn(name,row)
        self.assertTrue(rows[-1].startswith('*   1.'))
        self.assertEqual(nodes[0]['name'],'Paris')

class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.state={'selected':0,'listen':'127.0.0.1','socks':10808,'http':10809,
                    'sources':[],'auto_switch':False,'check_interval':60,'ping_limit':500,
                    'nodes':[dict(name=name,link=BASE+'type=tcp&security=tls#'+name,ping=ping)
                             for name,ping in [('Paris',100),('Berlin',50),('Oslo',80)]]}
        self.view=w.Dashboard(self.state)
        self.addCleanup(self.view.disconnect)

    def screen(self,width=79,height=21):
        return re.sub(r'\x1b\[[0-9;]*m','','\n'.join(ui.frame(self.view,width,height)))

    @unittest.skipUnless(os.name=='posix','Unix socket reuse')
    def test_listener_can_restart_after_http_close_but_not_while_live(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(('127.0.0.1',0))
            listener.listen()
            self.state.update(socks=0,http=listener.getsockname()[1])
            with self.assertRaisesRegex(ValueError,'HTTP .* unavailable'):
                w.require_free_proxy_ports(self.state)
            with socket.create_connection(listener.getsockname(),timeout=2) as client:
                listener.accept()[0].close()
                self.assertEqual(client.recv(1),b'')
        w.require_free_proxy_ports(self.state)

    def test_connect_error_stays_on_screen_with_cursor_intact(self):
        view=self.view
        with patch.object(view,'connect',side_effect=ValueError('HTTP unavailable')), \
                patch.object(ui,'screen',return_value=w.ExitStack()) as screen, patch.object(ui,'write'), \
                patch.object(ui,'paint') as paint, patch.object(ui,'read_key',side_effect=['down','enter','q']):
            view.run(ui)
        screen.assert_called_once()
        frame='\n'.join(paint.call_args.args[0])
        self.assertIn('HTTP unavailable',frame)
        self.assertIn('› Oslo',frame)
        self.assertNotIn('●',frame)

    def test_partial_scan_sorts_immediately_and_esc_keeps_previous_unfinished_pings(self):
        view=self.view
        jobs=[w.concurrent.futures.Future() for _ in self.state['nodes']]
        with patch.object(w,'xray',return_value='fake'), patch.object(w.concurrent.futures.ThreadPoolExecutor,'submit',side_effect=jobs):
            view.rescan()
        jobs[0].set_result(15)
        jobs[2].set_running_or_notify_cancel()
        view.tick()
        self.assertEqual(view.order,[2,1,0])
        self.assertIn('Checking 1 / 3   Esc Stop',self.screen(43))
        self.assertIn('› Paris',self.screen())
        with patch.object(ui,'screen',return_value=w.ExitStack()), patch.object(ui,'paint'), \
                patch.object(ui,'read_key',side_effect=['esc','q']), patch.object(w,'save') as save:
            view.run(ui)
        self.assertTrue(jobs[1].cancelled())
        jobs[2].set_result(1)
        view.tick()
        save.assert_called_once_with(self.state)
        self.assertIsNone(view.scan)
        self.assertNotIn('last_scan',self.state)
        self.assertEqual([n['ping'] for n in self.state['nodes']],[15,50,80])

    def test_enter_switches_then_disconnects_only_the_active_row(self):
        view=self.view
        self.assertNotIn('●',self.screen())
        with tempfile.TemporaryDirectory() as directory, patch.object(w,'DATA',Path(directory)), \
                patch.object(w,'xray',return_value='xray'), patch.object(w,'require_free_proxy_ports'), \
                patch.object(w,'wait_for_listener'), patch.object(w.subprocess,'Popen') as launch, \
                patch.object(w,'save'), patch.object(w,'stop_process') as stop:
            view.toggle()
            view.move('end',10)
            self.assertIn('Paris ●',self.screen())
            self.assertIn('› Berlin',self.screen())
            view.toggle()
            self.assertIn('› Berlin ●',self.screen())
            self.assertEqual(self.state['selected'],1)
            view.toggle()
            self.assertNotIn('●',self.screen())
            self.assertEqual(launch.call_count,2)
            self.assertEqual(stop.call_count,2)
            self.assertFalse(list(Path(directory).iterdir()))

    def test_scan_moves_fastest_to_end_without_moving_focus_or_connection(self):
        view=self.view
        view.process=Mock()
        view.process.poll.return_value=None
        view.monitor=w.ProxyMonitor(self.state,'xray')
        view.move('down',10)
        self.assertEqual(view.cursor,2)
        view.monitor.full=0
        with patch.object(w,'probe_http',return_value=30), patch.object(w,'probe_node',side_effect=lambda n,b,scan: {'Berlin':-1,'Oslo':250}[n['name']]), patch.object(w,'save'):
            view.tick()
            w.concurrent.futures.wait(view.scan.jobs,timeout=2)
            view.tick()
        self.assertEqual(view.order,[1,2,0])
        self.assertEqual(view.active,0)
        self.assertEqual(view.cursor,2)
        self.assertIn('› Oslo',self.screen())
        self.assertIn('Paris ●',self.screen())
        self.assertIsNone(view.scan)

    def test_narrow_terminal_scrolls_and_sanitizes_subscription_names(self):
        nodes=self.state['nodes']
        nodes.extend(dict(name='Server '+str(i),ping=i+1) for i in range(50))
        nodes[-50]['name']='\x1b[2J東京'*20
        self.view.reorder()
        self.view.move('end',5)
        text=self.screen(43,15)
        self.assertIn('› [2J東京',text)
        self.assertNotIn('\x1b',text)
        self.assertNotIn('Server 49',text)
        self.assertLessEqual(max(map(ui.cells,text.splitlines())),43)
        self.assertEqual(len(text.splitlines()),15)

    def test_refresh_preserves_active_subscription_and_cursor_independently(self):
        state=self.state
        one,two='https://one.example','https://two.example'
        paris,berlin=state['nodes'][:2]
        paris['source']=two
        berlin['source']=one
        state['sources']=[one,two]
        self.view.process=Mock()
        self.view.cursor=1
        def download(source):
            links=[berlin,paris] if source==one else [paris]
            return '\n'.join(n['link'] for n in links).encode()
        with patch.object(w,'download',side_effect=download), patch.object(w,'save'):
            self.view.prompt('u')
        self.assertEqual(self.view.active,2)
        self.assertEqual(self.view.cursor,0)
        self.assertEqual(state['nodes'][self.view.active]['source'],two)

    def test_tun_screen_accepts_enter_without_starting_a_scan(self):
        process=Mock()
        process.poll.return_value=None
        view=w.Dashboard(self.state,tunnel=process)
        with patch.object(ui,'screen',return_value=w.ExitStack()), patch.object(ui,'paint'), \
                patch.object(ui,'read_key',side_effect=['r','enter']), patch.object(w,'Scan') as scan:
            view.run(ui)
            scan.assert_not_called()

class FailoverTests(unittest.TestCase):
    def test_selects_fastest_working_alternative(self):
        state={'selected':0,'nodes':[{'ping':700},{'ping':-1},{'ping':300},{'ping':200}]}
        self.assertEqual(w.best_alternative(state,700),3)
        self.assertEqual(w.best_alternative(state,-1),3)
        self.assertIsNone(w.best_alternative(state,100))

    def test_categories_keep_subscription_identity(self):
        sources=['https://one.example/sub/secret','https://two.example/sub/secret']
        state={'sources':sources,'source_names':{sources[1]:'Friends'}}
        self.assertEqual(w.category(state,{'source':sources[0]}),(0,'Subscription 1 (one.example)'))
        self.assertEqual(w.category(state,{'source':sources[1]}),(1,'Friends'))

if __name__ == '__main__': unittest.main()
