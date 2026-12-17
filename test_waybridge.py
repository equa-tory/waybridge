import base64
import gzip
import os
import subprocess
import socket
import sys
import tempfile
import urllib.error
from pathlib import Path
from unittest.mock import patch, MagicMock, Mock
import unittest
import waybridge as w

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
        state={'listen':'127.0.0.1','socks':2080,'http':2081,'ping_limit':500,'check_interval':60,'auto_switch':True,'start_connect':True,'start_tun':False}
        with patch('builtins.input',side_effect=['8','0']), patch.object(w,'save'):
            w.settings_menu(state)
        self.assertTrue(state['start_tun'])
        self.assertFalse(state['start_connect'])
        with patch.object(w,'load',return_value=state), patch.object(w,'connect_tun') as connect, patch.object(w,'menu'), patch.object(sys,'argv',['waybridge.py']):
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
            with patch.object(w,'DATA',data), patch.object(w,'STATE',data/'state.json'):
                state=w.load()
                state['nodes']=[{'name':'Франция 🇫🇷','link':BASE+'type=tcp','transport':'raw','security':'none'}]
                w.save(state)
                self.assertEqual(w.load()['nodes'][0]['name'],'Франция 🇫🇷')
            env=dict(os.environ,WAYBRIDGE_HOME=directory,PYTHONIOENCODING='cp1252')
            result=subprocess.run([sys.executable,str(Path(w.__file__)),'list'],env=env,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)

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
