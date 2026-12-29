import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import autostart
import background
import waybridge as w


class BackgroundTests(unittest.TestCase):
    def test_after_reboot_discard_stale_session_without_contacting_old_port(self):
        with tempfile.TemporaryDirectory() as directory:
            data=Path(directory)
            background.publish(data,12345,'old')
            with patch.object(socket,'create_connection',side_effect=socket.timeout) as connect:
                self.assertIsNone(background.attach(data))
                connect.assert_not_called()
            self.assertFalse((data/'.waybridge-session').exists())

    def test_timeout_with_live_owner_keeps_session_and_does_not_spawn(self):
        with tempfile.TemporaryDirectory() as directory:
            data=Path(directory)
            with background.owner(data) as claimed:
                self.assertTrue(claimed)
                background.publish(data,12345,'live')
                with patch.object(socket,'create_connection',side_effect=socket.timeout), \
                        patch.object(background,'spawn') as spawn:
                    with self.assertRaisesRegex(ValueError,'running Waybridge'):
                        background.start('waybridge.py',data)
                    spawn.assert_not_called()
                self.assertTrue((data/'.waybridge-session').exists())

    def test_partial_results_on_attach_live_sort_and_cancel_over_control_socket(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(w,'DATA',Path(directory)), \
                patch.object(w,'STATE',Path(directory)/'state.json'), patch.object(w,'LEGACY_DATA',None):
            nodes=[dict(name=name,link=name,ping=ping) for name,ping in [('A',100),('B',80),('C',50)]]
            w.save(dict(w.load(),nodes=nodes,auto_switch=True,last_scan=123))
            worker=w.Dashboard(w.load())
            worker.process=Mock()
            worker.process.poll.return_value=None
            worker.monitor=w.ProxyMonitor(worker.state,'fake')
            worker.monitor.full=0
            jobs=[w.concurrent.futures.Future() for _ in nodes]
            with patch.object(w.concurrent.futures.ThreadPoolExecutor,'submit',side_effect=jobs):
                worker.tick()
            jobs[1].set_result(20)
            worker.tick()
            left,right=socket.socketpair()
            with left,right:
                client=background.Channel(left)
                server=background.Channel(right)
                thread=threading.Thread(target=worker.serve,args=(server,),daemon=True)
                thread.start()
                view=w.Dashboard(w.load(),use_worker=True)
                try:
                    view.attach(client)
                    self.assertEqual(view.order,[0,2,1])
                    jobs[0].set_result(-1)
                    view.tick()
                    self.assertEqual(view.state['nodes'][0]['ping'],-1)
                    self.assertEqual(view.scan.progress(),[2,3])
                    view.stop_scan()
                    view.tick()
                    self.assertTrue(jobs[2].cancelled())
                    self.assertIsNone(view.scan)
                    self.assertEqual(view.active,0)
                    self.assertGreater(view.monitor.full,time.monotonic()+590)
                    self.assertEqual([n['ping'] for n in w.load()['nodes']],[-1,20,50])
                    self.assertEqual(w.load()['last_scan'],123)
                finally:
                    view.disconnect()
                    thread.join(2)
                    server.close()
                self.assertFalse(thread.is_alive())

    def test_detach_reattach_and_stop_keep_one_running_proxy(self):
        with tempfile.TemporaryDirectory() as directory:
            data=Path(directory)
            with patch.object(w,'DATA',data), patch.object(w,'STATE',data/'state.json'), \
                    patch.object(w,'LEGACY_DATA',None), patch.object(w,'xray',return_value='fake'), \
                    patch.object(w,'require_free_proxy_ports'), patch.object(w,'wait_for_listener'), \
                    patch.object(w.subprocess,'Popen') as launch, patch.object(w,'stop_process') as stop:
                launch.return_value.poll.return_value=None
                link='vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls'
                state=dict(w.load(),nodes=[dict(name='Demo',link=link,ping=30)])
                w.save(state)
                worker=w.Dashboard(w.load())
                thread=threading.Thread(target=background.serve,args=(data,worker),daemon=True)
                thread.start()
                endpoint=data/'.waybridge-session'
                for _ in range(100):
                    if endpoint.exists(): break
                    time.sleep(.02)
                self.assertTrue(endpoint.exists())
                if os.name=='posix': self.assertEqual(endpoint.stat().st_mode & 0o777,0o600)
                first=w.Dashboard(w.load(),use_worker=True)
                first.connect(0)
                due=first.monitor.full
                first.disconnect(detach=True)
                stop.assert_not_called()
                second=w.Dashboard(w.load(),use_worker=True)
                second.attach(background.attach(data))
                self.assertEqual(second.active,0)
                self.assertEqual(second.monitor.full,due)
                self.assertEqual(launch.call_count,1)
                second.disconnect()
                thread.join(3)
                self.assertFalse(thread.is_alive())
                stop.assert_called_once_with(launch.return_value)
                self.assertFalse(endpoint.exists())

    def test_stale_session_is_replaced_only_by_lock_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            data=Path(directory)
            with background.owner(data) as claimed:
                self.assertTrue(claimed)
                background.publish(data,12345,'test')
                with background.owner(data) as second:
                    self.assertFalse(second)
                self.assertTrue((data/'.waybridge-session').exists())
            self.assertFalse((data/'.waybridge-session').exists())


class AutostartTests(unittest.TestCase):
    def setUp(self):
        self.data=Path.home()/'App Data'
        self.script=self.data/'waybridge.py'

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux crontab')
    def test_repeated_enable_and_disable_preserve_other_cron_jobs(self):
        other=b'30 5 * * * /usr/bin/true\n'
        jobs=other
        def crontab(args,**kwargs):
            nonlocal jobs
            if args==['crontab','-l']: return Mock(returncode=0,stdout=jobs)
            self.assertEqual(args,['crontab','-'])
            jobs=kwargs['input']
        with patch.object(subprocess,'run',side_effect=crontab), patch.dict(os.environ,WAYBRIDGE_HOME=str(self.data)):
            autostart.configure(self.data,self.script,True)
            autostart.configure(self.data,self.script,True)
            self.assertTrue(jobs.startswith(other))
            self.assertEqual(jobs.count(b'@reboot'),1)
            self.assertIn(b'background --home',jobs)
            autostart.configure(self.data,self.script,False)
            self.assertEqual(jobs,other)

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux crontab')
    def test_cannot_read_crontab_does_not_replace_it(self):
        with patch.object(subprocess,'run',return_value=Mock(returncode=1,stderr=b'Permission denied')) as run:
            with self.assertRaises(ValueError): autostart.configure(self.data,self.script,True)
            run.assert_called_once()

    def test_windows_uses_current_user_and_windowless_python(self):
        reg=Mock()
        from unittest.mock import MagicMock
        reg.CreateKey.return_value=MagicMock()
        with patch.dict(sys.modules,winreg=reg), patch.object(autostart.os,'name','nt'), \
                patch.object(autostart,'Path',type(self.data)):
            autostart.configure(self.data,self.script,True)
            self.assertIn('pythonw.exe',reg.SetValueEx.call_args.args[-1])
            self.assertIn('background',reg.SetValueEx.call_args.args[-1])
            autostart.configure(self.data,self.script,False)
            self.assertEqual(reg.SetValueEx.call_args.args[1],reg.DeleteValue.call_args.args[1])
            self.assertEqual(reg.CreateKey.call_args.args[0],reg.HKEY_CURRENT_USER)

    def test_macos_uses_one_shot_login_item(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(sys,'platform','darwin'), \
                patch.object(Path,'home',return_value=Path(directory)), patch.object(subprocess,'run') as command, \
                patch.object(autostart,'os',wraps=os) as platform_os:
            platform_os.name='posix'
            platform_os.environ=os.environ
            autostart.configure(self.data,self.script,True)
            self.assertEqual(command.call_args_list[0].args[0][0],'osacompile')
            self.assertIn('make login item',command.call_args.kwargs['input'])
            autostart.configure(self.data,self.script,False)
            self.assertNotIn('make login item',command.call_args.kwargs['input'])
