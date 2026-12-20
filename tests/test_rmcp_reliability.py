"""Regression tests using local files and simulated node responses only."""
import base64
import hashlib
import multiprocessing as mp
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import rmcp


def _response(chunk, source, eof):
    return {'ok': True, 'result': {
        'data_b64': base64.b64encode(chunk).decode(), 'eof': eof,
        'total_size': len(source), 'mtime': 1,
        'sha256': hashlib.sha256(source).hexdigest() if eof else '',
    }}


def _writer(dst, waiting, resume, result):
    def chunks(*args, **kwargs):
        yield _response(b'aa', b'aacc', False)
        waiting.set()
        if not resume.wait(15):
            raise TimeoutError('second writer did not finish')
        yield _response(b'cc', b'aacc', True)

    with patch.object(rmcp, 'send_action', side_effect=chunks()):
        result.put(rmcp._cli_download('node', 'a', dst))


class Reliability(unittest.TestCase):
    def test_competing_download_cannot_corrupt_success(self):
        ctx = mp.get_context('spawn')
        waiting, resume, result = ctx.Event(), ctx.Event(), ctx.Queue()
        with tempfile.TemporaryDirectory() as folder:
            dst = Path(folder) / 'out'
            proc = ctx.Process(target=_writer, args=(str(dst), waiting, resume, result))
            proc.start()
            try:
                self.assertTrue(waiting.wait(10))
                with patch.object(rmcp, 'send_action', return_value=_response(b'bbbb', b'bbbb', True)):
                    second = rmcp._cli_download('node', 'b', str(dst))
                if not second:
                    self.assertEqual(dst.read_bytes(), b'bbbb')
            finally:
                resume.set()
                proc.join(10)
                if proc.is_alive():
                    proc.terminate()
                    proc.join()
            self.assertEqual(proc.exitcode, 0)
            first = result.get(timeout=2)
            self.assertFalse(first and second)
            self.assertEqual(dst.read_bytes(), b'bbbb' if not second else b'aacc')

    def refresh(self, **fields):
        peer = {'version': 'old', 'capabilities': ['exec_shell']}
        state = {'peers': {'node': peer}, 'routes': {}}
        with patch.object(rmcp, '_is_local_target', return_value=False), \
                patch.object(rmcp, 'load_topology_state', return_value=state), \
                patch.object(rmcp, 'save_topology_state'):
            rmcp._maybe_refresh_target_capabilities('node', {'ok': True, 'result': fields}, state)
        return state['peers']['node']

    def test_same_capabilities_new_version(self):
        self.assertEqual(self.refresh(version='new', capabilities=['exec_shell'])['version'], 'new')

    def test_changed_version_missing_capabilities(self):
        self.assertNotIn('exec_shell', self.refresh(version='legacy').get('capabilities') or [])

    def test_ordinary_response_keeps_capabilities(self):
        self.assertEqual(self.refresh(exit_code=0)['capabilities'], ['exec_shell'])

    def test_empty_capabilities_revoke_support(self):
        self.assertEqual(self.refresh(capabilities=[])['capabilities'], [])

    def test_resume_integrity(self):
        import json
        with tempfile.TemporaryDirectory() as folder:
            dst = Path(folder) / 'file'
            dst.write_bytes(b'old')
            def fetch(*responses, resume=True):
                with patch.object(rmcp, 'send_action', side_effect=responses) as send:
                    code = rmcp._cli_download('node','a',str(dst),resume=resume)
                    return code, [call.args[2]['offset'] for call in send.call_args_list]
            full = _response(b'ab',b'ab',True)
            for digest in ('', 'bad'):
                wrong = _response(b'ab',b'ab',True)
                wrong['result']['sha256'] = digest
                self.assertEqual(fetch(wrong)[0],1)
                self.assertEqual(dst.read_bytes(),b'old')
            for case in ('resume','changed','broken','fresh'):
                self.assertEqual(fetch(_response(b'a',b'ab',False),{'ok':False})[0],1)
                if case == 'resume':
                    self.assertEqual(fetch(_response(b'b',b'ab',True)),(0,[1]))
                elif case == 'changed':
                    self.assertEqual(fetch(_response(b'xy',b'axy',True),full),(0,[1,0]))
                else:
                    if case == 'broken':
                        meta = Path(str(dst)+'.rmcp.part.meta')
                        meta.write_text(json.dumps(dict(json.loads(meta.read_text()),total_size='oops')))
                    self.assertEqual(fetch(full,resume=case!='fresh'),(0,[0]))
                self.assertEqual(dst.read_bytes(),b'ab')

    def test_route_refresh_on_disk(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(rmcp,'_router_file',return_value=Path(folder)/'router.json'):
            topo = rmcp.load_topology_state()
            topo['routes']['remote'] = dict(explicit=True,next_hop='via',default_shell='bash',code_hash='abc',capabilities=['exec_shell'])
            rmcp.save_topology_state(topo)
            rmcp._learn_route('remote','via',dict(code_hash='xyz'))
            topo = rmcp.load_topology_state()
            self.assertFalse(rmcp._target_supports_exec_shell('remote',topo))
            self.assertTrue(topo['routes']['remote']['explicit'])
            self.assertEqual(rmcp._resolve_effective_shell('','remote',topo),'bash')
            rmcp._learn_route('remote','via',dict(capabilities=['exec_shell']))
            self.assertTrue(rmcp._target_supports_exec_shell('remote',rmcp.load_topology_state()))
            rmcp._learn_route('remote','via',dict(capabilities=[]))
            self.assertEqual(rmcp.load_topology_state()['routes']['remote']['capabilities'],[])

    def test_execution_stages(self):
        import subprocess
        for target, error, stage in [('rmcp._build_shell_exec_plan', FileNotFoundError('private'), 'prepare'),
                                     ('rmcp.subprocess.Popen', PermissionError('private'), 'launch')]:
            with patch(target, side_effect=error):
                result = rmcp._run_local_exec('private')
                self.assertEqual((result['stage'],result['process_state']), (stage,'not_started'))
                self.assertNotIn('private',str(result))
        with patch('rmcp.subprocess.Popen') as spawn:
            child = spawn.return_value
            child.communicate.side_effect = [subprocess.TimeoutExpired('private', 1), (b'',b'')]
            result = rmcp._run_local_exec('private',timeout=1)
            self.assertEqual((result['stage'],result['exit_code'],result['process_state']),('timeout',124,'direct_child_stopped'))
            child.kill.assert_called_once()
        if not rmcp.IS_WINDOWS:
            result = rmcp._run_local_exec('printf abc; printf xyz >&2; exit 7')
            self.assertEqual((result['stdout'],result['stderr'],result['exit_code'],result['stage']),('abc','xyz',7,'command'))
            self.assertEqual(result['cwd'],str(Path.cwd()))

    def test_interrupted_delivery(self):
        import io
        for error,code in [(ConnectionError('private'),1),(KeyboardInterrupt(),130),({'ok':False,'error':'private'},1)]:
            with patch.object(rmcp,'send_action',side_effect=[error]) as send, patch('sys.stderr',new_callable=io.StringIO) as log:
                self.assertEqual(rmcp._exec_remote_shell('node','private',{}),code)
                send.assert_called_once()
                self.assertIn('process=unknown',log.getvalue())
                self.assertNotIn('private',log.getvalue())

    def test_script_disappears(self):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / 'example.cmd'
            def plan(**kw):
                script.touch()
                kw['tmp_files'].append(script)
                return ['cmd'], False, None, False
            def finish(**kw):
                self.assertEqual(script.resolve(), Path(folder).resolve() / 'example.cmd')
                script.unlink()
                return b'', b'missing'
            with patch.object(rmcp, '_build_shell_exec_plan', side_effect=plan), patch.object(rmcp.subprocess, 'Popen') as spawn:
                spawn.return_value.communicate.side_effect = finish
                spawn.return_value.returncode = 1
                res = rmcp._run_local_exec('example', shell='cmd')
            self.assertEqual((res['stage'], res['actual_shell'], res['stderr']), ('script_missing', 'cmd', 'missing'))

    def test_immediate_reply(self):
        # A send can drain the inbox before the next poll. No real network or timing dependency.
        from unittest.mock import Mock
        client = Mock()
        client.headers = {'Sec-WebSocket-Key': 'test'}
        def route(env):
            frames = []
            if env['params'].get('payload_b64'):
                frames.append({'opcode': 1, 'payload_b64': base64.b64encode(b'reply').decode()})
            return {'ok': True, 'result': {'frames': frames}}
        with patch.object(rmcp, 'route_envelope', side_effect=route), \
                patch.object(rmcp, 'ws_read_frame', side_effect=[(1,b'query'), None]):
            rmcp.MeshGatewayHandler._handle_ws_tunnel(client, 'self', 'echo', '/')
        client.connection.sendall.assert_called_once_with(rmcp.ws_encode_frame(b'reply', opcode=1, masked=False))

    def test_win_cmd_fileless_plan_and_rejections(self):
        with patch.object(rmcp, 'IS_WINDOWS', True), \
                patch.object(rmcp, '_ensure_win_utf8_console', return_value=True), \
                patch.object(rmcp, 'load_topology_state', return_value={'shells': {}}):
            # Normal single-line command: fileless, grouped, zero temp files
            tmp_files = []
            cmd, use_shell, stdin_b, strip_nl = rmcp._build_shell_exec_plan(
                'for %i in (1 2) do @echo %i\n', None, None, 'abc', '__PWD__', tmp_files
            )
            self.assertEqual(tmp_files, [])
            self.assertIsInstance(cmd, str)
            self.assertTrue(cmd.startswith('cmd.exe /d /s /c "(for %i in (1 2) do @echo %i)&'))
            self.assertFalse(use_shell)
            self.assertIsNone(stdin_b)
            self.assertTrue(strip_nl)

            # Quoted unmatched ')' stays safely grouped; bare unmatched ')' or rem skips grouping
            self.assertTrue(rmcp._cmd_can_group('echo "a ) b"'))
            self.assertFalse(rmcp._cmd_can_group('echo )'))
            self.assertFalse(rmcp._cmd_can_group('echo hi & rem secret'))
            self.assertFalse(rmcp._cmd_can_group(':: comment'))

            # Multi-line cmd rejected without creating temp files or leaking command text
            res = rmcp._run_local_exec('echo SECRET_LINE_1\necho SECRET_LINE_2')
            self.assertEqual((res['stage'], res['process_state'], res['exit_code']), ('prepare', 'not_started', -1))
            self.assertIn('--shell powershell', res['stderr'])
            self.assertNotIn('SECRET_LINE', res['stderr'])

            # Overlong cmd rejected without creating temp files or leaking command text
            huge = 'echo ' + ('X' * 8500)
            res = rmcp._run_local_exec(huge)
            self.assertEqual((res['stage'], res['process_state'], res['exit_code']), ('prepare', 'not_started', -1))
            self.assertIn('too long', res['stderr'])
            self.assertIn('--shell powershell', res['stderr'])
            self.assertNotIn('XXXX', res['stderr'])

            # Trailing unescaped caret rejected
            res = rmcp._run_local_exec('echo SECRET_CARET^')
            self.assertEqual((res['stage'], res['process_state'], res['exit_code']), ('prepare', 'not_started', -1))
            self.assertNotIn('SECRET_CARET', res['stderr'])

    def test_powershell_fileless_utf8_stdin_and_legacy_fallback(self):
        with patch.object(rmcp, 'load_topology_state', return_value={'shells': {}}):
            for sh_name in ('powershell', 'pwsh'):
                tmp_files = []
                big_script = 'Write-Output "你好"\n# ' + ('a' * 40000)
                cmd, use_shell, stdin_b, strip_nl = rmcp._build_shell_exec_plan(
                    big_script, sh_name, None, 'abc', '__PWD__', tmp_files
                )
                self.assertEqual(tmp_files, [])
                self.assertFalse(use_shell)
                self.assertTrue(strip_nl)
                self.assertNotIn('-EncodedCommand', cmd)
                self.assertIn('-Command', cmd)
                self.assertIn('OpenStandardInput', cmd[-1])
                decoded = stdin_b.decode('utf-8')
                self.assertIn('你好', decoded)
                self.assertIn('__PWD__:', decoded)

            # Custom ps_encoded overlong rejects instead of writing temp .ps1
            ps_enc_spec = {'argv': ['powershell.exe', '-NoProfile', '-EncodedCommand'], 'mode': 'ps_encoded'}
            res = rmcp._run_local_exec('Write-Output "SECRET_PS"\n' + ('#' * 15000), shell='custom_ps', shell_spec=ps_enc_spec)
            self.assertEqual((res['stage'], res['process_state'], res['exit_code']), ('prepare', 'not_started', -1))
            self.assertIn('too long', res['stderr'])
            self.assertNotIn('SECRET_PS', res['stderr'])

            # Legacy remote wrapper still supports short powershell and rejects overlong
            wrapped = rmcp._wrap_command_for_legacy_remote('Get-Date', 'powershell', rmcp.BUILTIN_SHELLS['powershell'], True, 'old-node')
            self.assertIn('-EncodedCommand', wrapped)
            with self.assertRaises(ValueError):
                rmcp._wrap_command_for_legacy_remote('#' * 15000, 'powershell', rmcp.BUILTIN_SHELLS['powershell'], True, 'old-node')

    def test_crlf_marker_stripping_and_devnull_stdin(self):
        import subprocess
        cases = [
            (b'abc\r\n__PWD__:C:\\NewDir\r\n', 'abc', 'C:\\NewDir'),
            (b'abc\r\n\r\n__PWD__:C:\\NewDir\r\n', 'abc\r\n', 'C:\\NewDir'),
            (b'\r\n__PWD__:C:\\NewDir\r\n', '', 'C:\\NewDir'),
            (b'abc\r\n\n__PWD__:C:\\NewDir\r\n', 'abc\r\n', 'C:\\NewDir'),
        ]
        for raw_out, expected_out, expected_cwd in cases:
            def plan(**kw):
                return 'cmd.exe /d /s /c "echo"', False, None, True
            with patch.object(rmcp, '_build_shell_exec_plan', side_effect=plan), \
                    patch.object(rmcp.subprocess, 'Popen') as spawn:
                spawn.return_value.communicate.return_value = (raw_out.replace(b'__PWD__', b'__RMCP_PWD_000000000000__'), b'')
                spawn.return_value.returncode = 0
                with patch('secrets.token_hex', return_value='000000000000'):
                    res = rmcp._run_local_exec('echo', shell='cmd')
                self.assertEqual(spawn.call_args.kwargs['stdin'], subprocess.DEVNULL)
                self.assertEqual(res['stdout'], expected_out)
                self.assertEqual(res['cwd'], expected_cwd)
