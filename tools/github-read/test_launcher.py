import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


LAUNCHER = Path(__file__).with_name('mitomein-read')


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.config = self.root / 'config'
        self.config.mkdir()
        self.registry = {
            'owner': 'example', 'organizationId': 11, 'installationId': 22,
            'repositories': {'project': 33}, 'session': 'read-only',
        }
        self.save_registry()
        self.log = self.root / 'log.json'
        self.request = self.root / 'request.json'
        self.tool_log = self.root / 'tool.json'
        self.fake('mitomein', f'''
import json, os, pathlib, subprocess, sys
args = sys.argv[1:]
assert os.environ['XDG_RUNTIME_DIR'] == {str(self.root / 'runtime')!r}
assert not any(key.startswith(('GH_', 'GITHUB_', 'GIT_')) for key in os.environ)
pathlib.Path({str(self.log)!r}).write_text(json.dumps(args))
request = args[args.index('--request') + 1]
pathlib.Path({str(self.request)!r}).write_text(pathlib.Path(request).read_text())
env = dict(os.environ, GH_TOKEN='synthetic-issued-token')
sys.exit(subprocess.call(args[args.index('--') + 1:], env=env))
''')
        for tool in ('git', 'gh'):
            self.fake(tool, f'''
import json, os, pathlib, sys
pathlib.Path({str(self.tool_log)!r}).write_text(json.dumps({{
    'tool': {tool!r}, 'args': sys.argv[1:], 'env': dict(os.environ),
    'cwd': os.getcwd(),
    'gh_config_exists': pathlib.Path(os.environ['GH_CONFIG_DIR'], 'hosts.yml').exists(),
}}))
sys.exit(0)
''')
        self.home = self.root / 'home'
        self.home.mkdir()
        (self.home / '.gitconfig').write_text('[credential]\n helper = malicious\n')
        self.env = {
            'PATH': str(self.bin) + os.pathsep + os.defpath,
            'HOME': str(self.home), 'GH_TOKEN': 'synthetic-ambient',
            'GITHUB_TOKEN': 'synthetic-ambient', 'GH_DEBUG': 'api',
            'GIT_TRACE': '1', 'GIT_CONFIG_COUNT': '1',
            'GIT_CONFIG_KEY_0': 'http.extraHeader',
            'GIT_CONFIG_VALUE_0': 'Authorization: synthetic-ambient',
            'HTTPS_PROXY': 'http://untrusted.invalid',
            'XDG_RUNTIME_DIR': str(self.root / 'runtime'),
        }

    def fake(self, name, source):
        path = self.bin / name
        path.write_text('#!' + sys.executable + '\n' + source)
        path.chmod(0o700)

    def save_registry(self):
        (self.config / 'repositories.json').write_text(json.dumps(self.registry))

    def run_launcher(self, *args):
        return subprocess.run(
            [sys.executable, str(LAUNCHER), '--config-dir', str(self.config),
             '--repo', 'example/project', '--', *args],
            env=self.env, capture_output=True, text=True, timeout=10,
        )

    def test_gh_read_is_scoped_and_isolated(self):
        result = self.run_launcher('gh', 'api', 'repos/example/project/contents/README.md')
        self.assertEqual(result.returncode, 0, result.stderr)
        request = json.loads(self.request.read_text())
        self.assertEqual(request['github'], {
            'installationId': 22, 'organizationId': 11, 'repositoryIds': [33],
            'permissions': {'metadata': 'read', 'contents': 'read'},
        })
        self.assertEqual(request['grantDurationSeconds'], 120)
        cli_args = json.loads(self.log.read_text())
        self.assertEqual(cli_args[:3], ['run', '--config', str(self.config / 'ojilab.json')])
        self.assertEqual(cli_args[cli_args.index('--session') + 1], 'read-only')
        tool = json.loads(self.tool_log.read_text())
        self.assertEqual(tool['tool'], 'gh')
        self.assertNotEqual(tool['env']['HOME'], str(self.home))
        self.assertFalse(tool['gh_config_exists'])
        self.assertEqual(tool['env']['GH_TOKEN'], 'synthetic-issued-token')
        for key in ('GITHUB_TOKEN', 'GH_DEBUG', 'GIT_TRACE', 'HTTPS_PROXY',
                    'GIT_CONFIG_COUNT', 'XDG_RUNTIME_DIR'):
            self.assertNotIn(key, tool['env'])
        self.assertNotIn('synthetic-issued-token', result.stdout + result.stderr + self.log.read_text())
        self.assertFalse(Path(tool['env']['HOME']).exists())

    def test_git_read_has_no_ambient_config(self):
        result = self.run_launcher('git', 'ls-remote')
        self.assertEqual(result.returncode, 0, result.stderr)
        tool = json.loads(self.tool_log.read_text())
        self.assertEqual(tool['tool'], 'git')
        self.assertEqual(tool['env']['GIT_CONFIG_NOSYSTEM'], '1')
        self.assertEqual(tool['env']['GIT_CONFIG_GLOBAL'], os.devnull)
        self.assertEqual(tool['env']['GIT_TERMINAL_PROMPT'], '0')
        self.assertIn('credential.helper=', tool['args'])
        self.assertIn('credential.useHttpPath=true', tool['args'])
        self.assertNotEqual(tool['cwd'], os.getcwd())
        self.assertNotIn('synthetic-issued-token', json.dumps(tool['args']))
        self.assertEqual(tool['args'][-1], 'https://github.com/example/project.git')

    def test_ls_remote_head_selects_the_registered_url(self):
        result = self.run_launcher('git', 'ls-remote', 'HEAD')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.tool_log.read_text())['args'][-2:],
                         ['https://github.com/example/project.git', 'HEAD'])

    def test_gh_jq_is_forwarded_as_one_argument(self):
        result = self.run_launcher('gh', 'api', 'repos/example/project/readme', '--jq', '.path')
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.tool_log.read_text())['args']
        self.assertIn('--jq', args)
        self.assertEqual(args[args.index('--jq') + 1], '.path')

    def test_helper_only_releases_to_selected_https_repository(self):
        self.fake('gh', '''
import sys
if sys.argv[1:] != ['auth', 'git-credential', 'get']:
    sys.exit(9)
assert sys.stdin.read() == 'protocol=https\\nhost=github.com\\npath=example/project.git\\n\\n'
print('username=x-access-token\\npassword=synthetic-issued-token\\n')
''')
        self.fake('git', f'''
import json, pathlib, subprocess, sys
helper = next(arg.split('=', 1)[1][1:] for arg in sys.argv if arg.startswith('credential.helper=!'))
def lookup(data, operation='get'):
    return subprocess.run(helper + ' ' + operation, shell=True, input=data, text=True, capture_output=True)
good = lookup('protocol=https\\nhost=github.com\\npath=example/project.git\\n\\n')
assert good.returncode == 0
assert 'password=synthetic-issued-token' in good.stdout
for bad in [
    'protocol=http\\nhost=github.com\\npath=example/project.git\\n\\n',
    'protocol=https\\nhost=evil.invalid\\npath=example/project.git\\n\\n',
    'protocol=https\\nhost=github.com\\npath=example/other.git\\n\\n',
    'protocol=https\\nhost=github.com:443\\npath=example/project.git\\n\\n',
    'protocol=https\\nhost=github.com\\nhost=evil.invalid\\npath=example/project.git\\n\\n',
]:
    result = lookup(bad)
    assert result.returncode != 0 and 'synthetic-issued-token' not in result.stdout + result.stderr
stored = lookup('password=synthetic-issued-token\\n\\n', 'store')
assert stored.returncode == 0 and stored.stdout == ''
pathlib.Path({str(self.tool_log)!r}).write_text('passed')
''')
        result = self.run_launcher('git', 'ls-remote')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.tool_log.read_text(), 'passed')
        self.assertNotIn('synthetic-issued-token', result.stdout + result.stderr)

    def test_rejects_unsafe_commands_before_request(self):
        commands = [
            ('gh', 'auth', 'token'), ('gh', 'api', 'user'),
            ('gh', 'api', 'repos/example/other'),
            ('gh', 'api', 'repos/example/project/../other'),
            ('gh', 'api', 'https://evil.invalid/repos/example/project'),
            ('gh', 'api', 'repos/example/project', '-X', 'POST'),
            ('gh', 'api', 'repos/example/project', '-H', 'Authorization: value'),
            ('gh', 'api', 'repos/example/project', '--jq', 'env.GH_TOKEN'),
            ('git', 'push', 'https://github.com/example/project.git'),
            ('git', '-c', 'credential.helper=evil', 'ls-remote'),
            ('git', 'ls-remote', 'https://evil.invalid/example/project.git'),
            ('git', 'clone', 'https://evil.invalid/example/project.git'),
            ('git', 'clone', 'git@github.com:example/project.git'),
            ('git', 'ls-remote', 'https://user@github.com/example/project.git'),
            ('git', 'clone', '--recurse-submodules', 'https://github.com/example/project.git'),
        ]
        for command in commands:
            with self.subTest(command=command):
                self.log.unlink(missing_ok=True)
                result = self.run_launcher(*command)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(self.log.exists())

    def test_bad_registry_fails_closed_without_echo(self):
        for key, value in [('organizationId', True), ('installationId', 0),
                           ('session', '../synthetic-secret'), ('owner', 'another')]:
            with self.subTest(key=key):
                original = self.registry[key]
                self.registry[key] = value
                self.save_registry()
                result = self.run_launcher('gh', 'api', 'repos/example/project')
                self.assertEqual(result.returncode, 2)
                self.assertNotIn('synthetic-secret', result.stderr)
                self.assertFalse(self.log.exists())
                self.registry[key] = original

    def test_default_config_directory(self):
        default = self.home / '.config' / 'mitomein'
        default.mkdir(parents=True)
        (default / 'repositories.json').write_text(json.dumps(self.registry))
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), '--repo', 'example/project', '--', 'git', 'ls-remote'],
            env=self.env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.log.read_text())
        self.assertEqual(args[args.index('--config') + 1], str(default / 'ojilab.json'))

    def test_missing_issued_token_does_not_start_tool(self):
        self.fake('mitomein', '''
import os, subprocess, sys
args = sys.argv[1:]
sys.exit(subprocess.call(args[args.index('--') + 1:], env=os.environ))
''')
        result = self.run_launcher('gh', 'api', 'repos/example/project')
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.tool_log.exists())
        self.assertNotIn('synthetic-ambient', result.stdout + result.stderr)

    def test_clone_uses_explicit_destination_and_no_templates(self):
        destination = self.root / 'checkout'
        result = self.run_launcher('git', 'clone', '--depth', '1', str(destination))
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.tool_log.read_text())['args']
        self.assertEqual(args[-7:], ['clone', '--template=', '--depth', '1', '--',
                                     'https://github.com/example/project.git', str(destination)])

    def test_cli_denial_does_not_start_tool(self):
        self.fake('mitomein', 'import sys\nsys.exit(4)\n')
        result = self.run_launcher('gh', 'api', 'repos/example/project')
        self.assertEqual(result.returncode, 4)
        self.assertFalse(self.tool_log.exists())

    def test_tool_failure_is_propagated(self):
        self.fake('gh', 'import sys\nsys.exit(7)\n')
        result = self.run_launcher('gh', 'api', 'repos/example/project')
        self.assertEqual(result.returncode, 7)


if __name__ == '__main__':
    unittest.main()
