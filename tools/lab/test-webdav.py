"""Local Linux integration: python3 -m copyparty, curl, openssl, native ctl/admin and a signed build.
Run: python3 tools/lab/test-webdav.py <bin-dir> <directory containing mi-lumruri/ and mitt-mod-*.tar>
"""
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def test(root, binaries, build):
    data = root / 'data/mi-lumruri'
    etc = data / 'etc'
    ram = root / 'tmp/mi-lumruri'
    run = ram / 'run'
    disk = root / 'disk'
    for d in (etc, data / 'keys', run, disk, ram / 'bin', ram / 'log', ram / 'scripts'):
        d.mkdir(parents=True, exist_ok=True)
    for name in ('mi-tt-ctl', 'mi-tt-admin'):
        (ram / 'bin' / name).symlink_to(binaries / name)
    pkg = build / 'mi-lumruri'
    for script in ('mitt-lib.sh', 'mitt-module.sh'):
        shutil.copy(ROOT / 'package/scripts' / script, ram / 'scripts' / script)
    shutil.copy(pkg / 'payload/scripts/modules.json', ram / 'scripts/modules.json')
    shutil.copy(ram / 'scripts/modules.json', run / 'modules-catalog.json')
    (data / 'keys/release.pub').write_text(json.loads((pkg / 'manifest.json').read_text())['pubkey'])
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    cert, key = root / 'cert.pem', root / 'key.pem'
    sp.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=nas.test', '-addext', 'subjectAltName=DNS:nas.test',
            '-keyout', key, '-out', cert], check=True, stderr=sp.DEVNULL)
    password = secrets.token_hex(16)
    cfg = etc / 'webdav.json'
    settings = dict(url=f'https://nas.test:{port}/router', ip='127.0.0.1', user='router', password=password)
    env = dict(os.environ, HOME=str(root), CURL_CA_BUNDLE=str(cert), MITT_ROOT=str(root),
               MITT_QUIET='1', MITT_CURL='false')
    conf = root / 'copyparty.conf'
    conf.write_text(f'[accounts]\n  router: {password}\n[/router]\n  {disk}\n  accs:\n    rwmd: router\n')
    ctl = ram / 'bin/mi-tt-ctl'
    origin = 'https://router.test'
    cgi = dict(env, MI_TT_CONFIG=str(etc / 'config.json'), MI_TT_AUTH_DIR=str(etc / 'auth'),
               MI_TT_RUN_DIR=str(run), MI_TT_SESSION_DIR=str(ram / 'sessions'), MI_TT_ALLOWED_ORIGINS=origin,
               HTTP_ORIGIN=origin, HTTPS='on', HTTP_SEC_FETCH_SITE='same-origin', CONTENT_TYPE='application/json')
    shutil.copy(ROOT / 'fixtures/config.valid.json', etc / 'config.json')
    pw = secrets.token_hex(16)
    sp.run([ram / 'bin/mi-tt-admin', 'auth', 'init', '--stdin'], input=f'{pw}\n{pw}\n'.encode(),
           env=cgi, stdout=sp.DEVNULL, check=True)

    def api(path, body=None, status=200):
        raw = json.dumps(body).encode() if body is not None else b''
        out = sp.check_output([ctl, 'cgi'], input=raw,
                              env=dict(cgi, PATH_INFO=path, REQUEST_METHOD='POST' if raw else 'GET',
                                       CONTENT_LENGTH=str(len(raw))))
        headers, result = out.split(b'\r\n\r\n')
        assert password.encode() not in out
        assert headers.startswith(f'Status: {status} '.encode()), json.loads(result).get('error')
        for line in headers.decode().splitlines():
            if line.startswith('Set-Cookie: __Host-mitt_sess='):
                cgi['HTTP_COOKIE'] = line.split(' ', 1)[1].split(';')[0]
        return json.loads(result)

    api('/storage/webdav', settings, 401)
    cgi['HTTP_X_MITT_CSRF'] = api('/auth/login', dict(password=pw))['csrf']
    history = [ctl, 'webdav', cfg, 'history', run, '1']
    archive = next(build.glob('mitt-mod-tgws-*.tar'))
    binary = ram / 'mod/tgws/tgws'

    def module(action, fallback=False, target='webdav', ok=True):
        (run / 'module.request.run').write_text(json.dumps(dict(action=action, name='tgws', dir=target)))
        res = sp.run(['sh', ROOT / 'package/scripts/mitt-module.sh'],
                     env=dict(env, MITT_MODULE_DIR=str(build) if fallback else ''), timeout=30)
        assert (res.returncode == 0) == ok, (run / 'module.json').read_text()
        if ok:
            assert binary.is_file() and json.loads((run / 'modules-state.json').read_text())['tgws']['state'] == 'ok'

    with sp.Popen([sys.executable, '-m', 'copyparty', '-i', '127.0.0.1', '-p', str(port),
                   '--https-only', '--cert', cert, '--certkey', key, '--no-thumb', '--wram', '-c', conf],
                  cwd=root, env=env, stdout=sp.DEVNULL, stderr=sp.DEVNULL) as server:
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError('Copyparty could not start')
                with socket.socket() as s:
                    if not s.connect_ex(('127.0.0.1', port)):
                        break
                time.sleep(.1)
            api('/storage/webdav', settings)
            assert cfg.stat().st_mode & 0o777 == 0o600
            assert api('/storage')['storage']['webdav']['url'] == settings['url']
            api('/storage/webdav', dict(settings, password=''))
            api('/storage/webdav', dict(settings, password='', url='https://invalid.test'), 422)
            assert not list(disk.glob('mitt-test-*'))
            print('PASS authenticated CGI probe, secret isolation and credential reuse')
            module('install', True)
            assert (disk / archive.name).read_bytes() == archive.read_bytes()
            (run / 'apply.request').unlink()
            shutil.rmtree(binary.parent)
            sp.run(['sh', '-c', '. "$1"; modules_prepare; webdav_restore; wait', 'test',
                    ram / 'scripts/mitt-lib.sh'], env=env, check=True, timeout=30)
            assert binary.is_file() and (run / 'apply.request').exists()
            api('/storage/webdav', dict(settings, url=settings['url'] + '/other'), 409)
            module('install', target='/mnt/usb-test/mi-lumruri-modules/tgws')
            module('install')
            print('PASS signed module upload and cold start without GitHub')
            (disk / archive.name).write_bytes(b'x' * archive.stat().st_size)
            module('restore', ok=False)
            assert binary.is_file()
            module('restore', True)
            print('PASS corrupt archive rejected, fallback accepted')
            day = int(time.time()) // 86400 * 86400
            def snapshot(n):
                return json.dumps(dict(days=[dict(t=day, wan=n, vpn=n, dev={})]))
            remote = disk / 'traffic-days.json'
            remote.write_text(snapshot(100))
            delta = run / 'webdav-days.json'
            for n in (10, 10, 20):
                delta.write_text(snapshot(n))
                sp.run(history, env=env, check=True)
                assert json.loads(remote.read_text())['days'][0]['wan'] == 100+n
            (run / 'webdav-base.json').unlink()
            remote.write_text('broken')
            assert sp.run(history, env=env).returncode and remote.read_text() == 'broken'
            print('PASS sync, retry, invalid remote journal preserved')
        finally:
            server.terminate()
            server.wait(timeout=10)
    module('install', True, '/mnt/usb-test/mi-lumruri-modules/tgws')
    module('install', True, ok=False)
    assert binary.exists() and '/mnt/usb-test' in (etc / 'modules.json').read_text()
    print('PASS switch to USB, failed switch keeps active module')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
