"""Exercise the published profiles inside real Mihomo without touching the public network."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time


class StubSocks(socketserver.StreamRequestHandler):
    def handle(self):
        version, count = self.rfile.read(2)
        assert version == 5 and 0 in self.rfile.read(count)
        self.wfile.write(b'\x05\x00')
        version, command, _, kind = self.rfile.read(4)
        assert (version, command) == (5, 1)
        size = self.rfile.read(1)[0] if kind == 3 else {1: 4, 4: 16}[kind]
        self.rfile.read(size + 2)  # destination and port; never dial it
        self.wfile.write(b'\x05\x00\x00\x01' + b'\0' * 6)
        assert self.rfile.read(4) == b'ping'
        self.wfile.write(self.server.label + b'\n')
        self.wfile.flush()
        # Keep the tunnel open until the probe has consumed the response.
        # Closing immediately can race Mihomo's bidirectional relay and lose
        # the response before it reaches the client.
        self.connection.settimeout(10)
        try:
            while self.rfile.read(1):
                pass
        except (TimeoutError, ConnectionResetError):
            pass


@contextmanager
def fake_outbound(label):
    with socketserver.ThreadingTCPServer(('127.0.0.1', 0), StubSocks) as server:
        server.daemon_threads = True
        server.label = label.encode('ascii')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


def wait_until_listening(port, process):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(f'Mihomo exited with status {process.returncode}')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError('Mihomo did not start listening')


def route_for(port, target):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock, sock.makefile('rb') as reader:
        host = f'[{target}]' if ':' in target else target
        authority = f'{host}:443'
        sock.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode('ascii'))
        response = reader.readline()
        if response.split()[1:2] != [b'200']:
            raise RuntimeError(f'CONNECT {authority}: {response!r}')
        for line in reader:
            if line == b'\r\n':
                break
        else:
            raise RuntimeError(f'CONNECT {authority}: EOF before end of headers')
        sock.sendall(b'ping')
        response = reader.readline()
        if not response:
            raise RuntimeError(f'CONNECT {authority}: EOF before outbound label')
        return response.strip().decode('ascii')


def checked_file(dist, relative_path, digest, size=None):
    data = (dist / relative_path).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest or (size is not None and size != len(data)):
        raise RuntimeError(f'Artifact integrity check failed: {relative_path}')
    return data


def test_profile(mihomo, dist, manifest, country, probes, outbounds):
    with tempfile.TemporaryDirectory(prefix='trashvpn-test-') as work:
        home = Path(work)
        if country == 'global':
            fragment = 'mode: rule\nrules:\n  - MATCH,VPN\n'
        else:
            info = manifest['countries'][country]
            fragment = checked_file(dist, info['mihomo_fragment'], info['fragment_sha256']).decode('utf-8')
            for path in info['providers']:
                meta = manifest['providers'][path]
                checked_file(dist, path, meta['sha256'], meta['bytes'])
                target = home / 'trashvpn-rules' / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(dist / path, target)
        local = '\n'.join(line.replace('type: http', 'type: file').replace(',DIRECT', ',STUB-LAN')
                          for line in fragment.splitlines() if not line.strip().startswith(('url:', 'interval:')))
        with socket.socket() as bind:
            bind.bind(('127.0.0.1', 0))
            port = bind.getsockname()[1]
        config = home / 'config.yaml'
        config.write_text(f'bind-address: 127.0.0.1\nmixed-port: {port}\nipv6: true\nproxies:\n'
                          f'  - {{name: STUB-LAN, type: socks5, server: 127.0.0.1, port: {outbounds[0]}}}\n'
                          f'  - {{name: VPN, type: socks5, server: 127.0.0.1, port: {outbounds[1]}}}\n'
                          f'{local}\n', encoding='utf-8')
        cmd = [mihomo, '-d', str(home), '-f', str(config)]
        subprocess.run(cmd + ['-t'], check=True, timeout=20, capture_output=True)
        log = home / 'mihomo.log'
        with log.open('wb') as logs:
            proc = subprocess.Popen(cmd, stdout=logs, stderr=subprocess.STDOUT)
            error = None
            try:
                wait_until_listening(port, proc)
                for target, expected in probes.items():
                    actual = route_for(port, target)
                    if actual != expected:
                        raise RuntimeError(f'{country}: {target} matched {actual!r} instead of {expected!r}')
            except Exception as exc:
                error = exc
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        if error:
            raise RuntimeError(log.read_text(encoding='utf-8', errors='replace')) from error
        print(f'{country}: {len(probes)} routing checks passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mihomo', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads((args.output / 'manifest.json').read_bytes())
    assert manifest['schema_version'] == 1
    for path, digest in manifest['notices'].items():
        checked_file(args.output, path, digest)
    common = {'router.home.arpa': 'direct', '192.168.2.1': 'direct', 'fd00::1': 'direct',
              'youtube.ru': 'vpn', 'route-probe.invalid': 'vpn', '1.1.1.1': 'vpn', '198.18.0.5': 'vpn'}
    samples = {
        'cn': ('www.bilibili.com', 'route-probe.cn', '1.1.8.1', '240e::1'),
        'ir': ('www.digikala.com', 'route-probe.ir', '2.144.0.1', '2a01:5ec0::1'),
        'ru': ('www.vk.com', 'route-probe.ru', '77.88.8.8', '2a02:6b8::1'),
    }
    with fake_outbound('direct') as direct, fake_outbound('vpn') as vpn:
        for country, targets in samples.items():
            probes = {**common, **dict.fromkeys(targets, 'direct')}
            probes.update({f'route-probe.{other}': 'vpn' for other in samples if other != country})
            test_profile(args.mihomo.resolve(), args.output, manifest, country, probes, (direct, vpn))
        test_profile(args.mihomo.resolve(), args.output, manifest, 'global',
                     {'www.bilibili.com': 'vpn', '192.168.2.1': 'vpn', 'route-probe.invalid': 'vpn'}, (direct, vpn))


if __name__ == '__main__':
    main()
