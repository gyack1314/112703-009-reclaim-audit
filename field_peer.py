"""现场原始输入和 Linux 接口探测。"""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

import os
import subprocess
import sys


def device(args):
    path = Path(args[0])
    with path.open('rb') as stream:
        print(json.dumps({'pid': os.getpid(), 'fd': stream.fileno(),
                          'inode': os.fstat(stream.fileno()).st_ino}), flush=True)
        sys.stdin.readline()
        print(len(stream.read()), flush=True)


def probe(scene, directory):
    mountinfo = Path('/proc/self/mountinfo').read_text()
    assert ' - ' in mountinfo and scene['mount_views'][0] != scene['mount_views'][1]
    item = directory / 'old.dat'
    item.write_bytes(os.urandom(65536))
    alias = directory / 'keep.dat'
    os.link(item, alias)
    before = item.stat()
    command = [sys.executable, __file__, 'device', str(alias)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as worker:
        identity = json.loads(worker.stdout.readline())
        assert identity['inode'] == before.st_ino and before.st_nlink == 2
        item.unlink()
        assert alias.stat().st_nlink == 1 and alias.stat().st_blocks == before.st_blocks
        alias.unlink()
        held = Path(f"/proc/{identity['pid']}/fd/{identity['fd']}")
        assert held.stat().st_nlink == 0 and held.stat().st_blocks == before.st_blocks
        tail, _ = worker.communicate('\n', timeout=3)
        assert tail.strip() == '65536' and not held.exists()
    return {'观测': '硬链接归零后真实句柄仍读到原数据', '块数': before.st_blocks}


def load_scene():
    return json.loads(Path(__file__).with_name('field-session.json').read_text(encoding='utf-8'))


def main():
    if sys.argv[1:2] == ['device']:
        device(sys.argv[2:])
        return
    if sys.argv[1:] != ['--probe']:
        raise SystemExit('使用方式：python field_peer.py --probe 或 device [参数]')
    with TemporaryDirectory(prefix='obs-') as scratch:
        print(json.dumps(probe(load_scene(), Path(scratch)), ensure_ascii=False))


if __name__ == '__main__':
    main()
