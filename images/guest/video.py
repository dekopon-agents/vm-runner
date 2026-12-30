import errno
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ARTIFACTS = Path(os.environ.get('BROWSE_ARTIFACTS', '/artifacts'))
SCRATCH = Path('/scratch/recordings')
# Frames come from CDP because nothing else fits one vCPU and 512 MiB: a second Playwright context with
# recordVideo gave 12 KB of blank frames, 40 screenshots took over 3.5 minutes, and both used up the
# pod's 640 MiB. zerolatency and one thread keep the encoder from buffering.
H264 = ['-c:v', 'libx264', '-preset', 'veryfast', '-tune', 'zerolatency',
        '-threads', '1', '-pix_fmt', 'yuv420p', '-movflags', '+faststart']


def ffmpeg(*args):
    subprocess.run(['ffmpeg', '-nostdin', '-v', 'error', '-filter_threads', '1',
                    '-threads', '1', *args], check=True, timeout=1100)


def probe(movie):
    result = subprocess.check_output([
        'ffprobe', '-v', 'error', '-select_streams', 'v:0', '-show_entries',
        'stream=codec_name,width,height,duration:format=duration,size', '-of', 'json', movie
    ], timeout=20)
    data = json.loads(result)
    if not data['streams']:
        raise ValueError('no video stream, choose a browser recording')
    return data


def available(path):
    if os.path.lexists(path):
        raise FileExistsError(f'output already exists: {path}, choose another name')


def publish(files):
    for _, path in files:
        available(path)
    for source, path in files:
        try:
            fd = os.open(path.parent, os.O_TMPFILE | os.O_WRONLY, 0o644)
        except OSError as error:
            if error.errno != errno.EOPNOTSUPP:
                raise
            if source.stat().st_dev == path.parent.stat().st_dev:
                os.link(source, path)
            else:
                with source.open('rb') as src, tempfile.NamedTemporaryFile(dir='/home/jail') as out:
                    shutil.copyfileobj(src, out)
                    out.flush()
                    os.fsync(out.fileno())
                    os.link(out.name, path)
            continue
        with source.open('rb') as src, os.fdopen(fd, 'wb') as out:
            shutil.copyfileobj(src, out)
            out.flush()
            os.fsync(fd)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.link(f'/proc/self/fd/{fd}', path.name, dst_dir_fd=directory)
            finally:
                os.close(directory)
