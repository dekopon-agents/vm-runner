'use strict';
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');

// Separate exec groups, cleared env, and group cleanup after EVERY command, as in guest.rs.
// AB must setsid its own daemon; merely surviving a shell exit is not sufficient.
function execStreams(argv, expectedCode = 0, timeout = 25000) {
  return new Promise((resolve, reject) => {
    const child = spawn(argv[0], argv.slice(1), {
      cwd: '/home/jail', detached: true,
      env: { HOME: '/home/jail', PATH: '/usr/local/bin:/usr/bin:/bin' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '', stderr = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const killGroup = () => {
      try { process.kill(-child.pid, 'SIGKILL'); }
      catch (error) { if (error.code !== 'ESRCH') throw error; }
    };
    const timer = setTimeout(killGroup, timeout);
    child.on('error', error => { clearTimeout(timer); reject(error); });
    child.on('exit', () => killGroup());
    child.on('close', code => {
      clearTimeout(timer);
      if (code !== expectedCode) reject(new Error(`${argv.join(' ')} exited ${code}, expected ${expectedCode}: ${stdout}${stderr}`));
      else resolve({ stdout, stderr });
    });
  });
}

async function exec(...args) {
  const { stdout, stderr } = await execStreams(...args);
  return stdout + stderr;
}

async function outputLimits() {
  const unit = 'a"\\\n';
  const expression = `${JSON.stringify(unit)}.repeat(1000)`;
  const value = unit.repeat(1000);
  const limit = JSON.stringify(value).length;
  const browse = ['env', `BROWSE_MAX_CHARS=${limit}`, 'browse'];
  const exact = await execStreams([...browse, 'eval', expression]);
  assert.equal(JSON.parse(exact.stdout), value);
  assert.equal(exact.stderr, '');
  assert.equal(await exec([...browse, 'eval', 'undefined']), '\n');

  const longer = `${expression} + "!"`;
  const overflow = await execStreams([...browse, 'eval', longer], 1);
  assert.equal(overflow.stdout, '');
  assert.match(overflow.stderr, new RegExp(`eval ran.*${limit + 1} JSON characters.*limit of ${limit}`));
  assert.match(overflow.stderr, /safe to repeat/);
  assert.ok(overflow.stderr.includes(`BROWSE_MAX_CHARS=${limit + 1} browse eval`));
  assert.match(overflow.stderr, /> result\.json.*scp VM:result\.json \./);
  await exec(['sh', '-c', `BROWSE_MAX_CHARS=${limit + 1} browse eval "$1" > result.json`, 'sh', longer]);
  const file = '/home/jail/result.json';
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')), value + '!');
  fs.unlinkSync(file);

  const piped = await execStreams(['env', 'BROWSE_MAX_CHARS=500002', 'browse', 'eval', '"x".repeat(500000)']);
  assert.equal(JSON.parse(piped.stdout), 'x'.repeat(500000));

  const first = '(window.runs = (window.runs || 0) + 1, "x".repeat(6000))';
  const batch = await execStreams(['sh', '-c', `browse <<'BROWSE'
eval '${first}'
eval 'window.runs = 99'
BROWSE`], 1);
  assert.equal(batch.stdout, `$ eval ${JSON.stringify(first)}\n`);
  assert.match(batch.stderr, /6002 JSON characters.*limit of 6000/);
  assert.equal(await exec(['browse', 'eval', 'window.runs']), '1\n');

  for (const command of ['text', 'snapshot']) {
    const full = (await exec(['browse', command])).slice(0, -1);
    assert.ok(full.length > 5);
    assert.equal(await exec(['env', 'BROWSE_MAX_CHARS=5', 'browse', command]),
      `${full.slice(0, 5)}\n[truncated ${full.length - 5} chars]\n`);
  }
}

function frame(movie, at) {
  return execFileSync('ffmpeg', ['-v', 'error', '-threads', '1', '-ss', String(at),
    '-i', movie, '-frames:v', '1', '-pix_fmt', 'rgb24', '-threads', '1', '-f', 'rawvideo', '-'],
  { maxBuffer: 1280 * 720 * 3 });
}

function colorAt(movie, at, expected) {
  const pixels = frame(movie, at);
  assert.equal(pixels.length, 1280 * 720 * 3);
  const offset = (360 * 1280 + 640) * 3;
  const rgb = [...pixels.subarray(offset, offset + 3)];
  assert.ok(rgb.every((value, i) => Math.abs(value - expected[i]) < 12),
    `${movie} at ${at}s shows ${rgb}, expected ${expected}`);
}

function captionPixels(movie, at) {
  const pixels = frame(movie, at);
  assert.equal(pixels.length, 1280 * 720 * 3);
  let white = 0;
  for (let i = 580 * 1280 * 3; i < pixels.length; i += 3) {
    if (pixels[i] > 220 && pixels[i + 1] > 220 && pixels[i + 2] > 220) white++;
  }
  return white;
}

async function loadingTab(open) {
  let requested;
  const server = require('node:http').createServer((request, response) => {
    if (request.url === '/paint.js') {
      requested = performance.now();
      response.setHeader('Content-Type', 'application/javascript');
      setTimeout(() => response.end("document.body.style.background = '#0000aa'"), 3500);
    } else {
      response.setHeader('Content-Type', 'text/html');
      response.end('<body style="background:#00aa00"><script defer src="/paint.js"></script>');
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    await exec(['browse', 'open', 'data:text/html,<body style="background:%23aa0000">']);
    await exec(['browse', 'record', 'start', 'loading']);
    const start = performance.now();
    await exec(['browse', ...open, `http://127.0.0.1:${server.address().port}/`]);
    const loaded = Math.ceil((performance.now() - start) / 1000);
    await new Promise(resolve => setTimeout(resolve, 2000));
    await exec(['browse', 'record', 'stop', 'loading']);
    colorAt('/artifacts/loading.mp4', 0, [170, 0, 0]);
    colorAt('/artifacts/loading.mp4', (requested - start) / 1000 + 1.5, [0, 170, 0]);
    colorAt('/artifacts/loading.mp4', loaded, [0, 0, 170]);
    for (const ext of ['mp4', 'png']) fs.unlinkSync(`/artifacts/loading.${ext}`);
  } finally {
    server.close();
  }
}

async function closedPopup() {
  await exec(['browse', 'reset']);
  await exec(['browse', 'open', 'data:text/html,<body style="background:%23aa0000">']);
  await exec(['browse', 'record', 'start', 'popup']);
  const start = performance.now();
  const elapsed = () => Math.ceil((performance.now() - start) / 1000);
  await exec(['sh', '-c', `browse <<'BROWSE'
eval "void window.open('about:blank')"
wait 500
tab 1
eval "document.body.style.background = '#0000aa'"
BROWSE`]);
  const popup = elapsed() + 1;
  await new Promise(resolve => setTimeout(resolve, 2500));
  await exec(['browse', 'eval', 'setTimeout(() => window.close(), 100)']);
  const gap = elapsed() + 1;
  await new Promise(resolve => setTimeout(resolve, 2500));
  assert.equal(await exec(['browse', 'eval', 'window.opener === null']), 'true\n');
  await exec(['browse', 'eval', "document.body.style.background = '#00aa00'"]);
  const resumed = elapsed() + 1;
  await new Promise(resolve => setTimeout(resolve, 2500));
  await exec(['browse', 'record', 'stop', 'popup']);
  colorAt('/artifacts/popup.mp4', 0, [170, 0, 0]);
  colorAt('/artifacts/popup.mp4', popup, [0, 0, 170]);
  colorAt('/artifacts/popup.mp4', gap, [0, 0, 170]);
  colorAt('/artifacts/popup.mp4', resumed, [0, 170, 0]);
  for (const ext of ['mp4', 'png']) fs.unlinkSync(`/artifacts/popup.${ext}`);
}

async function fullScratch() {
  const scratch = '/scratch/recordings';
  await exec(['browse', 'record', 'start', 'full']);
  const frames = fs.realpathSync(`${scratch}/active`);
  const {type, bsize, blocks, bavail} = fs.statfsSync(scratch);
  assert.ok(type === 0x01021994 && blocks * bsize <= 32 * 1024 * 1024,
    'run the smoke with a dedicated 32 MiB tmpfs at /scratch/recordings');
  execFileSync('fallocate', ['-l', String(bavail * bsize), `${scratch}/filler`]);
  try {
    for (let i = 0; i < 100 && fs.existsSync(`${scratch}/active`); i++) {
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.ok(!fs.existsSync(`${scratch}/active`));
    const message = await exec(['browse', 'record', 'stop', 'full'], 1);
    assert.match(message, /low disk space|ENOSPC/);
    assert.ok(message.includes(frames), message);
    assert.ok(fs.statSync(`${frames}/frame0000.jpg`).size);
  } finally {
    fs.unlinkSync(`${scratch}/filler`);
  }
  fs.rmSync(frames, {recursive: true});
}

async function recordingEdges() {
  const record = (...args) => ['browse', 'record', ...args];
  for (const stem of ['start', 'stop']) {
    fs.writeFileSync(`/artifacts/${stem}.png`, 'taken');
    assert.match(await exec(record(stem), 1), /record output already exists/);
    fs.unlinkSync(`/artifacts/${stem}.png`);
  }
  await exec(record('quick', '1'));
  const work = fs.mkdtempSync('/home/jail/film-smoke.');
  const cues = `${work}/cues.json`;
  const film = ['film', 'quick.mp4', '--cues', cues, '--speed', '100', '--out', 'small.mp4'];
  fs.writeFileSync(cues, '[{"at":0,"text":"Check"}]');
  fs.writeFileSync(`${work}/ffmpeg`, `#!/bin/sh
set -eu
echo "$*" >> "${work}/attempts"
for output do :; done
truncate -s 7864320 "$output"
`, {mode: 0o755});
  const fake = ['env', `PATH=${work}:/usr/local/bin:/usr/bin:/bin`];
  assert.match(await exec([...fake, ...film], 1), /cannot fit under 7.5 MiB/);
  assert.ok(!fs.existsSync('/artifacts/small.mp4'));
  const attempts = fs.readFileSync(`${work}/attempts`, 'utf8').trim().split('\n');
  assert.match(attempts[0], /1280.*-crf 23/);
  assert.match(attempts[1], /1280.*-crf 32/);
  assert.match(attempts[2], /960.*-crf 32/);
  assert.equal(JSON.parse(await exec(film)).seconds, 0.05);
  fs.unlinkSync('/artifacts/small.mp4');
  fs.rmSync(work, {recursive: true});
  for (const file of ['quick.mp4', 'quick.png']) fs.unlinkSync(`/artifacts/${file}`);

  await exec(record('start', 'early', '--max-seconds', '900'));
  assert.match(await exec(record('stop', 'early')), /stopped/);
  assert.match(await exec(record('stop', 'early'), 1), /no recording running/);
  for (const file of ['early.mp4', 'early.png']) fs.unlinkSync(`/artifacts/${file}`);

  await exec(record('start', 'taken'));
  const frames = fs.realpathSync('/scratch/recordings/active');
  fs.writeFileSync('/artifacts/taken.png', 'original');
  assert.match(await exec(record('stop', 'taken'), 1), /already exists.*taken.png/);
  assert.equal(fs.readFileSync('/artifacts/taken.png', 'utf8'), 'original');
  assert.ok(!fs.existsSync('/artifacts/taken.mp4'));
  assert.ok(fs.statSync(`${frames}/frame0000.jpg`).size);
  fs.rmSync(frames, {recursive: true});
  fs.unlinkSync('/artifacts/taken.png');
  console.log('short positional duration, early stop, concurrent output and clip size retries passed');
}

async function sessionSmoke() {
  const solid = color => `data:text/html,<body style="background:%23${color}">`;
  const record = (...args) => ['browse', 'record', ...args];
  const film = ['film', 'session.mp4', '--cues', 'cues.json', '--speed', '5', '--out', 'clip.mp4'];
  const cues = '/home/jail/cues.json';
  assert.match(await exec(['fc-match', 'DejaVu Sans']), /DejaVuSans.ttf/);
  assert.match(await exec(['film', '--help']), /7\.5 MiB/);
  assert.match(await exec(record('stop', 'none'), 1), /no recording running/);
  for (const value of ['0', '901', '1.5']) {
    assert.match(await exec(record('start', 'invalid', '--max-seconds', value), 1), /1 to 900/);
  }
  await exec(['browse', 'open', solid('aa0000')]);
  assert.match(await exec(record('start', 'session', '--max-seconds', '120')), /run stop again/);
  const start = performance.now();
  const elapsed = () => (performance.now() - start) / 1000;
  const until = seconds => new Promise(resolve => setTimeout(resolve, Math.max(0, seconds - elapsed()) * 1000));
  const pages = [];
  const hold = async color => {
    const at = Math.ceil(elapsed()) + 1;
    pages.push([at, color]);
    await until(at + 1);
  };
  assert.match(await exec(record('start', 'second'), 1), /already recording session/);
  assert.match(await exec(record('stop', 'second'), 1), /browse record stop session/);
  assert.equal(await exec(['browse', 'eval', "typeof window.recordTimer === 'undefined' && document.body.childElementCount === 0"]), 'true\n');
  await hold([170, 0, 0]);
  await exec(['browse', 'open', 'data:text/html,<meta http-equiv="refresh" content="0;url=about:blank">']);
  await exec(['browse', 'eval', "document.body.style.background = '#00aa00'"]);
  await hold([0, 170, 0]);
  await exec(['browse', 'open', '--tab', solid('0000aa')]);
  await hold([0, 0, 170]);
  await exec(['browse', '--tab', 'extra', 'open', solid('aa00aa')]);
  await hold([170, 0, 170]);
  await exec(['browse', 'snapshot']);
  await hold([0, 0, 170]);
  await exec(['sh', '-c', `browse <<'BROWSE'
tab 0
eval "document.body.style.background = '#00aaaa'"
BROWSE`]);
  assert.ok(elapsed() < 59);
  pages.push([118, [0, 170, 170]]);
  await until(121);
  assert.match(await exec(record('stop', 'session'), 0, 120000), /time limit reached/);
  const movie = '/artifacts/session.mp4';
  const seconds = Number(await exec(['ffprobe', '-v', 'error', '-show_entries', 'format=duration',
    '-of', 'csv=p=0', movie]));
  assert.equal(seconds, 120);
  for (const [at, color] of pages) colorAt(movie, at, color);
  assert.ok(fs.statSync('/artifacts/session.png').size);
  fs.writeFileSync(cues, '[{"at":121,"text":"Late"}]');
  assert.match(await exec(film, 1), /before 120 recording seconds/);
  assert.ok(!fs.existsSync('/artifacts/clip.mp4'));
  const labels = [{at: 15, text: 'Page loaded'}, {at: 61, text: 'Selected tab stays still'}];
  fs.writeFileSync(cues, JSON.stringify(labels));
  const line = await exec(film, 0, 120000);
  assert.equal(line.trim().split('\n').length, 1);
  const clip = JSON.parse(line);
  assert.equal(clip.out, '/artifacts/clip.mp4');
  assert.equal(clip.bytes, fs.statSync(clip.out).size);
  assert.ok(clip.bytes < 7.5 * 1024 * 1024);
  assert.equal(clip.seconds, 24);
  assert.deepEqual(clip.timepoints, labels.map(({at, text}) => ({at: at / 5, text})));
  for (const [at, color] of pages) colorAt(clip.out, at / 5, color);
  for (const {at} of clip.timepoints) {
    assert.equal(captionPixels(clip.out, at - 0.1), 0);
    assert.ok(captionPixels(clip.out, at) > 200, `missing subtitle at ${at}`);
    assert.equal(captionPixels(clip.out, at + 3), 0);
  }
  assert.match(await exec(film, 1), /^film: output already exists/);
  console.log(`two minutes across tabs with over a minute still, 5x subtitles: ${line}`);
  for (const file of [cues, clip.out, movie, '/artifacts/session.png']) fs.unlinkSync(file);
  await loadingTab(['open', '--tab']);
  await loadingTab(['--tab', 'loading', 'open']);
  await closedPopup();
  await fullScratch();
  await recordingEdges();
  await exec(record('start', 'interrupted'));
  await exec(['browse', 'reset']);
  await new Promise(resolve => setTimeout(resolve, 2000));
  assert.match(await exec(record('stop', 'interrupted')), /screencast stopped early/);
  colorAt('/artifacts/interrupted.mp4', 0, [0, 170, 0]);
  for (const ext of ['mp4', 'png']) fs.unlinkSync(`/artifacts/interrupted.${ext}`);
  console.log('loading pages, closed popup, full scratch disk and browser loss passed');
}

(async () => {
  assert.equal(process.getuid(), 1000);
  const page = title => `data:text/html,${encodeURIComponent(`<title>${title}</title><h1>${title}</h1><button>Local action</button>`)}`;
  const requests = [];
  const server = http.createServer((request, response) => {
    requests.push({ url: request.url, headers: request.headers });
    response.setHeader('content-type', 'text/html');
    response.end(`<link rel="icon" href="data:,"><a href="/next">Next</a>
      <script>window.browserIdentity = {
        ua: navigator.userAgent, data: navigator.userAgentData.toJSON()
      }</script>`);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    await sessionSmoke();
    const origin = `http://127.0.0.1:${server.address().port}`;
    for (const [path, selection, options] of [
      ['/identity', [], []],
      ['/identity?new', [], ['--tab']],
      ['/identity?named', ['--tab', 'research'], []],
      ['/identity?reuse', ['--tab', 'research'], []],
    ]) {
      await exec(['browse', ...selection, 'open', ...options, origin + path]);
      const identity = JSON.parse(await exec(['browse', ...selection, 'eval', 'window.browserIdentity']));
      assert.doesNotMatch(identity.ua, /HeadlessChrome/);
      const version = identity.ua.match(/\bChrome\/(\d+)\./)[1];
      assert.deepEqual(identity.data, {
        brands: [{ brand: 'Chromium', version }], mobile: false, platform: 'Linux',
      });
      const navigations = requests.filter(request => request.url === path);
      assert.equal(navigations.length, 1, path);
      const { headers } = navigations[0];
      assert.equal(headers['user-agent'], identity.ua);
      assert.equal(headers['sec-ch-ua'], `"Chromium";v="${version}"`);
      assert.equal(headers['sec-ch-ua-platform'], '"Linux"');
      assert.equal(headers['sec-ch-ua-mobile'], '?0');
    }
    await exec(['browse', '--tab', 'research', 'click', 'link', 'Next']);
    const browser = await (await fetch('http://127.0.0.1:9222/json/version')).json();
    assert.deepEqual(requests.filter(r => r.url === '/next').map(r => r.headers['user-agent']),
      [browser['User-Agent']]);
    console.log('desktop identity matches each open and expires before a later click');
    await exec(['browse', 'reset']);
    const help = await exec(['browse', '--help']);
    assert.match(help, /\/artifacts\/NAME\.mp4/);
    assert.match(help, /\/artifacts\/NAME\.png/);
    assert.match(help, /browse shot NAME[^\n]+adds \.png unless \.png\/\.jpg\/\.jpeg \(case-insensitive\)/);
    await exec(['browse', 'open', page('Browse smoke')]);
    await outputLimits();
    assert.equal(await exec(['browse', 'eval', 'navigator.webdriver === false']), 'true\n');
    for (const [name, file, signature] of [
      ['staging-login', 'staging-login.png', '89504e470d0a1a0a'],
      ['release-1.2', 'release-1.2.png', '89504e470d0a1a0a'],
      ['a.jpg', 'a.jpg', 'ffd8ff'],
      ['b.jpeg', 'b.jpeg', 'ffd8ff'],
      ['c.PNG', 'c.PNG', '89504e470d0a1a0a'],
      ['d.JPG', 'd.JPG', 'ffd8ff'],
      ['e.JPEG', 'e.JPEG', 'ffd8ff'],
    ]) {
      assert.equal(await exec(['browse', 'shot', name]), `saved /artifacts/${file}\n`);
      assert.equal(fs.readFileSync(`/artifacts/${file}`).subarray(0, signature.length / 2).toString('hex'), signature);
      fs.unlinkSync(`/artifacts/${file}`);
    }
    console.log('shot appends .png unless the name has an image extension and writes the matching image format');
    const artifacts = fs.readdirSync('/artifacts');
    assert.equal(await exec(['browse', 'shot', 'a'.repeat(128)], 1), 'error: shot output file name must be at most 128 characters including the image extension\n');
    assert.deepEqual(fs.readdirSync('/artifacts'), artifacts);
    console.log('shot refuses names that exceed 128 characters after adding the image extension');
    const recordings = fs.readdirSync('/scratch/recordings');
    for (const [command, code] of [[['browse', 'record'], 1], [['record-cdp'], 2]]) {
      for (const name of ['', '../escape', '-bad', '_bad', 'bad name', 'bad.mp4', 'é', 'a'.repeat(125)]) {
        assert.match(await exec([...command, name], code), /record NAME|usage: record-cdp/);
      }
      for (const seconds of ['0', '31', '-1', '1.5', 'NaN', '']) {
        assert.match(await exec([...command, 'refused', '--seconds', seconds], code), /--seconds/);
      }
      assert.match(await exec([...command, 'refused', '--seconds'], code), /--seconds/);
      assert.match(await exec([...command, 'refused', 'extra'], code), /usage:/);
    }
    assert.deepEqual(fs.readdirSync('/scratch/recordings'), recordings);
    assert.deepEqual(fs.readdirSync('/artifacts'), artifacts);
    assert.equal(await exec(['browse', 'eval', "typeof window.recordTimer === 'undefined'"]), 'true\n');
    const failedCapture = await exec(['sh', '-c', `
      browse record capture-failed --seconds 2 &
      recorder=$!
      while :; do
        for work in /scratch/recordings/.record.*; do
          if [ -d "$work" ]; then break 2; fi
        done
        sleep 0.05
      done
      mkdir "$work/frame0001.png"
      code=0
      wait "$recorder" || code=$?
      test "$code" -eq 1
    `]);
    assert.match(failedCapture, /^error: record-cdp exited 1: (FileExistsError|IsADirectoryError):[^\n]+\n$/);
    assert.equal(await exec(['browse', 'eval', "typeof window.recordTimer === 'undefined' && document.querySelector('[data-cdp-recording]') === null"]), 'true\n');
    assert.deepEqual(fs.readdirSync('/scratch/recordings'), recordings);
    assert.deepEqual(fs.readdirSync('/artifacts'), artifacts);
    console.log('record refuses invalid names and seconds before capture and cleans up a failed capture');
    await exec(['browse', 'open', 'data:text/html,<p>smoke</p>']);
    await exec(['browse', 'record', 'smoke', '--seconds', '3']);
    const probe = JSON.parse(await exec(['ffprobe', '-v', 'error', '-show_entries',
      'stream=codec_name,width,height:format=duration', '-of', 'json', '/artifacts/smoke.mp4']));
    assert.deepEqual(probe.streams, [{ codec_name: 'h264', width: 1280, height: 720 }]);
    assert.ok(Math.abs(Number(probe.format.duration) - 3) < 0.1);
    assert.ok(fs.statSync('/artifacts/smoke.png').size > 0);
    console.log(`producer/consumer smoke ffprobe=${JSON.stringify(probe)}`);
    assert.match(await exec(['browse', 'record', 'smoke', '--seconds', '1'], 1), /record output already exists: \/artifacts\/smoke\.mp4/);
    fs.unlinkSync('/artifacts/smoke.mp4');
    fs.unlinkSync('/artifacts/smoke.png');
    for (const name of ['clash.png', 'clash']) {
      await exec(['browse', 'shot', name]);
      assert.match(await exec(['browse', 'record', 'clash', '--seconds', '1'], 1), /record output already exists: \/artifacts\/clash\.png/);
      assert.equal(fs.existsSync('/artifacts/clash.mp4'), false);
      fs.unlinkSync('/artifacts/clash.png');
    }
    const missingParent = fs.mkdtempSync('/home/jail/record-error.');
    const missingArtifacts = `${missingParent}/artifacts`;
    const failedPublish = await exec(['env', `BROWSE_ARTIFACTS=${missingArtifacts}`, 'browse', 'record', 'rejected', '--seconds', '1'], 1);
    assert.match(failedPublish, /^error: record-cdp exited 1: FileNotFoundError:[^\n]+\n$/);
    assert.ok(failedPublish.includes(missingArtifacts));
    fs.rmdirSync(missingParent);
    console.log('record names existing outputs and reports the final stderr line after a publish failure');
    await exec(['browse', 'open', page('Browse smoke')]);
    await exec(['browse', '--tab', 'research', 'open', page('Research one')]);
    await exec(['browse', '--tab', 'booking', 'open', page('Booking one')]);
    await exec(['browse', '--tab', 'research', 'open', page('Research two')]);
    assert.equal(await exec(['browse', '--tab', 'booking', 'text', 'h1']), 'Booking one\n');
    await exec(['browse', '--tab', 'booking', 'open', page('Booking two')]);
    assert.equal(await exec(['browse', '--tab', 'research', 'text', 'h1']), 'Research two\n');
    const tabs = (await exec(['browse', 'tabs'])).trimEnd().split('\n');
    assert.equal(tabs.filter(line => /\[research\].* Research two$/.test(line)).length, 1);
    assert.equal(tabs.filter(line => /\[booking\].* Booking two$/.test(line)).length, 1);
    console.log('named browse pages keep independent navigation across execs');
    await exec(['agent-browser', 'open', page('Agent browser smoke')]);
    const snapshot = await exec(['agent-browser', 'snapshot']);
    assert.match(snapshot, /Agent browser smoke/);
    assert.match(snapshot, /Local action/);
    // Both browsers coexist, but neither navigates the other's page.
    assert.match(await exec(['browse', 'snapshot']), /Browse smoke/);
    await exec(['agent-browser', 'close']);
    // Ensure close actually stopped the daemon, not just the client.
    for (let i = 0; i < 50 && fs.existsSync('/home/jail/.agent-browser/guest.sock'); i++) {
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(fs.existsSync('/home/jail/.agent-browser/guest.sock'), false);
    console.log('jail browser smoke passed: open/snapshot/close across cleaned exec groups');
  } finally {
    await new Promise(resolve => server.close(resolve));
    await exec(['agent-browser', 'close']);
    await exec(['browse', 'reset']);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
