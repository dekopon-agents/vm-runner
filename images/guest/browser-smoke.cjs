'use strict';
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');

// Separate exec groups, cleared env, and group cleanup after EVERY command, as in guest.rs.
// AB must setsid its own daemon; merely surviving a shell exit is not sufficient.
function exec(argv, expectedCode = 0) {
  return new Promise((resolve, reject) => {
    const child = spawn(argv[0], argv.slice(1), {
      cwd: '/home/jail', detached: true,
      env: { HOME: '/home/jail', PATH: '/usr/local/bin:/usr/bin:/bin' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    child.stdout.on('data', chunk => { output += chunk; });
    child.stderr.on('data', chunk => { output += chunk; });
    const killGroup = () => {
      try { process.kill(-child.pid, 'SIGKILL'); }
      catch (error) { if (error.code !== 'ESRCH') throw error; }
    };
    const timer = setTimeout(killGroup, 25000);
    child.on('error', error => { clearTimeout(timer); reject(error); });
    child.on('exit', () => killGroup());
    child.on('close', code => {
      clearTimeout(timer);
      if (code !== expectedCode) reject(new Error(`${argv.join(' ')} exited ${code}, expected ${expectedCode}: ${output}`));
      else resolve(output);
    });
  });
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
      browse record capture-failed --seconds 1 &
      recorder=$!
      while :; do
        for work in /scratch/recordings/.record.*; do
          if [ -d "$work" ]; then break 2; fi
        done
        sleep 0.05
      done
      mkdir "$work/frame00.png"
      code=0
      wait "$recorder" || code=$?
      test "$code" -eq 1
    `]);
    assert.match(failedCapture, /^error: record-cdp exited 1: record-cdp: EISDIR:[^\n]+\n$/);
    assert.equal(await exec(['browse', 'eval', "typeof window.recordTimer === 'number' && document.querySelector('[data-cdp-recording]') === null"]), 'true\n');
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
