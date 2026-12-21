// Runs beside two unmodified Console files staged from the pinned checkout.
import assert from 'node:assert/strict';
import {existsSync, writeFileSync} from 'node:fs';
import {managerRead} from './manager-bridge-server.ts';

const [phase, expected, previous] = process.argv.slice(2);
assert.equal(process.getuid(), 24002);
for (const path of ['/tmp/state', '/tmp/manager', '/app/rgd_registry', '/var/run/docker.sock']) {
  assert.equal(existsSync(path), false);
}
const host = '127.0.0.1:8080';
const origin = 'http://' + host;
const inventory = 'view=inventory&source=LEGACY_LOCAL';

async function read(query, status, mode = 'autonomous') {
  const request = new Request(origin + '/manager-api?' + query, {headers: {host, origin}});
  const response = await managerRead(request);
  assert.equal(response.status, status);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const data = await response.json();
  assert.equal(data.mode, mode);
  assert.equal(data.grants_authority, false);
  assert.doesNotMatch(JSON.stringify(data), /plan_sha256|plan_raw|request_raw|policy_raw|\/tmp\/|\.pem/);
  if (status === 200 && mode === 'autonomous') assert.equal(data.instance, expected);
  return data;
}

delete process.env.CONSOLE_MANAGER_BRIDGE;
await read(inventory, 200, 'legacy');
Object.assign(process.env, {
  CONSOLE_MANAGER_BRIDGE: 'local-readonly-v1',
  CONSOLE_MANAGER_ORIGIN: origin,
  CONSOLE_MANAGER_SOCKET: '/tmp/local/relay.sock',
  CONSOLE_MANAGER_CLIENT: '/app/openrgd-console-manager-client',
  HOSTNAME: '127.0.0.1', PORT: '8080',
});

if (phase === 'stale' || phase === 'offline') {
  assert.equal((await read(inventory, 503)).code, 'BACKEND_UNAVAILABLE');
} else {
  assert.equal(phase, 'active');
  const report = await read(inventory, 200);
  assert.deepEqual(report.discovery_sources, ['LEGACY_LOCAL']);
  const cal = report.entries.find(e => e.module_id === 'org.openrgd.calibration' && e.module_version === '0.2.0');
  assert.equal(cal.installable, false);
  assert.equal(cal.local_status.installation, 'absent');
  const life = await read('view=lifecycle&instance=' + expected +
    '&module_id=org.openrgd.calibration&module_version=0.2.0', 200);
  assert.equal(life.status.actuation_enabled, false);
  assert.equal(life.status.physical_operation_verified, false);
  if (previous && existsSync('/app/module-installation-draft.ts')) {
    const {refreshedInstallationDraft, encodeInstallationDraft} = await import('./module-installation-draft.ts');
    for (const mode of ['source_only', 'build']) {
      const fresh = await read(inventory, 200);
      const status = await read('view=lifecycle&instance=' + expected +
        '&module_id=org.openrgd.calibration&module_version=0.2.0', 200);
      const decision = refreshedInstallationDraft(report, cal, fresh, status, mode);
      assert.equal(decision.kind, 'draft');
      writeFileSync('/tmp/local/' + mode + '.json', encodeInstallationDraft(decision.request), {flag: 'wx'});
    }
    writeFileSync('/tmp/local/source.sha256', report.source_sha256, {flag: 'wx'});
    console.log('CONSOLE_33_REAL_DRAFT_EXPORT_PASS source_only build');
  }
  const page = await read('view=jobs&instance=' + expected + '&limit=1', 200);
  assert.equal(page.jobs.length, 1);
  assert.equal(page.jobs[0].state, 'QUEUED');
  assert.deepEqual(Object.keys(page.jobs[0]).sort(), [
    'event_sequence', 'job_id', 'mode', 'module_id', 'module_version', 'reason', 'receipt_sha256', 'state'
  ]);
  assert.equal((await read('view=inventory&source=CATALOG_PREVIEW', 409)).code, 'SOURCE_UNAVAILABLE');
  assert.equal((await read(inventory + '&method=install', 400)).code, 'INVALID_QUERY');
  if (previous) assert.equal((await read('view=jobs&instance=' + previous, 409)).code, 'SERVICE_CHANGED');
}
// A failed autonomous read never changes the backend. Only explicit removal does.
assert.equal(process.env.CONSOLE_MANAGER_BRIDGE, 'local-readonly-v1');
delete process.env.CONSOLE_MANAGER_BRIDGE;
await read(inventory, 200, 'legacy');
console.log('CONSOLE_HANDLER_PASS', phase);
