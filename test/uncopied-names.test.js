// The Expert page's Sign CSR (no platform options), Generate CSR and Generate Self-Signed copy a parsed CSR's or
// template's extensions. Runs the real lib/slotlib.js with the real node-openssl-cert2 parse; the state is stubbed and
// the signing and CSR functions are replaced with spies, so no token is touched.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const util = require('node:util');
const execFile = util.promisify(require('node:child_process').execFile);

const root = path.join(__dirname, '..');
const stub = function(file, exports) {
    let filename = require.resolve(path.join(root, file));
    require.cache[filename] = { id: filename, filename: filename, loaded: true, exports: exports };
}
stub('lib/statelib', { get: function() { return {}; } });
// signCSR signs through node-pki-signer when NATIVESIGNING is set; the spies replace node-openssl-cert2's signing
delete process.env.NATIVESIGNING;
const openssl2 = require('../lib/openssl2');
const slotlib = require('../lib/slotlib');
const uncopiedNames = require('../lib/uncopiedNames');

const GUID = 'otherName.9=1.3.6.1.4.1.311.25.1;FORMAT:HEX,OCTETSTRING:00112233445566778899AABBCCDDEEFF';
const X = 'otherName.8=1.2.3.4.7;SEQUENCE:seq';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uncopied-names-'));
test.after(function() { fs.rmSync(dir, { recursive: true, force: true }); });

// a CSR and a self-signed certificate with these subject alternative names
const make = async function(name, sans) {
    let key = path.join(dir, name + '.key');
    let cnf = path.join(dir, name + '.cnf');
    fs.writeFileSync(cnf, ['[req]', 'distinguished_name=dn', 'req_extensions=ext', 'x509_extensions=ext', 'prompt=no',
        '[dn]', 'CN=' + name, '[ext]', 'subjectAltName=@alt', '[alt]'].concat(sans, ['[seq]', 'v=UTF8:x', '[permid]', 'v=UTF8:serial-1234']).join('\n'));
    await execFile('openssl', ['genrsa', '-out', key, '2048']);
    let csr = (await execFile('openssl', ['req', '-new', '-key', key, '-config', cnf])).stdout;
    let cert = (await execFile('openssl', ['req', '-x509', '-new', '-key', key, '-config', cnf, '-days', '1'])).stdout;
    return { csr: csr, cert: cert };
}

// replaces openssl2[group][fn] with a spy for one test, answering like the real one would
const spy = function(t, group, fn, answer) {
    let calls = [];
    let real = openssl2[group][fn];
    openssl2[group][fn] = function(params, callback) {
        calls.push(params);
        callback(false, answer);
    }
    t.after(function() { openssl2[group][fn] = real; });
    return calls;
}
const call = function(fn, params) {
    return new Promise(function(resolve) {
        slotlib[fn](params, function(err, resp) { resolve({ err: err, resp: resp }); });
    });
}

test('names node-openssl-cert2 can\'t return as text are named, one per entry', async function() {
    let parsed = await util.promisify(openssl2.csr.parse)({ csr: (await make('two', ['DNS.1=a.example.com', GUID, X])).csr });
    assert.deepEqual(uncopiedNames.uncopiedNames(parsed.data), ['otherName 1.3.6.1.4.1.311.25.1', 'otherName 1.2.3.4.7']);
    assert.equal(uncopiedNames.csrRefusal(parsed.data), 'The CSR has names this agent can\'t copy into a certificate: otherName 1.3.6.1.4.1.311.25.1, otherName 1.2.3.4.7. Remove those names from the CSR and sign it again.');
    assert.equal(uncopiedNames.templateRefusal(parsed.data), 'The template has names this agent can\'t copy: otherName 1.3.6.1.4.1.311.25.1, otherName 1.2.3.4.7. Choose a template without those names.');
    assert.equal(uncopiedNames.csrRefusal({ extensions: {} }), false);
    assert.equal(uncopiedNames.uncopiedNames({ unrecognized: { SANs: [{ type: 'x400Address', der: '00' }] } })[0], 'x400Address');
});

test('Sign CSR without the platform\'s options refuses a CSR with a name it can\'t copy, and signs nothing', async function(t) {
    let signs = spy(t, 'x509', 'CASignCSR', { data: 'cert' });
    let made = await make('guid', ['DNS.1=a.example.com', GUID]);
    let result = await call('signCSR', { csr: made.csr, publiccert: made.cert });
    assert.equal(result.err, 'The CSR has a name this agent can\'t copy into a certificate: otherName 1.3.6.1.4.1.311.25.1. Remove that name from the CSR and sign it again.');
    assert.equal(signs.length, 0);
});

test('a signature request with the platform\'s options signs the same CSR: the platform decides its names', async function(t) {
    let signs = spy(t, 'x509', 'CASignCSR', { data: 'cert' });
    let made = await make('guid', ['DNS.1=a.example.com', GUID]);
    let options = { days: 1, extensions: { SANs: { DNS: ['a.example.com'] } }, subject: { commonName: ['guid'] } };
    let result = await call('signCSR', { csr: made.csr, publiccert: made.cert, options: options });
    assert.equal(result.err, false);
    assert.equal(result.resp, 'cert');
    assert.deepEqual(signs[0].options.extensions, { SANs: { DNS: ['a.example.com'] } });
});

test('Sign CSR copies the names it can: a UPN with ", " whole, string otherNames, a permanent identifier', async function(t) {
    let signs = spy(t, 'x509', 'CASignCSR', { data: 'cert' });
    let made = await make('copied', ['DNS.1=a.example.com', 'otherName.1=msUPN;UTF8:Doe, John@example.com', 'otherName.2=1.2.3.4.6;UTF8:custom', 'otherName.3=1.3.6.1.5.5.7.8.3;SEQUENCE:permid']);
    let result = await call('signCSR', { csr: made.csr, publiccert: made.cert });
    assert.equal(result.err, false);
    assert.deepEqual(signs[0].options.extensions.SANs, {
        DNS: ['a.example.com'],
        otherName: ['msUPN;UTF8:Doe, John@example.com', '1.2.3.4.6;UTF8:custom'],
        permanentIdentifier: ['serial-1234']
    });
});

test('Generate CSR refuses a template with a name it can\'t copy, and makes no CSR', async function(t) {
    let creates = spy(t, 'csr', 'create', { data: 'csr' });
    let made = await make('guid', ['DNS.1=a.example.com', GUID]);
    let result = await call('generateCSR', { template: made.cert, module: '/usr/lib/softhsm/libsofthsm2.so', serial: '1', objectid: '01' });
    assert.equal(result.err, 'The template has a name this agent can\'t copy: otherName 1.3.6.1.4.1.311.25.1. Choose a template without that name.');
    assert.equal(creates.length, 0);
});

test('Generate Self-Signed refuses a template with a name it can\'t copy, and signs nothing', async function(t) {
    spy(t, 'pkcs11', 'listObjects', { data: [] });
    let signs = spy(t, 'x509', 'selfSignCSR', { data: 'cert' });
    let made = await make('guid', ['DNS.1=a.example.com', GUID]);
    let result = await call('generateSelfSigned', { template: made.csr, module: '/usr/lib/softhsm/libsofthsm2.so', slotid: '0x1', serial: '1', objectid: '01' });
    assert.equal(result.err, 'The template has a name this agent can\'t copy: otherName 1.3.6.1.4.1.311.25.1. Choose a template without that name.');
    assert.equal(signs.length, 0);
});
