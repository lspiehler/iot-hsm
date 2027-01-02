// A PIN the token rejected is not tried again until the slots are reloaded (lib/IoTHSM.js badpin).
// Runs the real lib/IoTHSM.js offer, signature and renewal paths; PubNub, the token (slotlib, statelib, pin) and
// the S/MIME encryption and signing are replaced, so nothing touches a token, PubNub or the platform. Run: npm test
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const Module = require('node:module');

const root = path.join(__dirname, '..');
process.env.STATEDIR = fs.mkdtempSync(path.join(os.tmpdir(), 'badpin-state-'));
// a setting of agents before 1.3.1, which may still be there
process.env.SOFTHSM_CONCURRENCY = '4';

const stub = function(file, exports) {
    let filename = require.resolve(path.join(root, file));
    require.cache[filename] = { id: filename, filename: filename, loaded: true, exports: exports };
}
// every use of the token; the error is what the next one returns
const token = { uses: [], error: false };
const use = function(kind) {
    return function(params, callback) {
        token.uses.push(kind);
        callback(token.error, token.error ? false : 'signed ' + kind);
    }
}
stub('lib/slotlib', { signCSR: use('csr'), signCMS: use('cms'), signCRL: use('crl') });
stub('lib/statelib', { get: function() { return {}; } });
stub('lib/pubnub', function() {});
stub('lib/pin', { getPins: function(params, callback) { callback(false, { USERPIN: '123456' }); } });
// a channel certificate that isn't current is renewed on the token
const channel = { current: true };
stub('lib/smime/index', { x509: {
    lifetime: 60,
    isCurrent: function() { return channel.current; },
    renewCert: function(cert, callback) { use('renewal')({}, callback); },
    getCert: function(cert, callback) { if(channel.current) { callback(false, 'channel cert'); } else { use('channel')({}, callback); } }
} });

// the PIN check logs in to the token; here it answers what the test says, and counts its calls
const pincheck = require(path.join(root, 'lib/pinCheck'));
const check = { result: 'accepted', calls: [] };
pincheck.checkPin = function(params, callback) {
    check.calls.push(params);
    setImmediate(function() { callback(check.result, check.result == 'unknown' ? 'pkcs11-tool gave no answer in 10 s' : ''); });
};

// load IoTHSM.js with its handlers exposed; the platform's signature check and the encryption and signing of replies are replaced
const sent = [];
const iotfile = path.join(root, 'lib/IoTHSM.js');
const iotmod = new Module(iotfile, module);
iotmod.filename = iotfile;
iotmod.paths = Module._nodeModulePaths(path.dirname(iotfile));
iotmod._compile(fs.readFileSync(iotfile, 'utf8') + `
verifyMessage = function(smime, callback) { callback(false, {data: Buffer.from(smime), signercert: 'platform cert'}); };
decryptChannel = function(channel, data, callback) { callback(false, {data: Buffer.from(data.toString(), 'base64')}); };
encryptMessage = function(params, callback) { callback(false, params.signed); };
sendSignedMessage = function(params, callback) { module.exports.__sent.push(params); callback(false, {}); };
pubnub = { getUUID: function() { return 'agent-uuid'; } };
module.exports.__t = { messageReceived: messageReceived, setCerts: function(c) { certs = c; }, getBadpin: function() { return badpin; },
    setBadpin: function(b) { badpin = b; }, getQueue: getQueue, scheduleRenewal: scheduleRenewal, getChannels: getChannels, signMessage: signMessage };`, iotfile);
iotmod.exports.__sent = sent;
const iot = iotmod.exports.__t;

const SERIAL = '10101010';
// an entry of IoTHSM.js's certs, as connectSlots builds it
const caEntry = function() {
    return {
        label: 'PKIaaS test CA',
        ID: '10',
        base64: 'not a certificate',
        certinfo: { attributes: { 'Serial Number': '01:02', 'Thumbprint': 'aa:bb', 'Not After': new Date(Date.now() + 3600 * 1000).toISOString() } },
        'token serial': SERIAL,
        'token hexid': '0x2a',
        'token flags': ['login required', 'token initialized'],
        module: '/usr/lib/x86_64-linux-gnu/libykcs11.so',
        channel: { id: 'channel-id-1', key: { base64: 'not a key', pass: '123456' }, certinfo: { attributes: { 'Not After': new Date(Date.now() + 3600 * 1000).toISOString() } } }
    };
}

// what native signing (node-pki-signer through lib/nativeSigning.js) and OpenSSL's PKCS#11 engine return for a wrong PIN
const NATIVE_WRONG_PIN = 'PKCS#11 login: CKR_PIN_INCORRECT';
const OPENSSL_WRONG_PIN = 'PKCS11_login:... Login failed';

var ca;
test.beforeEach(function() {
    ca = caEntry();
    iot.setCerts([ca]);
    iot.setBadpin({});
    token.uses.length = 0;
    token.error = false;
    channel.current = true;
    sent.length = 0;
    check.result = 'accepted';
    check.calls.length = 0;
});

test.after(function() {
    fs.rmSync(process.env.STATEDIR, { recursive: true, force: true });
});

const receive = function(message) {
    return new Promise(function(resolve) {
        iot.messageReceived(Object.assign({ publisher: 'platform', channel: 'channel-id-1' }, { message: message }), resolve);
    });
}

const solicit = async function(siguuid) {
    let err = await receive({ type: 'solicit signature', ttl: 10, smime: JSON.stringify({ serial: '0102', thumbprint: 'aabb', siguuid: siguuid }) });
    assert.equal(err, false);
}

// a signature request goes through the token's queue; resolves when the queue is empty again
const requestSignature = async function(signtype, siguuid) {
    let request = { siguuid: siguuid, request: { csr: 'csr', options: { inform: 'PEM', outform: 'PEM' }, database: [], days: 1 } };
    let err = await receive({ type: 'signature request', ttl: 10, caindex: 0, signtype: signtype, smime: zlib.deflateSync(JSON.stringify(request)).toString('base64') });
    assert.equal(err, false);
    await waitForQueue();
}

const waitForQueue = async function() {
    let queue = iot.getQueue(ca);
    while(queue.running > 0 || queue.tasks.length > 0) {
        await new Promise(function(resolve) { setTimeout(resolve, 5); });
    }
}

// the signed part of the last reply, with its type
const lastReply = function() {
    assert.ok(sent.length > 0, 'a reply was sent');
    let last = sent[sent.length - 1];
    return { type: last.unsigned.type, signed: JSON.parse(last.signed) };
}

test('a signature whose login fails stops the token: no further offers or signatures with the same PIN', async function() {
    for(let [signtype, error] of [['csr', NATIVE_WRONG_PIN], ['cms', OPENSSL_WRONG_PIN], ['crl', OPENSSL_WRONG_PIN]]) {
        iot.setBadpin({});
        token.uses.length = 0;
        sent.length = 0;
        token.error = error;
        await requestSignature(signtype, 'sig-' + signtype);
        assert.deepEqual(token.uses, [signtype]);
        assert.equal(iot.getBadpin()[SERIAL], true, signtype);
        assert.equal(ca.channel.message, 'Invalid PIN');
        // the platform gets the failure
        let reply = lastReply();
        assert.equal(reply.type, 'signature response');
        assert.equal(reply.signed.success, false);
        // the next request isn't signed: the token isn't used again
        sent.length = 0;
        await requestSignature(signtype, 'sig-' + signtype + '-2');
        assert.deepEqual(token.uses, [signtype], signtype);
        reply = lastReply();
        assert.equal(reply.signed.success, false);
        assert.equal(reply.signed.siguuid, 'sig-' + signtype + '-2');
        assert.match(reply.signed.message, /PIN for this token was rejected/);
        // and it doesn't name the token
        assert.ok(reply.signed.message.indexOf(SERIAL) < 0);
    }
});

test('signatures queued behind the one whose login failed are not tried with the same PIN', async function() {
    token.error = NATIVE_WRONG_PIN;
    let requests = [];
    for(let i = 0; i < 3; i++) {
        let request = { siguuid: 'queued-' + i, request: { csr: 'csr', options: {} } };
        requests.push(receive({ type: 'signature request', ttl: 10, caindex: 0, signtype: 'csr', smime: zlib.deflateSync(JSON.stringify(request)).toString('base64') }));
    }
    await Promise.all(requests);
    await waitForQueue();
    // a YubiKey allows three tries
    assert.deepEqual(token.uses, ['csr']);
    assert.equal(sent.length, 3);
});

test('other signing errors leave the PIN alone', async function() {
    token.error = 'Could not sign the request: unsupported extension';
    await requestSignature('csr', 'sig-other');
    assert.equal(iot.getBadpin()[SERIAL], undefined);
    token.error = false;
    await requestSignature('csr', 'sig-other-2');
    assert.deepEqual(token.uses, ['csr', 'csr']);
    assert.equal(lastReply().signed.success, true);
});

test('while the PIN is rejected, a solicitation gets a signed busy reply that says why, not an offer', async function() {
    iot.setBadpin({ [SERIAL]: true });
    await solicit('sol-1');
    let reply = lastReply();
    assert.equal(reply.type, 'services busy');
    assert.equal(reply.signed.busy, true);
    assert.equal(reply.signed.siguuid, 'sol-1');
    assert.equal(reply.signed.token.pinState, 'rejected');
    assert.deepEqual(token.uses, []);
});

test('while the PIN is rejected, an expired channel certificate is not renewed for a reply', async function() {
    iot.setBadpin({ [SERIAL]: true });
    channel.current = false;
    await solicit('sol-2');
    await requestSignature('csr', 'sig-expired');
    await waitForQueue();
    assert.equal(sent.length, 0);
    assert.deepEqual(token.uses, []);
});

test('an offer waiting for a channel certificate renewal is dropped when the PIN is rejected meanwhile', async function() {
    channel.current = false;
    // a signature on the token holds the queue, so the offer waits behind it
    let queue = iot.getQueue(ca);
    queue.running = queue.limit;
    await solicit('sol-3');
    assert.equal(queue.tasks.length, 1);
    iot.setBadpin({ [SERIAL]: true });
    queue.running = 0;
    // the queue moves on when a task finishes
    let task = queue.tasks.shift();
    await new Promise(function(resolve) { task.task(resolve); });
    assert.equal(sent.length, 0);
    assert.deepEqual(token.uses, []);
});

test('a renewal whose login fails stops the token, natively signed too, and later renewals are skipped', async function() {
    token.error = NATIVE_WRONG_PIN;
    // close to expiring, so the renewal doesn't wait for a quiet moment after the other tests' messages
    ca.channel.certinfo.attributes['Not After'] = new Date(Date.now() + 5 * 60 * 1000).toISOString();
    iot.scheduleRenewal(ca, 0);
    await new Promise(function(resolve) { setTimeout(resolve, 20); });
    await waitForQueue();
    assert.deepEqual(token.uses, ['renewal']);
    assert.equal(iot.getBadpin()[SERIAL], true);
    iot.scheduleRenewal(ca, 0);
    await new Promise(function(resolve) { setTimeout(resolve, 20); });
    await waitForQueue();
    assert.deepEqual(token.uses, ['renewal']);
});

test('with the PIN accepted, the token offers and signs as before', async function() {
    await solicit('sol-4');
    assert.equal(lastReply().type, 'services offerred');
    await requestSignature('csr', 'sig-ok');
    assert.deepEqual(token.uses, ['csr']);
    assert.equal(lastReply().signed.success, true);
});

// pkcs11-provider (OpenSSL 3.0.13 + pkcs11-provider 0.3 on Ubuntu 24.04, SoftHSM) reports a rejected PIN for csr and crl only as a key
// it couldn't read; the same message comes from two key loads racing on one token with the right PIN (agent 1.0.1's parallel signing)
const PROVIDER_UNREADABLE_KEY = 'Using configuration from openssl.cnf\nCould not read CA private key from pkcs11:serial=' + SERIAL + ';id=%10;type=private\n';

// waits for done() (zlib and the stubs answer on later turns of the event loop; setTimeout may be mocked), up to 5 s
const settle = async function(done) {
    let started = Date.now();
    while(!done() && Date.now() - started < 5000) {
        await new Promise(setImmediate);
    }
}
// lets what is already under way finish, for checking that something did not happen
const flush = async function() {
    for(let i = 0; i < 100; i++) {
        await new Promise(setImmediate);
    }
}

test('a key pkcs11-provider couldn\'t read stops the token only when a login to the token rejects the PIN', async function() {
    for(let signtype of ['csr', 'crl']) {
        for(let [result, stopped] of [['rejected', true], ['accepted', false], ['unknown', false]]) {
            iot.setBadpin({});
            ca.channel.message = undefined;
            token.uses.length = 0;
            sent.length = 0;
            check.calls.length = 0;
            check.result = result;
            token.error = PROVIDER_UNREADABLE_KEY;
            await requestSignature(signtype, 'unreadable-' + signtype + '-' + result);
            // the token is asked with the agent's PIN, on its own slot
            assert.equal(check.calls.length, 1, signtype + ' ' + result);
            assert.deepEqual(check.calls[0], { module: ca.module, slotid: ca['token hexid'], serial: SERIAL, pin: '123456' });
            assert.equal(iot.getBadpin()[SERIAL] === true, stopped, signtype + ' ' + result);
            assert.equal(ca.channel.message, stopped ? 'Invalid PIN' : undefined);
            // the platform gets the signing error either way
            assert.equal(lastReply().signed.success, false);
            assert.equal(lastReply().signed.message, PROVIDER_UNREADABLE_KEY);
            // a rejected PIN isn't tried again; otherwise the next request uses the token (failing for another reason, so a
            // CRL isn't delivered to the platform)
            token.error = 'Could not sign: another reason';
            await requestSignature(signtype, 'unreadable-' + signtype + '-' + result + '-2');
            assert.deepEqual(token.uses, stopped ? [signtype] : [signtype, signtype], signtype + ' ' + result);
        }
    }
});

test('a login failure stops the token without asking it again, and other errors don\'t ask it at all', async function() {
    token.error = NATIVE_WRONG_PIN;
    await requestSignature('csr', 'login-1');
    assert.equal(iot.getBadpin()[SERIAL], true);
    assert.equal(check.calls.length, 0);
    iot.setBadpin({});
    token.error = 'Could not sign the request: unsupported extension';
    await requestSignature('csr', 'other-1');
    assert.equal(check.calls.length, 0);
    assert.equal(iot.getBadpin()[SERIAL], undefined);
});

test('a signature still running after 5 s has the PIN checked, and the next signature on the token waits for it to end, unless the PIN is rejected; no reply is made up, and a late result is handled as usual', async function(t) {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    let slotlib = require(path.join(root, 'lib/slotlib'));
    let signCMS = slotlib.signCMS;
    let pending = [];
    slotlib.signCMS = function(params, callback) { pending.push(callback); };
    // the check answers when the test says
    let answer = [];
    let checkPin = pincheck.checkPin;
    pincheck.checkPin = function(params, callback) { check.calls.push(params); answer.push(callback); };
    const cms = function(siguuid) {
        let request = { siguuid: siguuid, request: { options: { inform: 'PEM', outform: 'PEM' } } };
        return receive({ type: 'signature request', ttl: 10, caindex: 0, signtype: 'cms', smime: zlib.deflateSync(JSON.stringify(request)).toString('base64') });
    }
    try {
        for(let [result, stopped] of [['accepted', false], ['rejected', true]]) {
            iot.setBadpin({});
            check.calls.length = 0;
            answer.length = 0;
            pending.length = 0;
            sent.length = 0;
            let queue = iot.getQueue(ca);
            // a YubiKey signs one at a time: the second request waits behind the first
            await cms('hang-' + result);
            await cms('next-' + result);
            await settle(function() { return pending.length > 0; });
            await flush();
            assert.equal(pending.length, 1);
            assert.equal(queue.tasks.length, 1);
            t.mock.timers.tick(4999);
            await flush();
            assert.equal(check.calls.length, 0);
            t.mock.timers.tick(1);
            await settle(function() { return check.calls.length > 0; });
            // the PIN from the store, on the token's slot
            assert.deepEqual(check.calls[0], { module: ca.module, slotid: ca['token hexid'], serial: SERIAL, pin: '123456' });
            // the next signature doesn't start while the check runs
            await flush();
            assert.equal(queue.running, 1);
            assert.equal(pending.length, 1);
            answer[0](result, result == 'rejected' ? 'CKR_PIN_INCORRECT' : '');
            if(stopped) {
                await settle(function() { return queue.running == 0; });
            }
            await flush();
            assert.equal(iot.getBadpin()[SERIAL] === true, stopped, result);
            if(stopped) {
                // the waiting request isn't tried with the rejected PIN: it gets the refusal
                assert.equal(pending.length, 1, result);
                assert.match(lastReply().signed.message, /PIN for this token was rejected/);
                assert.equal(lastReply().signed.siguuid, 'next-' + result);
            } else {
                // a YubiKey can't sign two at once
                assert.equal(pending.length, 1, result);
                assert.equal(queue.running, 1);
                assert.equal(sent.length, 0);
            }
            // the first signature ends after all: its result goes to the platform as before
            let before = sent.length;
            pending.shift()(false, 'signed late');
            await settle(function() { return sent.length > before; });
            assert.equal(lastReply().signed.success, true);
            assert.equal(lastReply().signed.message, 'signed late');
            assert.equal(lastReply().signed.siguuid, 'hang-' + result);
            if(!stopped) {
                await settle(function() { return pending.length > 0; });
                assert.equal(pending.length, 1, 'the next signature starts when the first ended');
            }
            while(pending.length) {
                pending.shift()(false, 'signed');
            }
            t.mock.timers.tick(60000);
            await flush();
        }
    } finally {
        slotlib.signCMS = signCMS;
        pincheck.checkPin = checkPin;
    }
});

test('a signature that ends while its late PIN check runs doesn\'t start the next one before the check answers, and its end is logged', async function(t) {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    let slotlib = require(path.join(root, 'lib/slotlib'));
    let signCMS = slotlib.signCMS;
    let pending = [];
    slotlib.signCMS = function(params, callback) { pending.push(callback); };
    let answer = [];
    let checkPin = pincheck.checkPin;
    pincheck.checkPin = function(params, callback) { check.calls.push(params); answer.push(callback); };
    let logged = [];
    t.mock.method(console, 'log', function(line) { logged.push(String(line)); });
    const cms = function(siguuid) {
        let request = { siguuid: siguuid, request: { options: { inform: 'PEM', outform: 'PEM' } } };
        return receive({ type: 'signature request', ttl: 10, caindex: 0, signtype: 'cms', smime: zlib.deflateSync(JSON.stringify(request)).toString('base64') });
    }
    try {
        let queue = iot.getQueue(ca);
        await cms('slow-1');
        await cms('slow-2');
        await settle(function() { return pending.length > 0; });
        t.mock.timers.tick(5000);
        await settle(function() { return answer.length > 0; });
        // the first signature ends while the check runs: the second still waits
        pending.shift()(false, 'signed');
        await settle(function() { return sent.length > 0; });
        await flush();
        assert.equal(pending.length, 0);
        assert.equal(queue.running, 1);
        assert.ok(logged.some(function(l) { return /^The cms signature with PKIaaS test CA on token serial 10101010 ended after \d+ s$/.test(l); }));
        answer.shift()('accepted', '');
        await settle(function() { return pending.length > 0; });
        assert.equal(pending.length, 1);
        pending.shift()(false, 'signed');
        await settle(function() { return queue.running == 0; });
    } finally {
        slotlib.signCMS = signCMS;
        pincheck.checkPin = checkPin;
    }
});

test('a check that answers after the slots were reloaded doesn\'t stop the token, and a rejected PIN is logged with the token\'s answer', async function(t) {
    let answer = [];
    let checkPin = pincheck.checkPin;
    pincheck.checkPin = function(params, callback) { check.calls.push(params); answer.push(callback); };
    let logged = [];
    t.mock.method(console, 'log', function(line) { logged.push(String(line)); });
    try {
        token.error = PROVIDER_UNREADABLE_KEY;
        let done = requestSignature('csr', 'reload-1');
        await settle(function() { return answer.length > 0; });
        // the slots are reloaded (connectSlots starts a new PIN state) before the token answers
        iot.setBadpin({});
        answer.shift()('rejected', 'CKR_PIN_INCORRECT');
        await done;
        await flush();
        assert.equal(iot.getBadpin()[SERIAL], undefined);
        // one reply, once
        assert.equal(sent.length, 1);
        assert.ok(logged.indexOf('Ignoring the PIN check for token serial ' + SERIAL + ': the slots were reloaded while it ran') >= 0);
        done = requestSignature('csr', 'locked-1');
        await settle(function() { return answer.length > 0; });
        answer.shift()('rejected', 'CKR_PIN_LOCKED');
        await done;
        assert.equal(iot.getBadpin()[SERIAL], true);
        assert.ok(logged.indexOf('Invalid PIN for token serial ' + SERIAL + ' (the token answered CKR_PIN_LOCKED: the PIN is blocked; unblock it with the token\'s PUK or SO PIN). Not using the token until the slots are reloaded.') >= 0);
    } finally {
        pincheck.checkPin = checkPin;
    }
});

test('a channel renewal whose key pkcs11-provider couldn\'t read stops the token when the login check rejects the PIN, and is tried again in 5 minutes otherwise', async function(t) {
    // mocked for the whole test, so no renewal timer outlives it
    t.mock.timers.enable({ apis: ['setTimeout'] });
    for(let [result, stopped] of [['rejected', true], ['accepted', false]]) {
        iot.setBadpin({});
        token.uses.length = 0;
        check.calls.length = 0;
        check.result = result;
        token.error = PROVIDER_UNREADABLE_KEY;
        ca.channel.certinfo.attributes['Not After'] = new Date(Date.now() + 5 * 60 * 1000).toISOString();
        iot.scheduleRenewal(ca, 0);
        t.mock.timers.tick(0);
        await settle(function() { return check.calls.length > 0; });
        await flush();
        assert.deepEqual(token.uses, ['renewal']);
        assert.equal(check.calls[0].pin, '123456');
        assert.equal(iot.getBadpin()[SERIAL] === true, stopped, result);
        t.mock.timers.tick(5 * 60 * 1000);
        if(stopped) {
            await flush();
        } else {
            await settle(function() { return token.uses.length > 1 && check.calls.length > 1; });
            await flush();
        }
        assert.deepEqual(token.uses, stopped ? ['renewal'] : ['renewal', 'renewal'], result);
    }
});

test('at slot load, a channel whose key pkcs11-provider couldn\'t read shows Invalid PIN when the login check rejects the PIN, and the error otherwise', async function() {
    channel.current = false;
    for(let [result, stopped] of [['rejected', true], ['accepted', false]]) {
        iot.setBadpin({});
        token.uses.length = 0;
        check.result = result;
        token.error = PROVIDER_UNREADABLE_KEY;
        await new Promise(function(resolve) { iot.getChannels([], [ca], 0, resolve); });
        assert.deepEqual(token.uses, ['channel']);
        assert.equal(ca.channel.id, false);
        assert.equal(ca.channel.message, stopped ? 'Invalid PIN' : PROVIDER_UNREADABLE_KEY, result);
        assert.equal(iot.getBadpin()[SERIAL] === true, stopped, result);
    }
    // a login failure stops it without asking the token
    iot.setBadpin({});
    check.calls.length = 0;
    token.error = NATIVE_WRONG_PIN;
    await new Promise(function(resolve) { iot.getChannels([], [ca], 0, resolve); });
    assert.equal(ca.channel.message, 'Invalid PIN');
    assert.equal(check.calls.length, 0);
});

test('a channel certificate renewed for a message, whose key pkcs11-provider couldn\'t read, stops the token when the login check rejects the PIN', async function() {
    channel.current = false;
    for(let [result, stopped] of [['rejected', true], ['accepted', false]]) {
        iot.setBadpin({});
        token.uses.length = 0;
        check.calls.length = 0;
        check.result = result;
        token.error = PROVIDER_UNREADABLE_KEY;
        let err = await new Promise(function(resolve) { iot.signMessage({ cert: ca, signed: 'reply' }, resolve); });
        assert.equal(err, PROVIDER_UNREADABLE_KEY);
        assert.deepEqual(token.uses, ['channel']);
        assert.equal(check.calls.length, 1);
        assert.equal(iot.getBadpin()[SERIAL] === true, stopped, result);
    }
});

test('a message on a stopped token whose channel certificate isn\'t current isn\'t sent: renewing it would try the rejected PIN', async function() {
    channel.current = false;
    iot.setBadpin({ [SERIAL]: true });
    let err = await new Promise(function(resolve) { iot.signMessage({ cert: ca, signed: 'reply' }, resolve); });
    assert.deepEqual(token.uses, []);
    assert.equal(err, 'Not replying for PKIaaS test CA on token serial ' + SERIAL + ': its channel certificate would have to be renewed with the rejected PIN. Reload the slots after correcting it.');
    // with the PIN accepted it's renewed as before
    iot.setBadpin({});
    await new Promise(function(resolve) { iot.signMessage({ cert: ca, signed: 'reply' }, resolve); });
    assert.deepEqual(token.uses, ['channel']);
});

// How long the agent plans to sign for: the platform's maxWait, or its ttl when it sends none (platforms before maxWait).
// The clock is mocked; each signature ends when the test says.
const signingQueue = function(t) {
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() });
    let slotlib = require(path.join(root, 'lib/slotlib'));
    let signCMS = slotlib.signCMS;
    let pending = [];
    slotlib.signCMS = function(params, callback) { pending.push(callback); };
    t.after(function() { slotlib.signCMS = signCMS; });
    // a token of its own, so its queue starts empty; signatures took this long on average
    ca['token serial'] = 'token ' + t.name;
    let queue = iot.getQueue(ca);
    queue.duration = 6000;
    // the steps before a signature use zlib's threads, which the mocked clock doesn't drive
    const until = async function(check) {
        let end = performance.now() + 5000;
        while(!check() && performance.now() < end) {
            await new Promise(setImmediate);
        }
        assert.ok(check(), 'until(): still not true after 5 s: ' + check);
        await flush();
    }
    // the agent remembers every request it opened, so each test has its own
    const own = function(siguuid) { return t.name + ' ' + siguuid; }
    const times = function(extra) { return Object.assign({ ttl: 10 }, extra); }
    return {
        pending: pending,
        queue: queue,
        until: until,
        pass: async function(ms) { t.mock.timers.tick(ms); await flush(); },
        solicit: async function(siguuid, extra) {
            await receive(Object.assign(times(extra), { type: 'solicit signature', smime: JSON.stringify({ serial: '0102', thumbprint: 'aabb', siguuid: own(siguuid) }) }));
            await flush();
            return lastReply();
        },
        request: async function(siguuid, extra) {
            let request = { siguuid: own(siguuid), request: { options: { inform: 'PEM', outform: 'PEM' } } };
            // it starts, waits or is refused
            const seen = function() { return pending.length + queue.tasks.length + sent.length; }
            let before = seen();
            await receive(Object.assign(times(extra), { type: 'signature request', caindex: 0, signtype: 'cms', smime: zlib.deflateSync(JSON.stringify(request)).toString('base64') }));
            if(channel.current) {
                await until(function() { return seen() > before; });
            }
        },
        end: async function() { pending.shift()(false, 'signed'); await flush(); },
        replies: function() { return sent.map(function(s) { let signed = JSON.parse(s.signed); return Object.assign(signed, { siguuid: signed.siguuid.slice(t.name.length + 1) }); }); }
    };
}
const LONG = { maxWait: 25 };
const BUSY = 'The IoT HSM is too busy to sign in time. Try again later.';

test('an offer says how long it can wait and how many signatures are ahead, when the platform can wait longer', async function(t) {
    let q = signingQueue(t);
    assert.deepEqual((await q.solicit('free', LONG)).signed.signing, { waitSeconds: 25, ahead: 0, soon: true });
    await q.request('one', LONG);
    let second = await q.solicit('second', LONG);
    assert.equal(second.type, 'services offerred');
    assert.deepEqual(second.signed.signing, { waitSeconds: 25, ahead: 1, soon: false });
    await q.request('second', LONG);
    await q.request('third', LONG);
    // 6 s each: a fourth would end after 24 s, too late to get back in 25
    assert.equal((await q.solicit('fourth', LONG)).type, 'services busy');
    // no platform keeps a request waiting here for more than a minute
    assert.equal((await q.solicit('long', { maxWait: 3600 })).signed.signing.waitSeconds, 60);
});

test('a token too slow for the ttl never says a signature behind another comes soon', async function(t) {
    let q = signingQueue(t);
    q.queue.duration = 9500;
    await q.request('one', LONG);
    let reply = await q.solicit('second', LONG);
    assert.equal(reply.type, 'services offerred');
    assert.deepEqual(reply.signed.signing, { waitSeconds: 25, ahead: 1, soon: false });
    // the ttl alone can't judge such a token, so an older platform's request is still tried
    assert.equal((await q.solicit('older')).type, 'services offerred');
});

test('without a usable maxWait the ttl counts, as before', async function(t) {
    let q = signingQueue(t);
    await q.request('one');
    for(let extra of [{}, { maxWait: 5 }, { maxWait: '25' }, { maxWait: null }]) {
        let reply = await q.solicit('second', extra);
        assert.equal(reply.type, 'services busy', JSON.stringify(extra));
        assert.equal(reply.signed.signing, undefined);
    }
});

test('a signature queued behind slow ones starts when they end, one at a time, within maxWait', async function(t) {
    let q = signingQueue(t);
    for(let id of ['one', 'two', 'three']) {
        await q.request(id, LONG);
    }
    for(let left of [2, 1, 0]) {
        await q.until(function() { return q.pending.length > 0; });
        await q.pass(7000);
        assert.equal(q.pending.length, 1);
        assert.equal(q.queue.tasks.length, left);
        await q.end();
    }
    assert.deepEqual(q.replies().map(function(r) { return [r.siguuid, r.success]; }), [['one', true], ['two', true], ['three', true]]);
});

// SoftHSM writes the token's file again at every login, and an openssl process that opens the token at that moment can't read the key
test('a SoftHSM token gets one signature at a time, whatever SOFTHSM_CONCURRENCY says, and another token doesn\'t wait for it', async function(t) {
    ca.module = '/usr/lib/softhsm/libsofthsm2.so';
    let q = signingQueue(t);
    await q.request('one', LONG);
    await q.request('two', LONG);
    let queue = iot.getQueue(ca);
    assert.deepEqual([queue.running, queue.tasks.length], [1, 1]);
    assert.equal(iot.getQueue(Object.assign({}, ca, { 'token serial': '20202020' })).running, 0);
    await q.end();
    assert.deepEqual([queue.running, queue.tasks.length], [1, 0]);
    await q.end();
    assert.equal(queue.running, 0);
    assert.deepEqual(q.replies().map(function(r) { return r.siguuid; }), ['one', 'two']);
});

test('Google KMS signs several requests at once', function() {
    assert.equal(iot.getQueue(Object.assign({}, ca, { module: '/usr/lib/kms/libkmsp11.so' })).limit, 4);
});

test('requests offered together that no longer fit are refused at once, as busy', async function(t) {
    let q = signingQueue(t);
    for(let id of ['one', 'two', 'three', 'four']) {
        await q.request(id, LONG);
    }
    assert.equal(q.queue.tasks.length, 2);
    assert.deepEqual(q.replies(), [{ success: false, siguuid: 'four', message: BUSY, busy: true }]);
});

test('a queued request the wait has left too little time is refused, and not once the platform gave up', async function(t) {
    let q = signingQueue(t);
    await q.request('slow', LONG);
    await q.request('waits', LONG);
    await q.pass(20000);
    await q.end();
    await q.until(function() { return sent.length == 2; });
    assert.equal(q.pending.length, 0);
    assert.deepEqual(q.replies().map(function(r) { return [r.siguuid, r.success, r.busy]; }), [['slow', true, undefined], ['waits', false, true]]);
    sent.length = 0;
    // an older platform's request, which is over after 10 s
    q.queue.duration = 1000;
    await q.request('slow-2', LONG);
    await q.request('over');
    await q.pass(11000);
    await q.end();
    assert.deepEqual(q.replies().map(function(r) { return r.siguuid; }), ['slow-2']);
});

test('a signature that never ends frees the token when the platform gave up on it', async function(t) {
    let q = signingQueue(t);
    await q.request('hangs', LONG);
    await q.pass(5000);
    await q.pass(19000);
    assert.equal(q.queue.running, 1);
    await q.pass(1000);
    assert.equal(q.queue.running, 0);
    // it counts as 10 s, not 25, so the token doesn't look busy for long
    assert.equal(Math.round(q.queue.duration), 6000 * 0.8 + 10000 * 0.2);
});

test('a refusal never renews an expired channel certificate on the token, and an offer that has to keeps the ttl', async function(t) {
    let q = signingQueue(t);
    await q.request('one', LONG);
    await q.request('two', LONG);
    await q.request('three', LONG);
    channel.current = false;
    token.uses.length = 0;
    await q.request('four', LONG);
    await receive({ type: 'solicit signature', ttl: 10, maxWait: 25, smime: JSON.stringify({ serial: '0102', thumbprint: 'aabb', siguuid: 'five' }) });
    await flush();
    assert.equal(sent.length, 0);
    assert.deepEqual(token.uses, []);
    assert.equal(q.queue.tasks.length, 2);
});
