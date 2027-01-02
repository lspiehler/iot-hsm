const smimelib = require('./smime/index');
const openssl2 = require('./openssl2');
const slotlib = require('./slotlib');
const pubnublib = require('./pubnub');
const statelib = require('./statelib');
const common = require('./common');
const agentinfo = require('./agentInfo');
const nativeSigning = require('./nativeSigning');
var zlib = require('zlib');
const crypto = require('crypto');
var config = require('../config');
var pinlib = require('../lib/pin');
const pincheck = require('./pinCheck');
var queues = {};
var pubnub = false;
var certs = [];
var subscribeid = false;
var publishid = false;
var moment = require('moment');
const defaultttl = 5;
//the platform's TTL started before the agent received the message, and the response still has to get back and be processed in time
const responsemargin = 1000;
//the longest wait for a signature a platform can ask for, in seconds
const maxsignwait = 60;
//the longest time of one task that counts in a token's average, so a signature that hangs doesn't make the token look busy for long
const longestsample = 10 * 1000;
//older platforms show this text, newer ones have their own for a response with busy
const toobusy = 'The IoT HSM is too busy to sign in time. Try again later.';
var badpin = {};
var seenrequests = {};
var renewtimers = [];
var lastmessage = 0;

const smimeformat = 'SMIME';
//the platform signs its messages with a certificate with this common name; the message CA could issue certificates to others
const platformsigner = 'PKIaaS.io SMIME Certificate';

var checkPlatformSigner = function(signercert) {
    let signer;
    try {
        signer = new crypto.X509Certificate(signercert);
    } catch(e) {
        return 'Unable to read the message signer certificate';
    }
    let cn = signer.subject.split('\n').filter(function(line) { return line.indexOf('CN=') == 0; });
    if(cn.length != 1 || cn[0] != 'CN=' + platformsigner || !signer.keyUsage || signer.keyUsage.indexOf('1.3.6.1.5.5.7.3.4') < 0) {
        return 'Message was not signed by the ' + config.PLATFORMFQDN + ' signing certificate';
    }
    return false;
}

var verifyMessage = function(message, callback) {
    smimelib.x509.getCACert(function(err, ca) {
        if(err) {
            console.log(err);
            callback(err, false);
        } else {
            openssl2.smime.verify({format: smimeformat, ca: ca, data: message}, function(err, verify) {
            // smimelib.verify({ca: ca, smime: message}, function(err, verify) {
                if(err) {
                    console.log(err);
                    callback(err, false);
                } else {
                    let signererr = checkPlatformSigner(verify.signercert);
                    if(signererr) {
                        console.log(signererr);
                        callback(signererr, false);
                    } else {
                        callback(false, verify);
                    }
                }
            });
        }
    });
}

var encryptMessage = function(params, callback) {
    let input = Buffer.from(params.signed, 'utf8');
    zlib.deflate(input, function(err, buf) {
        if(err) {
            callback(err, false);
        } else {
            openssl2.smime.encrypt({format: smimeformat, cert: params.enccert, data: buf}, function(err, smimeenc) {
            // smimelib.encrypt({cert: params.enccert, data: buf}, function(err, smimeenc) {
                if(err) {
                    callback(err, false);
                } else {
                    callback(err, smimeenc.data);
                }
            });
        }
    });
}

var sendEncryptedMessage = function(params, callback) {
    encryptMessage(params, function(err, smimeenc) {
        if(err) {
            callback(err, false);
        } else {
            sendSignedMessage({publisher: params.publisher, channel: params.channel, cert: params.signcert, signed: smimeenc, unsigned: params.unsigned}, function(err, resp) {
                if(err) {
                    callback(err, false);
                } else {
                    callback(false, resp);
                }
            });
        }
    });
}

var signMessage = function(params, callback) {
    //a channel certificate that isn't current is renewed with the CA key, which would try a rejected PIN again
    if(badpin[params.cert['token serial']] && !smimelib.x509.isCurrent(params.cert)) {
        callback('Not replying for ' + params.cert.label + ' on token serial ' + params.cert['token serial'] + ': its channel certificate would have to be renewed with the rejected PIN. Reload the slots after correcting it.', false);
        return;
    }
    smimelib.x509.getCert(params.cert, function(err, newcert) {
        if(err) {
            //a channel certificate renewed for this message is signed with the CA key
            checkFailureWithStoredPin(params.cert, err, function() {
                callback(err, false);
            });
        } else {
            //cert.channel.cert = newcert;
            openssl2.smime.sign({format: smimeformat, cert: newcert, key: params.cert.channel.key.base64, password: params.cert.channel.key.pass, data: params.signed}, function(err, smimesign) {
            // smimelib.sign({cert: newcert, key: params.cert.channel.key, data: params.signed}, function(err, smimesign) {
                if(err) {
                    callback(err, false);
                } else {
                    callback(false, smimesign.data);
                }
            });
        }
    });
}

var sendSignedMessage = function(params, callback) {
    signMessage(params, function(err, smimesign) {
        if(err) {
            callback(err, false);
        } else {
            params.unsigned.smime = smimesign
            //pubnub.sendMessage({meta: {uuid: params.publisher}, channel: params.channel, message: params.unsigned}, function(status, response) {
            pubnub.sendMessage({channel: params.channel, message: params.unsigned}, function(status, response) {
                if(status.error) {
                    callback(status.error, status);
                } else {
                    callback(false, response);
                }
            });
        }
    });
}

function findCA(ca) {
    for(let i = 0; i <= certs.length - 1; i++) {
        if(ca.serial==certs[i].certinfo.attributes['Serial Number'].split(':').join('').toLowerCase() && ca.thumbprint==certs[i].certinfo.attributes['Thumbprint'].split(':').join('').toLowerCase()) {
            return i;
        }
    }
    return -1;
}

var isLoginFailure = pincheck.isLoginFailure;

//how OpenSSL's pkcs11-provider reports a key it couldn't load: a rejected PIN, a missing key, or another program's login to a SoftHSM token.
//'Could not read CA private key from <uri>' (openssl ca: csr and crl), and from node-pki-signer's openssl-pkcs11 backend
//'openssl dgst: Could not find|read private key' or 'Could not open file or uri for loading [private] key' (OpenSSL 3.0 to 3.5)
var isUnreadableKey = function(err) {
    return /Could not (find|read|open file or uri for loading)( CA)?( private)? key/.test(String(err));
}

//retrying a wrong PIN would block it on the token, so the token isn't used again until the slots are reloaded
// Answers a signature request: success with the result, or the error. The signed part goes to the platform
// encrypted to its certificate; callback(err) reports what failed. busy: the token has no time for the request.
var sendSignatureResponse = function(params, ca, siguuid, err, result, callback, busy) {
    let signed = {
        success: !err,
        siguuid: siguuid,
        message: err || result
    }
    if(busy) {
        signed.busy = true;
    }
    let unsigned = {
        type: 'signature response',
        siguuid: siguuid,
        uuid: params.message.publisher
    }
    sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(senderr, resp) {
        callback(senderr || err, false);
    });
}

//a rejected PIN stops the token, so the next signature doesn't try it again (a YubiKey allows three tries). A key pkcs11-provider
//couldn't read can also come from the right PIN, so the token is asked first; callback() when the token is stopped or not
var checkSigningFailure = function(cert, pin, err, callback) {
    if(isLoginFailure(err)) {
        stopToken(cert);
        callback();
    } else if(isUnreadableKey(err)) {
        confirmPin(cert, pin, 'the token\'s key could not be read', callback);
    } else {
        callback();
    }
}

//as checkSigningFailure, for the channel certificate, which lib/smime/x509.js signs with the PIN it reads itself
var checkFailureWithStoredPin = function(cert, err, callback) {
    if(!isLoginFailure(err) && !isUnreadableKey(err)) {
        callback();
        return;
    }
    readUserPin(cert, function(pin) {
        checkSigningFailure(cert, pin, err, callback);
    });
}

//as confirmPin, with the PIN from the store (false when it can't be read)
var confirmStoredPin = function(cert, why, callback) {
    readUserPin(cert, function(pin) {
        confirmPin(cert, pin, why, callback);
    });
}

var readUserPin = function(cert, callback) {
    pinlib.getPins({serial: cert['token serial']}, function(pinerr, pins) {
        callback(pinerr ? false : (pins ? pins.USERPIN : config.USERPIN));
    });
}

//logs in to the token to tell a rejected PIN from another cause; why says what made the agent check
var confirmPin = function(cert, pin, why, callback) {
    if(badpin[cert['token serial']]) {
        callback();
        return;
    }
    console.log('Checking the PIN for token serial ' + cert['token serial'] + ' (' + cert.label + '): ' + why);
    //reloading the slots during the check starts over with a new PIN state, which this answer doesn't belong to
    let pinstate = badpin;
    pincheck.checkPin({module: cert.module, slotid: cert['token hexid'], serial: cert['token serial'], pin: pin}, function(result, detail) {
        if(pinstate !== badpin || certs.indexOf(cert) < 0) {
            console.log('Ignoring the PIN check for token serial ' + cert['token serial'] + ': the slots were reloaded while it ran');
        } else if(result == 'rejected') {
            stopToken(cert, detail);
        } else if(result == 'accepted') {
            console.log('Token serial ' + cert['token serial'] + ' accepted the PIN, so it stays in use');
        } else {
            console.log('Could not check the PIN for token serial ' + cert['token serial'] + ', so it stays in use: ' + detail);
        }
        callback();
    });
}

//answer: what the token said to the PIN check (CKR_PIN_INCORRECT or CKR_PIN_LOCKED), when it was asked
var stopToken = function(cert, answer) {
    badpin[cert['token serial']] = true;
    cert.channel.message = 'Invalid PIN';
    let said = '';
    if(answer == 'CKR_PIN_LOCKED') {
        said = ' (the token answered CKR_PIN_LOCKED: the PIN is blocked; unblock it with the token\'s PUK or SO PIN)';
    } else if(answer) {
        said = ' (the token answered ' + answer + ')';
    }
    console.log('Invalid PIN for token serial ' + cert['token serial'] + said + '. Not using the token until the slots are reloaded.');
}

//a signature request is encrypted to a channel key that is replaced at least once per channel certificate lifetime, so remembering request IDs for longer than that stops a captured request from being replayed
var isReplay = function(siguuid) {
    let now = Date.now();
    for(let id in seenrequests) {
        if(now - seenrequests[id] > (smimelib.x509.lifetime + 60) * 60 * 1000) {
            delete seenrequests[id];
        }
    }
    if(!siguuid || seenrequests[siguuid]) {
        return true;
    }
    seenrequests[siguuid] = now;
    return false;
}

//the platform encrypts to the certificate in the services offer, which may be the previous one if the channel key was renewed in between
var decryptChannel = function(channel, data, callback) {
    openssl2.smime.decrypt({format: smimeformat, data: data, cert: channel.cert, key: channel.key.base64, password: channel.key.pass }, function(err, decrypt) {
        if(err && channel.previous && Date.now() < channel.previous.until) {
            openssl2.smime.decrypt({format: smimeformat, data: data, cert: channel.previous.cert, key: channel.previous.key.base64, password: channel.previous.key.pass }, function(preverr, prevdecrypt) {
                if(preverr) {
                    callback(err, false);
                } else {
                    console.log('Decrypted a signature request with the previous channel key');
                    callback(false, prevdecrypt);
                }
            });
        } else {
            callback(err, decrypt);
        }
    });
}

//the content of a signature request, encrypted to the channel key; no use of the token
var openRequest = function(ca, data, callback) {
    decryptChannel(ca.channel, data, function(err, decrypt) {
        if(err) {
            callback(err, false);
            return;
        }
        zlib.inflate(decrypt.data, function(err, buf) {
            if(err) {
                callback(err, false);
                return;
            }
            let request;
            try {
                request = JSON.parse(buf.toString());
            } catch(e) {
                callback('The signature request is not JSON', false);
                return;
            }
            callback(false, request);
        });
    });
}

//answers a signature request the token has no time for, so the platform doesn't wait for it. Nothing here may use the token
var refuseTooBusy = function(params, ca, callback) {
    if(!smimelib.x509.isCurrent(ca)) {
        callback('the channel certificate for ' + ca.label + ' would have to be renewed on the token first');
        return;
    }
    openRequest(ca, params.verified.data, function(err, vmsg) {
        if(err) {
            callback(err);
        } else if(isReplay(vmsg.siguuid)) {
            callback('the signature request was already processed');
        } else {
            sendSignatureResponse(params, ca, vmsg.siguuid, toobusy, false, function(err) {
                callback(err == toobusy ? false : err);
            }, true);
        }
    });
}

function processSignature(params, callback) {
    var ca = certs[params.message.message.caindex];
    if(ca) {
        openRequest(ca, params.verified.data, function(err, vmsg) {
            if(err) {
                callback(err, false);
            } else {
                pinlib.getPins({serial: ca['token serial']},function(err, pins) {
                    if(err) {
                        callback('Failed to get pins', false);
                    } else {
                        //console.log(pins);
                        let userpin;
                        if(pins) {
                            userpin = pins.USERPIN;
                        } else {
                            userpin = config.USERPIN;
                        }
                        if(isReplay(vmsg.siguuid)) {
                            callback('Ignoring a signature request that was already processed', false);
                            return;
                        }
                        //the PIN was rejected after the offer, e.g. by a signature queued before this one
                        if(badpin[ca['token serial']]) {
                            let pinerr = 'Not signing: the IoT HSM\'s PIN for this token was rejected. Reload the slots after correcting it.';
                            //replying with an expired channel certificate would renew it on the token
                            if(!smimelib.x509.isCurrent(ca)) {
                                callback(pinerr, false);
                                return;
                            }
                            let signed = {
                                success: false,
                                siguuid: vmsg.siguuid,
                                message: pinerr
                            }
                            let unsigned = {
                                type: 'signature response',
                                siguuid: vmsg.siguuid,
                                uuid: params.message.publisher
                            }
                            sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                callback(err || pinerr, false);
                            });
                            return;
                        }
                        //let caindex = findCA(vmsg.request.ca);
                        //let ca = certs[caindex];
                        //console.log(message);
                        if(params.message.message.signtype=='csr') {
                            slotlib.signCSR({ publiccert: ca.base64, slotid: ca['token hexid'], csr: vmsg.request.csr, options: vmsg.request.options, module: ca.module, serial: ca['token serial'], pin: userpin, objectid: ca['ID']}, function(csrerr, signedcert) {
                                if(csrerr) {
                                    checkSigningFailure(ca, userpin, csrerr, function() {
                                        let signed = {
                                            success: false,
                                            siguuid: vmsg.siguuid,
                                            message: csrerr
                                        }
                                        let unsigned = {
                                            type: 'signature response',
                                            siguuid: vmsg.siguuid,
                                            uuid: params.message.publisher
                                        }
                                        sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                            if(err) {
                                                callback(err, false);
                                            } else {
                                                callback(csrerr, false);
                                            }
                                        });
                                    });
                                } else {
                                    let signed = {
                                        success: true,
                                        siguuid: vmsg.siguuid,
                                        message: signedcert
                                    }
                                    let unsigned = {
                                        type: 'signature response',
                                        siguuid: vmsg.siguuid,
                                        uuid: params.message.publisher
                                    }
                                    sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                        if(err) {
                                            //console.log(err);
                                            callback(err, false);
                                        } else {
                                            callback(false, false);
                                        }
                                    });
                                }
                            });
                        } else if(params.message.message.signtype=='ct-final') {
                            //the final certificate for a CT precertificate this key signed (node-pki-signer checks that)
                            let request = vmsg.request || {};
                            if(!nativeSigning.canSignFinalCertificates()) {
                                sendSignatureResponse(params, ca, vmsg.siguuid, 'This IoT HSM agent can\'t sign CT final certificates: it needs Node 24.11 or later and node-pki-signer 0.4.0 or later', false, callback);
                            } else if(typeof request.precertificate != 'string' || typeof request.sctList != 'string') {
                                sendSignatureResponse(params, ca, vmsg.siguuid, 'The CT final certificate request has no precertificate or SCT list', false, callback);
                            } else {
                                slotlib.signFinalCertificate({ publiccert: ca.base64, precertificate: request.precertificate, sctList: Buffer.from(request.sctList, 'base64'), module: ca.module, serial: ca['token serial'], pin: userpin, objectid: ca['ID']}, function(finalerr, finalcert) {
                                    if(finalerr) {
                                        checkSigningFailure(ca, userpin, finalerr, function() {
                                            sendSignatureResponse(params, ca, vmsg.siguuid, finalerr, finalcert, callback);
                                        });
                                    } else {
                                        sendSignatureResponse(params, ca, vmsg.siguuid, finalerr, finalcert, callback);
                                    }
                                });
                            }
                        } else if(params.message.message.signtype=='cms') {
                            // console.log(JSON.stringify(vmsg, null, 2));
                            slotlib.signCMS({
                                inform: vmsg.request.options.inform,
                                outform: vmsg.request.options.outform,
                                publiccert: ca.base64,
                                // key: senderrsa.data,
                                data: vmsg.request.options.data,
                                encoding: vmsg.request.options.encoding,
                                addcerts: vmsg.request.options.addcerts,
                                module: ca.module,
                                serial: ca['token serial'],
                                pin: userpin,
                                smimecap: vmsg.request.options.smimecap,
                                contenttype: vmsg.request.options.contenttype,
                                objectid: ca['ID']
                            }, function(cmserr, signedcms) {
                                if(cmserr) {
                                    checkSigningFailure(ca, userpin, cmserr, function() {
                                        let signed = {
                                            success: false,
                                            siguuid: vmsg.siguuid,
                                            message: cmserr
                                        }
                                        let unsigned = {
                                            type: 'signature response',
                                            siguuid: vmsg.siguuid,
                                            uuid: params.message.publisher
                                        }
                                        sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                            if(err) {
                                                callback(err, false);
                                            } else {
                                                callback(cmserr, false);
                                            }
                                        });
                                    });
                                } else {
                                    let signed = {
                                        success: true,
                                        siguuid: vmsg.siguuid,
                                        message: signedcms
                                    }
                                    let unsigned = {
                                        type: 'signature response',
                                        siguuid: vmsg.siguuid,
                                        uuid: params.message.publisher
                                    }
                                    sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                        if(err) {
                                            //console.log(err);
                                            callback(err, false);
                                        } else {
                                            callback(false, false);
                                        }
                                    });
                                }
                            });
                        } else if(params.message.message.signtype=='crl') {
                            //console.log(vmsg);
                            let signed = {
                                success: false,
                                siguuid: vmsg.siguuid,
                                message: null
                            }
                            let unsigned = {
                                type: 'signature response',
                                siguuid: vmsg.siguuid,
                                uuid: params.message.publisher
                            }
                            pinlib.getPins({serial: ca['token serial']},function(err, pins) {
                                if(err) {
                                    callback('Failed to get pins', false);
                                } else {
                                    //console.log(pins);
                                    let userpin;
                                    if(pins) {
                                        userpin = pins.USERPIN;
                                    } else {
                                        userpin = config.USERPIN;
                                    }
                                    slotlib.signCRL({ publiccert: ca.base64, slotid: ca['token hexid'], database: vmsg.request.database, days: vmsg.request.days, module: ca.module, serial: ca['token serial'], pin: userpin, objectid: ca['ID']}, function(crlerr, signedcrl) {
                                        if(crlerr) {
                                            checkSigningFailure(ca, userpin, crlerr, function() {
                                                signed.message = crlerr;
                                                sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                                    if(err) {
                                                        callback(err, false);
                                                    } else {
                                                        callback(crlerr, false);
                                                    }
                                                });
                                            });
                                        } else {
                                            //console.log(signedcrl);
                                            signed.message = signedcrl;
                                            let serial = ca.certinfo.attributes['Serial Number'].toLowerCase().split(':').join('');
                                            let thumbprint = ca.certinfo.attributes['Thumbprint'].toLowerCase().split(':').join('');
                                            var options = {
                                                host: config.PLATFORMFQDN,
                                                port: 443,
                                                path: '/api/public/delivercrl/' + serial + '/' + thumbprint,
                                                method: 'POST',
                                                headers: {
                                                    'Content-Type': 'application/json'
                                                }
                                            }
                                            encryptMessage({enccert: params.verified.signercert, signed: JSON.stringify(signed)}, function(err, smimeenc) {
                                                if(err) {
                                                    signed.message = err;
                                                    sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                                        if(err) {
                                                            callback(err, false);
                                                        } else {
                                                            callback(false, false);
                                                        }
                                                    });
                                                } else {
                                                    signMessage({cert: ca, signed: smimeenc}, function(err, smimesign) {
                                                        if(err) {
                                                            signed.message = err;
                                                            sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                                                if(err) {
                                                                    callback(err, false);
                                                                } else {
                                                                    callback(false, false);
                                                                }
                                                            });
                                                        } else {
                                                            common.request({options: options, body: JSON.stringify({smime: smimesign})}, function(err, resp) {
                                                                if(err) {
                                                                    signed.message = err;
                                                                    sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                                                        if(err) {
                                                                            callback(err, false);
                                                                        } else {
                                                                            callback(false, false);
                                                                        }
                                                                    });
                                                                } else {
                                                                    signed.message = 'crl uploaded';
                                                                    signed.success = true;
                                                                    sendEncryptedMessage({publisher: params.message.publisher, channel: params.message.channel, signcert: ca, enccert: params.verified.signercert, signed: JSON.stringify(signed), unsigned: unsigned}, function(err, resp) {
                                                                        if(err) {
                                                                            callback(err, false);
                                                                        } else {
                                                                            callback(false, false);
                                                                        }
                                                                    });
                                                                }
                                                            });
                                                        }
                                                    });
                                                }
                                            });
                                        }
                                    });
                                }
                            });
                        } else {
                            console.log('Unrecognized signtype');
                        }
                    }
                });
            }
        });
    } else {
        //without the CA there's no key to decrypt the request or sign a response with, so the platform's request times out
        callback('Failed to find CA on HSM for signature request ' + params.message.message.caindex, false);
    }
}

//how many requests one token signs at once. Google KMS can sign several. A YubiKey signs one at a time, and so does a SoftHSM token:
//SoftHSM writes the token's file again at every login, and another openssl process that opens the token at that moment finds no token
//('Could not read CA private key from pkcs11:...')
var getConcurrency = function(module) {
    if(module.split('/').at(-1) == 'libkmsp11.so') {
        return parseInt(config.GOOGLE_KMS_CONCURRENCY) || 4;
    }
    return 1;
}

//each token has its own queue, so a slow token doesn't hold up the others
var getQueue = function(cert) {
    let id = cert.module + ' ' + cert['token serial'];
    if(!queues.hasOwnProperty(id)) {
        queues[id] = {
            running: 0,
            limit: getConcurrency(cert.module),
            tasks: [],
            //running average of how long a task with an expiry time takes on this token, in milliseconds
            duration: 0
        }
    }
    return queues[id];
}

//tasks that use the token wait in its queue, first in first out; a task with an expiry time is dropped when the wait has left it too little time to finish
//a TTL too short even for an idle token (a YubiKey with an older platform's 5 s) can't be judged this way, so those requests are tried as before
var fitsIdle = function(queue, ttl) {
    return ttl > queue.duration + responsemargin;
}

//how many seconds the platform waits for the signature: its maxWait, which older platforms don't send, or its ttl
var getSignWait = function(message) {
    let ttl = message.ttl || defaultttl;
    return Number.isFinite(message.maxWait) && message.maxWait > ttl ? Math.min(message.maxWait, maxsignwait) : ttl;
}

//whether a signature asked for now would end and get back before expires
var endsInTime = function(queue, expires) {
    if(queue.running < queue.limit && queue.tasks.length == 0) {
        return true;
    }
    let wait = Math.ceil((queue.tasks.length + 1) / queue.limit) * queue.duration;
    return Date.now() + wait + queue.duration + responsemargin < expires;
}

//whether to take a request: it ends in time, or even an idle token would be too slow, so it is tried as before
var canFinishInTime = function(queue, expires) {
    return !fitsIdle(queue, expires - Date.now()) || endsInTime(queue, expires);
}

//late(release), when given, runs when the task is still running after 5 s. After release() the task keeps its place until it ends
//or expires, so a token that signs one at a time isn't asked for two; release(true) starts the next task at once. A task without late
//(a channel certificate renewal) gives up its place after 5 s.
//dropped(), when given, runs instead of the task when too little time is left for it, unless the platform already gave up
var queueTask = function(cert, task, expires, late, dropped) {
    let queue = getQueue(cert);
    queue.tasks.push({
        expires: expires || Infinity,
        ttl: expires ? expires - Date.now() : Infinity,
        task: task,
        late: late,
        dropped: dropped
    });
    processQueue(queue);
}

var processQueue = function(queue) {
    while(queue.running < queue.limit && queue.tasks.length > 0) {
        let next = queue.tasks.shift();
        //under overload, working on requests the platform will have given up on by the time they finish would leave no time for the newer ones
        if(Date.now() >= next.expires || (fitsIdle(queue, next.ttl) && Date.now() + queue.duration + responsemargin >= next.expires)) {
            console.log('Flushing queued message with expired TTL. Probably received too many requests : (');
            console.log('Remaining message queue length: ' + queue.tasks.length);
            if(next.dropped && Date.now() < next.expires) {
                next.dropped();
            }
            continue;
        }
        runTask(queue, next);
    }
}

var runTask = function(queue, next) {
    queue.running++;
    let started = Date.now();
    let finished = false;
    //the task's late check is running: only its release() moves the queue on
    let held = false;
    let ended = false;
    let timeout;
    let done = function() {
        if(finished) {
            return;
        }
        finished = true;
        clearTimeout(timeout);
        queue.running--;
        if(next.expires != Infinity) {
            let took = Math.min(Date.now() - started, longestsample);
            queue.duration = queue.duration ? queue.duration * 0.8 + took * 0.2 : took;
        }
        console.log('Remaining message queue length: ' + queue.tasks.length);
        processQueue(queue);
    }
    let release = function(now) {
        held = false;
        if(now || ended) {
            done();
        } else {
            timeout = setTimeout(function() {
                console.log('A signature is still running after the platform gave up on it. Allowing more messages...');
                done();
            }, Math.max(next.expires - Date.now(), 0));
        }
    }
    timeout = setTimeout(function() {
        if(next.late) {
            held = true;
            next.late(release);
        } else {
            console.log('CALLED MESSAGE TIMEOUT. Message took more than 5 seconds. Allowing more messages...');
            done();
        }
    }, 5000);
    next.task(function(err) {
        if(err) {
            console.log(err);
        }
        ended = true;
        if(!held) {
            done();
        }
    });
}

//renew channel certificates halfway through their remaining lifetime, so a request never waits for a renewal on the HSM
var scheduleRenewal = function(cert, delay) {
    if(delay === undefined) {
        delay = Math.max(moment(cert.channel.certinfo.attributes['Not After']).diff(moment()) / 2, 60 * 1000);
    }
    delay = Math.min(delay, 2147483647);
    let timer = setTimeout(function() {
        renewtimers.splice(renewtimers.indexOf(timer), 1);
        queueTask(cert, function(callback) {
            //the slots were reloaded since this was scheduled, or the PIN was rejected and the token waits for a reload
            if(certs.indexOf(cert) < 0 || badpin[cert['token serial']]) {
                callback(false);
                return;
            }
            //a renewal between a services offer and its signature request would delay the signature past the platform's timeout,
            //so wait for a quiet moment unless the certificate is getting close to expiring
            if(Date.now() - lastmessage < 10 * 1000 && moment(cert.channel.certinfo.attributes['Not After']).diff(moment(), 'minutes') > Math.max(smimelib.x509.lifetime / 4, 10)) {
                scheduleRenewal(cert, 15 * 1000);
                callback(false);
                return;
            }
            console.log(new Date + ' - Renewing the channel certificate for ' + cert.label + ' on token serial ' + cert['token serial'] + '...');
            smimelib.x509.renewCert(cert, function(err) {
                if(certs.indexOf(cert) < 0) {
                    callback(false);
                } else if(err) {
                    checkFailureWithStoredPin(cert, err, function() {
                        if(badpin[cert['token serial']]) {
                            callback('Failed to renew the channel certificate for ' + cert.label + ': invalid PIN for token serial ' + cert['token serial'] + '. Not retrying until the slots are reloaded.');
                        } else {
                            scheduleRenewal(cert, 5 * 60 * 1000);
                            callback('Failed to renew the channel certificate for ' + cert.label + ', trying again in 5 minutes: ' + err);
                        }
                    });
                } else {
                    console.log('Renewed the channel certificate for ' + cert.label + ', valid until ' + cert.channel.certinfo.attributes['Not After']);
                    scheduleRenewal(cert);
                    callback(false);
                }
            });
        });
    }, delay);
    renewtimers.push(timer);
}

//offers and the checks before a signature don't use the HSM, so they happen right away instead of waiting behind signatures
function messageReceived(message, callback) {
    //console.log(message);
    let recvtime = Date.now();
    lastmessage = recvtime;
    let ttl = message.message.ttl || defaultttl;
    let expires = recvtime + ttl * 1000;
    let signwait = getSignWait(message.message);
    let signexpires = recvtime + signwait * 1000;
    if(message.message.uuid == null || message.message.uuid==pubnub.getUUID()) {
        verifyMessage(message.message.smime, function(err, resp) {
            if(err) {
                //console.log(message);
                //console.log('Failed to verify message');
                callback(err, false);
            } else {
                //console.log(message);
                if(message.message.type=='solicit signature') {
                    console.log(new Date + ' - Received a verified "' + message.message.type + '" message. Offerring services...');
                    let vmsg = JSON.parse(resp.data.toString());
                    //console.log(pubnub.getUUID());
                    let caindex = findCA(vmsg);
                    let ca = certs[caindex];
                    //console.log(caindex);
                    //console.log(ca);
                    if(!ca) {
                        console.log('This HSM does not have the requested CA. Not offering services.');
                        callback(false, false);
                        return;
                    }
                    let signed = {
                        uuid: pubnub.getUUID(),
                        caindex: caindex,
                        siguuid: vmsg.siguuid,
                        //node-openssl-cert2 0.7.38 escapes '/', '+' and '\\' in subjects, so the platform may send them
                        subjectEscaping: true
                    }
                    //with an expired channel certificate the offer itself waits for the token, and the platform waits for offers only for its ttl
                    let current = smimelib.x509.isCurrent(ca);
                    let queue = getQueue(ca);
                    let fits = canFinishInTime(queue, current ? signexpires : expires);
                    if(signwait > ttl) {
                        //how long the platform can wait for the signature, how many are ahead of it, and whether it fits in the ttl:
                        //if not, the platform first listens a moment for an appliance that is free
                        signed.signing = {
                            waitSeconds: signwait,
                            ahead: queue.running + queue.tasks.length,
                            soon: endsInTime(queue, expires)
                        }
                    }
                    //optional details (version, capabilities, token) the platform shows, added when the reply is sent so the clock is current;
                    //older platforms ignore them, and a reply without them still works, so a failure here must not stop it
                    let withDetails = function() {
                        try {
                            Object.assign(signed, agentinfo.offerFields(ca, {badpin: badpin[ca['token serial']] === true}));
                        } catch(e) {
                            console.log('Offering services without the agent details: ' + e);
                        }
                        return JSON.stringify(signed);
                    }
                    let unsigned = {
                        type: 'services offerred',
                        uuid: message.publisher,
                        siguuid: vmsg.siguuid
                    }
                    let offer = function(callback) {
                        //the PIN may have been rejected while this offer waited in the queue for a channel certificate renewal, which would log in with it
                        if(badpin[ca['token serial']]) {
                            callback('Not offering services: the PIN for token serial ' + ca['token serial'] + ' was rejected', false);
                            return;
                        }
                        sendSignedMessage({publisher: message.publisher, channel: message.channel, cert: ca, signed: withDetails(), unsigned: unsigned}, function(err, resp) {
                            if(err) {
                                //console.log(resp);
                                callback(err, false);
                            } else {
                                //console.log(resp)
                                callback(false, resp);
                            }
                        });
                    }
                    //an offer for a request this token can't sign in time would only make the platform wait for it, or keep another HSM from taking it;
                    //saying so lets the platform answer its client right away unless another HSM offers. A token whose PIN was rejected can't sign
                    //at all, and a signature would try the wrong PIN again; the reply's token.pinState says why
                    let pinrejected = badpin[ca['token serial']] === true;
                    if(pinrejected || !fits) {
                        if(pinrejected) {
                            console.log('Not offering services: the PIN for token serial ' + ca['token serial'] + ' was rejected. Reload the slots after correcting it.');
                        } else {
                            console.log('Not offering services: the queue for ' + ca.label + ' on token serial ' + ca['token serial'] + ' is too long to sign in time');
                        }
                        if(!current) {
                            callback(false, false);
                            return;
                        }
                        unsigned.type = 'services busy';
                        signed.busy = true;
                        sendSignedMessage({publisher: message.publisher, channel: message.channel, cert: ca, signed: withDetails(), unsigned: unsigned}, function(err, resp) {
                            callback(err, false);
                        });
                        return;
                    }
                    if(current) {
                        offer(callback);
                    } else {
                        //signing the offer renews the channel certificate on the token first
                        queueTask(ca, offer, expires);
                        callback(false, false);
                    }
                } else if(message.message.type=='signature request') {
                    //console.log(message);
                    let ca = certs[message.message.caindex];
                    if(!ca) {
                        //without the CA there's no key to decrypt the request or sign a response with, so the platform's request times out
                        callback('Failed to find CA on HSM for signature request ' + message.message.caindex, false);
                        return;
                    }
                    let refuse = function() {
                        console.log('Not signing: the queue for ' + ca.label + ' on token serial ' + ca['token serial'] + ' is too long to sign in time');
                        refuseTooBusy({verified: resp, message: message}, ca, function(err) {
                            if(err) {
                                console.log('Unable to tell the platform that the IoT HSM is too busy: ' + err);
                            }
                        });
                    }
                    //requests that were offered at the same time didn't know of each other
                    if(signwait > ttl && !canFinishInTime(getQueue(ca), signexpires)) {
                        refuse();
                        callback(false, false);
                        return;
                    }
                    console.log(new Date + ' - Received a verified "' + message.message.type + '" message. Queueing the signature...');
                    let started;
                    let late = false;
                    queueTask(ca, function(callback) {
                        console.log(new Date + ' - Processing Signature...');
                        started = Date.now();
                        processSignature({verified: resp, message: message}, function(err, result) {
                            if(late) {
                                console.log('The ' + message.message.signtype + ' signature with ' + ca.label + ' on token serial ' + ca['token serial'] + ' ended after ' + Math.round((Date.now() - started) / 1000) + ' s');
                            }
                            callback(err, result);
                        });
                    }, signexpires, function(release) {
                        late = true;
                        //a signature may be waiting on a rejected PIN (openssl cms does with pkcs11-provider), so the next one on this token,
                        //which would try the same PIN, waits for the check
                        console.log('A ' + message.message.signtype + ' signature with ' + ca.label + ' on token serial ' + ca['token serial'] + ' is still running after 5 s. It keeps running until it ends or the agent restarts.');
                        confirmStoredPin(ca, 'a signature is still running after 5 s', function() {
                            //the signatures behind one that waits on a rejected PIN get their refusal now
                            release(badpin[ca['token serial']] === true);
                        });
                    }, refuse);
                    callback(false, false);
                } else {
                    console.log('ignoring unknown, verified pubnub message');
                    callback(false, false);
                }
            }
        });
    } else {
        //console.log('Message is not for me');
        callback(false, false);
    }
}

var sendRequest = function(cert, params, callback) {
    var options = {
        host: config.PLATFORMFQDN,
        port: 443,
        path: '/api/public/getiotconnectiondata',
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        }
    }

    // console.log(params);

    common.request({options: options, body: JSON.stringify(params)}, function(err, resp) {
        if(err) {
            callback(err, resp);
        } else {
            if(resp.data.success) {
                smimelib.x509.getCACert(function(err, ca) {
                    if(err) {
                        console.log(err);
                        callback(err, false);
                    } else {
                        openssl2.smime.verify({format: smimeformat, ca: ca, data: resp.data.data}, function(err, verify) {
                        // smimelib.verify({ca: ca, smime: resp.data.data}, function(err, verify) {
                            if(err) {
                                console.log(err);
                                callback(err, false);
                            } else if(checkPlatformSigner(verify.signercert)) {
                                callback(checkPlatformSigner(verify.signercert), false);
                            } else {
                                openssl2.smime.decrypt({format: smimeformat, data: verify.data, cert: cert.channel.cert, key: cert.channel.key.base64, password: cert.channel.key.pass }, function(err, decrypt) {
                                // smimelib.decrypt({ data: verify.data, cert: cert.channel.cert, key: cert.channel.key }, function(err, decrypt) {
                                    if(err) {
                                        console.log(err);
                                        callback(err, false);
                                    } else {
                                        callback(false, JSON.parse(decrypt.data.toString()));
                                    }
                                });
                            }
                        });
                    }
                });
            } else {
                callback(err, false);
            }
        }
    });
}

var createRequest = function(jsonrequest, cert, issued, callback) {
    // console.log(cert);
    openssl2.smime.sign({format: smimeformat, cert: issued, key: cert.channel.key.base64, password: cert.channel.key.pass, data: JSON.stringify(jsonrequest)}, function(err, smimesign) {
    // smimelib.sign({ data: JSON.stringify(jsonrequest), cert: issued, key: cert.channel.key }, function(err, request) {
        if(err) {
            console.log(err);
            callback(err, false);
        } else {
            callback(false, smimesign.data);
        }
    });
}

var getChannels = function(slots, certs, index, callback) {
    if(index===null || index===false) {
        index = 0;
    }
    if(index <= certs.length - 1) {
        //console.log(certs[index]);
        if(badpin[certs[index]['token serial']]) {
            certs[index].channel.message = 'Invalid PIN';
            certs[index].channel.id = false;
            getChannels(slots, certs, index + 1, callback);
        } else {
            smimelib.x509.getCert(certs[index], function(err, cert) {
                if(err) {
                    checkFailureWithStoredPin(certs[index], err, function() {
                        if(badpin[certs[index]['token serial']]) {
                            certs[index].channel.message = 'Invalid PIN';
                        } else {
                            console.log(err);
                            certs[index].channel.message = err;
                        }
                        certs[index].channel.id = false;
                        getChannels(slots, certs, index + 1, callback);
                    });
                } else {
                    certs[index].channel.id = null;
                    certs[index].channel.cert = cert;
                    let jsonrequest = {
                        serial: certs[index].certinfo.attributes['Serial Number'].toLowerCase().split(':').join(''),
                        thumbprint: certs[index].certinfo.attributes['Thumbprint'].toLowerCase().split(':').join('')
                    }
                    createRequest(jsonrequest, certs[index], cert, function(err, request) {
                        if(err) {
                            console.log(err);
                            certs[index].channel.message = err;
                            certs[index].channel.id = false;
                            getChannels(slots, certs, index + 1, callback);
                        } else {
                            //callback(false, request);
                            jsonrequest.smime = request;
                            //console.log(request);
                            sendRequest(certs[index], jsonrequest, function(err, response) {
                                if(err) {
                                    if(err=='connection failure') {
                                        certs[index].channel.message = response + ' (trying again after timeout)';
                                        setTimeout(function() {
                                            console.log('trying again');
                                            connectPlatform(slots, callback);
                                        }, 60000);
                                    } else {
                                        console.log(err);
                                        certs[index].channel.message = err;
                                        certs[index].channel.id = false;
                                        getChannels(slots, certs, index + 1, callback);
                                    }
                                } else {
                                    publishid = response.publishKey;
                                    subscribeid = response.subscribeKey;
                                    certs[index].channel.id = response.channel_id;
                                    scheduleRenewal(certs[index]);
                                    getChannels(slots, certs, index + 1, callback);
                                }
                            });
                        }
                    });
                }
            });
        }
    } else {
        callback(false, certs);
    }
}

var connectSlots = function(slots, callback) {
    for(let i = 0; i <= renewtimers.length - 1; i++) {
        clearTimeout(renewtimers[i]);
    }
    renewtimers = [];
    badpin = {};
    certs = [];
    //tasks already running finish, but nothing waiting starts with the old slots
    for(let id in queues) {
        queues[id].tasks = [];
    }
    queues = {};
    subscribeid = false;
    publishid = false;
    if(pubnub) {
        pubnub.unsubscribeAll();
    }
    let state = statelib.get();
    // console.log(state);
    for(let i = 0; i <= slots.length - 1; i++) {
        let slotids = Object.keys(slots[i].objects);
        for(let j = 0; j <= slotids.length - 1; j++) {
            //console.log(objects);
            let objects = Object.keys(slots[i].objects[slotids[j]]);
            for(let k = 0; k <= objects.length - 1; k++) {
                if(objects[k]=='Certificate Object') {
                    for(let l = 0; l <= slots[i].objects[slotids[j]][objects[k]].length - 1; l++) {
                        //console.log(slots[i].objects[slotids[j]][objects[k]][l].subject);
                        //if(slots[i].objects[slotids[j]][objects[k]][l].certinfo.attributes['Subject String'].indexOf('PIV Attestation') < 0) {
                        if(slots[i].objects[slotids[j]][objects[k]][l].label.indexOf('PIV Attestation') < 0) {
                            let cert = Object.assign({}, slots[i].objects[slotids[j]][objects[k]][l]);
                            cert['token serial'] = slots[i]['serial num'];
                            cert['token hexid'] = slots[i]['hexid'];
                            cert['token id'] = slots[i]['id'];
                            cert['token label'] = slots[i]['token label'];
                            cert['token flags'] = slots[i]['token flags'];
                            cert['token flags read'] = slots[i]['token flags read'];
                            //cert['token pin'] = config.USERPIN;
                            cert['module'] = slots[i]['modulePath'];
                            cert['channel'] = {
                                id: null,
                                key: false
                            }
                            certs.push(cert);
                            //console.log(slots[i].objects[slotids[j]][objects[k]][l]);
                        }
                    }
                }
            }
        }
    }
    callback(false, certs);
}

var connectPlatform = function(slots, callback) {
    agentinfo.load();
    connectSlots(slots, function(err, certs) {
        if(err) {
            callback(err);
        } else {
            //console.log(certs);
            getChannels(slots, certs, false, function(err) {
                if(err) {
                    //console.log(err);
                    callback(err);
                } else {
                    //console.log(certs);
                    //callback(false);
                    let channels = [];
                    for (let i = 0; i <= certs.length - 1; i++) {
                        if(certs[i].channel.id) {
                            channels.push(certs[i].channel.id);
                        }
                    }
                    //console.log(channels);
                    if(subscribeid && publishid) {
                        if(pubnub) {
                            pubnub.subscribe({channels: channels});
                            callback(false);
                        } else {
                            pubnub = new pubnublib({subscribeKey: subscribeid, publishKey: publishid, channels: channels});
                            pubnub.event.on('message', function(message) {
                                messageReceived(message, function(err) {
                                    if(err) {
                                        console.log(err);
                                    }
                                });
                            });
                            callback(false);
                        }
                    } else {
                        callback('Unable to connect certificate to ' + config.PLATFORMFQDN);
                    }
                }
            });
        }
    });
}

module.exports = {
    connectSlots: function(slots, callback) {
        connectPlatform(slots, function(err) {
            if(err) {
                console.log(err);
            } else {
                //console.log(certs);
                console.log('Finished attempting to connect supported certificates to ' + config.PLATFORMFQDN + '...');
            }
        });
    },
    getSlots: function() {
        let iot = {
            connected: 0,
            hsm: {}
        };
        //console.log(certs);
        for(let i = 0; i <= certs.length - 1; i++) {
            if(!iot.hsm.hasOwnProperty(certs[i]['token serial'])) {
                iot.hsm[certs[i]['token serial']] = {};
            }
            let id = certs[i].ID;
            // console.log(certs[i]);
            if(!id || id.length > 100) {
                id = certs[i].label;
            }
            iot.hsm[certs[i]['token serial']][id] = { connected: false }
            if(certs[i].channel.id) {
                iot.hsm[certs[i]['token serial']][id].connected = true;
                iot.connected++;
            } else {
                iot.hsm[certs[i]['token serial']][id].message = certs[i].channel.message
            }
        }
        return iot;
    }
}