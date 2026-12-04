// The Expert page signs and makes CSRs from a parsed certificate or CSR, copying its extensions. node-openssl-cert2 0.7.41
// returns the subject alternative names it can't give back as text (structured otherNames such as a GUID, x400Address,
// ediPartyName, an IP address of the wrong length) under data.unrecognized, beside the extensions, so copying the
// extensions would leave them out of the result without a word. Before 0.7.41 OpenSSL refused such a request, so the
// agent refuses it, naming each one.

// the names in node-openssl-cert2's parse result (cert.data) that copying its extensions would leave out, e.g. 'otherName 1.3.6.1.4.1.311.25.1'
var uncopiedNames = function(parsed) {
    let sans = parsed && parsed.unrecognized && Array.isArray(parsed.unrecognized.SANs) ? parsed.unrecognized.SANs : [];
    return sans.map(function(name) {
        return name.typeId ? name.type + ' ' + name.typeId : String(name.type);
    });
}

// the refusal for signing a CSR with its own extensions, or false when every name can be copied
var csrRefusal = function(parsed) {
    let names = uncopiedNames(parsed);
    if(names.length == 0) {
        return false;
    } else if(names.length == 1) {
        return 'The CSR has a name this agent can\'t copy into a certificate: ' + names[0] + '. Remove that name from the CSR and sign it again.';
    } else {
        return 'The CSR has names this agent can\'t copy into a certificate: ' + names.join(', ') + '. Remove those names from the CSR and sign it again.';
    }
}

// the refusal for making a CSR or certificate from a template's extensions, or false when every name can be copied
var templateRefusal = function(parsed) {
    let names = uncopiedNames(parsed);
    if(names.length == 0) {
        return false;
    } else if(names.length == 1) {
        return 'The template has a name this agent can\'t copy: ' + names[0] + '. Choose a template without that name.';
    } else {
        return 'The template has names this agent can\'t copy: ' + names.join(', ') + '. Choose a template without those names.';
    }
}

module.exports = {
    uncopiedNames: uncopiedNames,
    csrRefusal: csrRefusal,
    templateRefusal: templateRefusal
}
