"""Independent verifier: checks proof certificates only, never trusts worker verdict."""
import hashlib, hmac, json, sys

def proof_hmac(value, record, kind, owner, prober):
    msg = f"{record}|{kind}|{owner}|{prober}".encode()
    return hmac.new(value.encode(), msg, hashlib.sha256).hexdigest()

def verify_certificate(cert, markers=None):
    body = {k: v for k, v in cert.items() if k != "cert_hash"}
    expect = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    if expect != cert.get("cert_hash"):
        return False, "certificate hash mismatch"
    if cert.get("prober") == cert.get("owner"):
        return False, "prober is owner, no boundary crossed"
    # V1 generic proof: proof_hash must match calibration secret hash supplied
    # out-of-band via markers mapping record->expected proof value.
    if markers is not None:
        expected = markers.get(cert.get("record"))
        if not expected:
            return False, "no calibration value for record"
        kind = cert.get("class") or cert.get("pattern") or "record-access"
        exp_hash = proof_hmac(expected, cert.get("record"), kind,
                              cert.get("owner"), cert.get("prober"))
        if exp_hash not in (cert.get("marker_hash"), cert.get("proof_hash")):
            return False, "proof hash does not match calibration value"
    else:
        return False, "proof evidence not independently checkable without calibration values"
    return True, "verified"

if __name__ == "__main__":
    cert = json.load(open(sys.argv[1]))
    ok, why = verify_certificate(cert)
    print(json.dumps({"verified": ok, "reason": why}))
    sys.exit(0 if ok else 1)
