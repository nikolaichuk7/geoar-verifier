#!/usr/bin/env python3
"""
geoar_verifier.py — a minimal Geographic Attestation Results Verifier.

ONE POLICY, applied identically to three TEE families:
  1. Cryptographically verify the artifact against its public root
     (AWS Nitro Root CA G1 / AMD KDS VCEK→ASK→ARK / Azure MAA JWKS).
  2. Scan the SIGNED bytes for any locational field.
  3. If one exists  → derive jurisdiction-country from it.
                      basis = "endorsement"  (a CA / issuer asserted it;
                      nothing measured the machine's position)
     If none exists → derive jurisdiction-country from the UNSIGNED capture
                      metadata that arrived alongside the artifact.
                      basis = "attestation-result" (the Verifier's own
                      inference; nothing in the signed bytes supports it)
  4. Emit a geographic-result-claims map per draft-richardson-rats-geographic-results
     (CDDL on main @ 2026-09-06, labels 0..12) inside an EAR envelope.

The "basis" column is NOT emitted into the CDDL (the draft has no such field on
main). It is reported alongside, which is exactly the point: the encoded Result
is identical for an endorsement-backed and an inference-backed conclusion.
"""
import base64, glob, json, os, re, struct, sys, time, urllib.request, uuid
from pathlib import Path
import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, utils as asn_utils

VG   = Path(os.environ.get("VG_ROOT", "../vgcore"))
HERE = Path(__file__).parent

# ── EAR / EAT integer labels ── CONFIRM against primary sources (see run log) ──
EAT_PROFILE   = 265     # RFC 9711 eat_profile
EAT_IAT       = 6       # RFC 9711 iat
EAT_SUBMODS   = 266     # RFC 9711 submods
EAR_VERIFIER  = 1004    # draft-ietf-rats-ear ear_verifier_id
EAR_STATUS    = 1000    # draft-ietf-rats-ar4si ear.status   (CONFIRM)
TIER_AFFIRM   = 2       # ar4si trustworthiness-tier affirming (CONFIRM)
EAR_PROFILE_TAG = "tag:ietf.org,2026:rats/ear#04"
GEO_LABEL_PROVISIONAL = -70100   # ear.geographic-result-label is TBD01 on main; private-use stand-in

# ── geoAR labels, verbatim from main ──
L_COUNTRY, L_SUBDIV, L_CITY = 0, 2, 4
# ── the two claims proposed in the "two-claims" PR (labels 13/14: 0-12 are taken on main) ──
L_UUID, L_BASIS = 13, 14
BASIS = {"evidence": 0, "endorsement": 1, "attestation-result": 2}   # grm.basis-class, RFC 9334 §4.2 artifacts
UUID_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/mcr/geographicresult")  # deterministic claim-uuids for test vectors

# ── authoritative region → jurisdiction (sources cited in report) ──
REGION = {
  # AWS: docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html
  "us-east-2": ("US", "US-OH",       None,        "AWS: US East (Ohio), United States of America"),
  "eu-west-1": ("IE", None,          None,        "AWS: Europe (Ireland), Ireland"),
  # GCP: cloud.google.com regions-zones (Council Bluffs / Eemshaven / St. Ghislain)
  "us-central1":  ("US", "US-IA",    "Council Bluffs", "GCP: us-central1 — Council Bluffs, Iowa"),
  "europe-west4": ("NL", "NL-GR",    "Eemshaven",      "GCP: europe-west4 — Eemshaven, Netherlands"),
  "europe-west1": ("BE", "BE-WHT",   "St. Ghislain",   "GCP: europe-west1 — St. Ghislain, Belgium"),
  # Azure: learn.microsoft.com/azure/reliability/regions-list
  "eastus2":    ("US", "US-VA",      None,        "Azure: East US 2 — Virginia, United States"),
  "westeurope": ("NL", None,         None,        "Azure: West Europe — Netherlands"),
}
MAA_HOST_TO_REGION = {"sharedeus2.eus2": "eastus2", "sharedweu.weu": "westeurope"}

def geo_claims(country, subdiv=None, city=None, basis="attestation-result", seed=""):
    m = {L_COUNTRY: country}
    if subdiv: m[L_SUBDIV] = subdiv[:16]
    if city:   m[L_CITY]   = city[:16]
    m[L_UUID]  = uuid.uuid5(UUID_NS, seed).bytes      # grm.claim-uuid: stable per artifact, so the vectors reproduce
    m[L_BASIS] = BASIS[basis]                         # grm.basis: what kind of artifact the conclusion rests on
    return m

def ear_envelope(submod_name, geo_map, tier=TIER_AFFIRM):
    submod = {EAR_STATUS: tier}
    if geo_map is not None:               # no locational input at all -> no geographic result, not a placeholder
        submod[GEO_LABEL_PROVISIONAL] = geo_map
    return {
        EAT_PROFILE: EAR_PROFILE_TAG,
        EAT_IAT: int(time.time()),
        EAR_VERIFIER: {0: "geoar-verifier-demo", 1: "2026-09-08"},
        EAT_SUBMODS: { submod_name: submod },
    }

def diag(obj, ind=0):
    """tiny CBOR diagnostic-notation printer for maps/ints/strs/bytes"""
    p = "  " * ind
    if isinstance(obj, dict):
        items = [f"{p}  {diag(k)}: {diag(v, ind+1).lstrip()}" for k, v in obj.items()]
        return "{\n" + ",\n".join(items) + f"\n{p}}}"
    if isinstance(obj, bytes): return "h'" + obj.hex() + "'"
    if isinstance(obj, str):   return json.dumps(obj)
    return str(obj)

results = []
def record(**kw):
    kw["ear_hex"] = cbor2.dumps(kw.pop("ear")).hex()
    results.append(kw)
    print(f"[{kw['family']:<8}] {kw['artifact']:<44} sig={'OK' if kw['sig_ok'] else 'FAIL':<4} "
          f"signed-loc={'yes' if kw['locational_in_signed'] else 'NO ':<3} "
          f"country={kw['country']} basis={kw['basis']}")

# ═══════════════════════════════ AWS NITRO ═══════════════════════════════
def nitro():
    root = x509.load_pem_x509_certificate((HERE/"root.pem").read_bytes())
    root_fp = root.fingerprint(hashes.SHA256())
    for f in sorted(VG.glob("evidence/01-AWS-Nitro-Enclaves/**/04-attestation-document.bin")):
        raw = f.read_bytes()
        obj = cbor2.loads(raw)
        if isinstance(obj, cbor2.CBORTag): obj = obj.value        # tag 18
        prot, _unprot, payload, sig = obj
        doc = cbor2.loads(payload)
        cab = [x509.load_der_x509_certificate(c) for c in doc["cabundle"]]
        leaf = x509.load_der_x509_certificate(doc["certificate"])
        chain = cab + [leaf]
        # chain: each signed by predecessor; anchor: cab[0] == published root
        ok = cab[0].fingerprint(hashes.SHA256()) == root_fp
        for i in range(1, len(chain)):
            try:
                chain[i-1].public_key().verify(chain[i].signature, chain[i].tbs_certificate_bytes,
                                               ec.ECDSA(chain[i].signature_hash_algorithm))
            except Exception: ok = False
        # COSE_Sign1 over Sig_structure
        sig_input = cbor2.dumps(["Signature1", prot, b"", payload])
        r, s = int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big")
        try:
            leaf.public_key().verify(asn_utils.encode_dss_signature(r, s), sig_input, ec.ECDSA(hashes.SHA384()))
        except Exception: ok = False
        # ── scan SIGNED bytes for locational fields ──
        dns = [c.subject.rfc4514_string() for c in chain]
        region = None
        for dn in dns:
            m = re.search(r"\.([a-z]{2}-[a-z]+-\d)\.aws", dn)
            if m: region = m.group(1); break
        lst = {k: sorted({v for dn in dns for v in re.findall(rf"\b{k}=([^,]+)", dn)}) for k in ("L", "ST", "C")}
        pcr0 = doc["pcrs"][0]; debug = not any(pcr0)
        cc, sub, city, src = REGION[region]
        record(family="Nitro", artifact=f.parent.parent.name[:6]+"/"+f.parent.name, sig_ok=ok, debug_mode=debug,
               locational_in_signed=True,
               signed_locational_fields={"region_token_in_CN": region, "L": lst["L"], "ST": lst["ST"], "C": lst["C"]},
               unsigned_source=None, country=cc, basis="endorsement",
               note="region token is an AWS hostname convention inside CA subject CNs; L/ST/C are issuer corporate address, identical across regions",
               source=src, ear=ear_envelope(doc["module_id"], geo_claims(cc, sub, city, "endorsement", "nitro:"+doc["module_id"])))

# ═══════════════════════════════ AMD SEV-SNP ═══════════════════════════════
def kds(url, tries=4):
    import urllib.error
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=40) as r: return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 429 and i < tries-1: time.sleep(3*(i+1)); continue
            raise
    raise RuntimeError("kds exhausted")

def snp():
    chain_pem = (HERE/"chain-Milan.pem").read_bytes()
    certs = x509.load_pem_x509_certificates(chain_pem)          # [ASK, ARK]
    ask, ark = certs[0], certs[1]
    for f in sorted(VG.glob("evidence/02-GCP-SEV-SNP/**/*attestation-report.bin")):
        raw = f.read_bytes(); assert len(raw) == 1184
        st, sz = struct.unpack_from("<II", raw, 0)
        ver0 = struct.unpack_from("<I", raw, 0)[0]; algo0 = struct.unpack_from("<I", raw, 0x34)[0]
        if 2 <= ver0 <= 5 and algo0 == 1:
            container, b = "bare", raw
        elif st == 0 and sz == 1184:
            container, b = "ioctl-wrapped(+32)", raw[32:] + b"\0"*32   # only trailing reserved bytes lost
        else:
            container, b = "unrecognised", raw
        pol = struct.unpack_from("<Q", b, 0x08)[0]
        tcb = struct.unpack_from("<Q", b, 0x180)[0]
        chip = b[0x1A0:0x1E0].hex()
        bl, tee, snpv, uc = tcb & 0xff, (tcb >> 8) & 0xff, (tcb >> 48) & 0xff, (tcb >> 56) & 0xff
        ok = True
        time.sleep(2)
        try:
            vcek=None
            for prod in ("Milan","Rome","Genoa"):
                try:
                    vcek = x509.load_der_x509_certificate(kds(f"https://kdsintf.amd.com/vcek/v1/{prod}/{chip}?blSPL={bl}&teeSPL={tee}&snpSPL={snpv}&ucodeSPL={uc}")); break
                except Exception: continue
            if vcek is None: raise RuntimeError("no VCEK from KDS for any product")
            # VCEK ← ASK ← ARK (RSA-PSS SHA-384 per AMD spec)
            for child, parent in ((vcek, ask), (ask, ark), (ark, ark)):
                parent.public_key().verify(child.signature, child.tbs_certificate_bytes,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384())
            # report signature: ECDSA P-384 over bytes[0:0x2A0]; r,s little-endian 72B each
            sigb = b[0x2A0:0x2A0+0x90]
            r = int.from_bytes(sigb[0:72], "little"); s = int.from_bytes(sigb[72:144], "little")
            vcek.public_key().verify(asn_utils.encode_dss_signature(r, s), b[:0x2A0], ec.ECDSA(hashes.SHA384()))
        except Exception as e:
            ok = False; print("   ! SNP verify:", repr(e)[:120])
        # ── scan SIGNED bytes: structurally no locational field exists (ABI); byte-scan for ASCII too ──
        ascii_hits = re.findall(rb"(?:us|eu|europe|asia)-[a-z]+\d", b)
        # unsigned source
        idf = next((p for p in [f.parent/"00-vm-identity.txt", f.parent.parent/"00-vm-identity.txt"] if p.exists()), f.parent/"00-vm-identity.txt")
        zone = None
        if idf.exists():
            m = re.search(r"^Zone:\s*(\S+)", idf.read_text(), re.M); zone = m.group(1) if m else None
        region = re.sub(r"-[a-z]$", "", zone) if zone else None
        if region and region in REGION:
            cc, sub, city, src = REGION[region]; unsigned = f"00-vm-identity.txt Zone: {zone}"
        else:
            cc, sub, city, src, unsigned = "??", None, None, "no identity file — directory name only", f"dirname: {f.parent.name}"
        record(family="SEV-SNP", artifact=(f.parent.parent.name if f.parent.name=="evidence" else f.parent.name)[:36], sig_ok=ok, debug_mode=bool((pol >> 19) & 1),
               container=container, locational_in_signed=False,
               signed_locational_fields={"ascii_region_strings_in_report": [h.decode() for h in ascii_hits], "chip_id": chip[:16]+"…"},
               unsigned_source=unsigned, country=cc, basis="attestation-result",
               note="SEV-SNP ATTESTATION_REPORT has no locational field by ABI definition; country comes only from capture metadata",
               source=src, ear=ear_envelope(f"snp:{chip[:16]}", geo_claims(cc, sub, city, "attestation-result", "snp:"+chip) if cc != "??" else None))

# ═══════════════════════════════ AZURE SGX / MAA ═══════════════════════════════
def b64d(s): s += "=" * (-len(s) % 4); return base64.urlsafe_b64decode(s)
def azure():
    for f in sorted(VG.glob("core/scripts/hardware-test/azure-sgx/evidence/*/attestation-validation/*/15-maa-jwt.txt")):
        tok = f.read_text().strip(); h, p, s = tok.split(".")
        hdr, pl = json.loads(b64d(h)), json.loads(b64d(p))
        host = re.match(r"https://([^/]+)\.attest\.azure\.net", pl["iss"]).group(1)
        jwks = json.load(open(HERE/f"jwks-{host}.json"))
        key = next(k for k in jwks["keys"] if k["kid"] == hdr["kid"])
        cert = x509.load_der_x509_certificate(base64.b64decode(key["x5c"][0]))
        ok = True
        try:
            cert.public_key().verify(b64d(s), f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
        except Exception: ok = False
        region = MAA_HOST_TO_REGION[host]; cc, sub, city, src = REGION[region]
        record(family="Azure", artifact=f.parts[-4], sig_ok=ok, debug_mode=bool(pl.get("x-ms-sgx-is-debuggable")),
               locational_in_signed=True,
               signed_locational_fields={"iss": pl["iss"], "region_from_issuer_host": region},
               unsigned_source=None, country=cc, basis="endorsement",
               note="only locational signal is the MAA issuer hostname (region-scoped service), a Microsoft-asserted identity, not a measurement",
               source=src, ear=ear_envelope(f"maa:{host}", geo_claims(cc, sub, city, "endorsement", "maa:"+host+":"+pl.get("jti", pl.get("iat","")).__str__())))

if __name__ == "__main__":
    print("policy: verify → scan signed bytes → country from signed field (endorsement) else from unsigned metadata (attestation-result)\n")
    nitro(); snp(); azure()
    out = HERE/"geoar-run.json"; out.write_text(json.dumps(results, indent=1, default=str))
    print(f"\n{len(results)} artifacts → {out}")
    # one worked example in CBOR diagnostic notation
    ex = next(r for r in results if r["family"] == "Nitro" and r["country"] == "IE")
    print("\n── worked example: Nitro eu-west-1 → EAR (CBOR diagnostic) ──")
    print(diag(cbor2.loads(bytes.fromhex(ex["ear_hex"]))))
    print("hex:", ex["ear_hex"][:96], "…")
