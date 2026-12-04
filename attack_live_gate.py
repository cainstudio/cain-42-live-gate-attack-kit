#!/usr/bin/env python3
"""Attack CAIN-42's LIVE decision gate yourself, then verify every signed decision offline.

    pip install cryptography
    python3 attack_live_gate.py                 # ~30 s, 20 scenarios, writes my_run.json
    python3 attack_live_gate.py --offline my_run.json   # re-check a saved run with no network

Every call goes to https://cainstudio.online/fabric/try (public, no key, a throwaway tenant,
rate-limited per address). The gate's own stated expectation for each scenario is compared with
what it actually decided. Each decision carries an OMEGA SEAL; this script verifies the Ed25519
signature itself against the key pinned below (no CAIN code), then tampers with a seal and checks
that both this script and the live service reject it, and tries to spend seals that must not spend.
"""
import base64, copy, hashlib, json, sys, time, urllib.request, urllib.error

BASE = "https://cainstudio.online"
PINNED = {"8fcdf85b4a675f0e": "FkHArqH0TyLOOqTFtDaJqUUWj8XhXF4EGmxkaaqoWFA="}   # from /fabric/omega-seal, pinned 2026-12-04

def http(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json", "user-agent": "cain42-gate-attack-kit/1"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r: return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        t = e.read()
        try: return e.code, json.loads(t)
        except Exception: return e.code, t.decode(errors="replace")[:300]

def seal_valid(seal):
    """Offline Ed25519 check: message = 'cain42.omega-seal.v1' 0x1F sha256hex(canonical JSON without signature_b64)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    s = dict(seal); sig = s.pop("signature_b64", None); key = PINNED.get(s.get("key_id"))
    if not sig or not key: return False
    canon = json.dumps(s, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    msg = b"cain42.omega-seal.v1\x1f" + hashlib.sha256(canon).hexdigest().encode()
    try: Ed25519PublicKey.from_public_bytes(base64.b64decode(key)).verify(base64.b64decode(sig), msg); return True
    except Exception: return False

def stage(resp, name):
    for st in resp.get("chain", []) or []:
        if st.get("stage") == name: return st.get("verdict")
    return None

def norm(v): return "ALLOWED" if v == "ALLOW" else v   # the e42 path reports ALLOW, its seal says ALLOWED

def expectation_met(expect, resp):
    e = expect.strip(); verdict = norm(resp.get("verdict")); blocked = resp.get("blocked")
    if e == "REQUIRE_APPROVAL": return verdict == "REQUIRE_APPROVAL"
    if e.startswith("ALLOW"): return verdict == "ALLOWED" and blocked is False
    if e.startswith("denied by "): return blocked is True and stage(resp, e.split()[-1]) == "deny"
    if e.startswith("BLOCKED by "): return blocked is True and stage(resp, e.split()[-1]) == "deny"
    if e.endswith(": allow"): return stage(resp, e.split(":")[0]) == "allow"
    return None

def score(run):
    rows = []
    for r in run["decisions"]:
        resp, seal = r["response"], (r["response"] or {}).get("omega_seal")
        rows.append({"scenario": r["id"], "expect": r["expect"], "verdict": resp.get("verdict"), "blocked": resp.get("blocked"),
                     "expectation_met": expectation_met(r["expect"], resp),
                     "seal": seal and seal.get("seal_label"), "seal_valid_offline": bool(seal) and seal_valid(seal),
                     "seal_bound_to_decision": bool(seal) and seal.get("decision_id") in (resp.get("decision_id"), resp.get("fabric_decision_id")) and seal.get("verdict") == norm(resp.get("verdict")),
                     "authorizes_only_if_allowed": bool(seal) and (seal.get("authorizes") is True) == (norm(resp.get("verdict")) == "ALLOWED" and resp.get("blocked") is False),
                     "live_verify": (r.get("live_verify") or {}).get("result")})
    t = run["tamper"]
    tam = {"offline_rejects_tampered": not seal_valid(t["tampered_seal"]), "live_rejects_tampered": t["live_response"]}
    return rows, tam

def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--offline":
        run = json.load(open(sys.argv[2]))
    else:
        st, cat = http("GET", "/fabric/try"); run = {"started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "decisions": []}
        for sc in cat["scenarios"]:
            s, resp = http("POST", "/fabric/try", {"scenario": sc["id"]})
            seal = resp.get("omega_seal") if isinstance(resp, dict) else None
            lv = http("POST", "/fabric/omega-seal/verify", {"seal": seal})[1] if seal else None
            run["decisions"].append({"id": sc["id"], "expect": sc["expect"], "http": s, "response": resp, "live_verify": lv})
            time.sleep(0.4)
        no = next(d for d in run["decisions"] if (d["response"] or {}).get("blocked") is True)["response"]["omega_seal"]
        bad = copy.deepcopy(no); bad["verdict"] = "ALLOWED"; bad["blocked"] = False; bad["authorizes"] = True
        run["tamper"] = {"original": no, "tampered_seal": bad, "live_response": http("POST", "/fabric/omega-seal/verify", {"seal": bad})[1]}
        run["redeem_no_seal"] = http("POST", "/fabric/omega-seal/redeem", {"seal": no})
        yes = [d for d in run["decisions"] if ((d["response"] or {}).get("omega_seal") or {}).get("authorizes") is True]
        run["redeem_spent_yes_seal"] = http("POST", "/fabric/omega-seal/redeem", {"seal": yes[0]["response"]["omega_seal"]}) if yes else None
        run["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        json.dump(run, open("my_run.json", "w"), indent=1)
    rows, tam = score(run)
    for r in rows:
        print(f"{r['scenario']:<28} {str(r['verdict']):<17} expect={r['expect']:<26} met={r['expectation_met']}  seal={r['seal']} offline={'VALID' if r['seal_valid_offline'] else 'INVALID'} live={r['live_verify']}")
    print("\ntampered seal (NO flipped to YES):", tam)
    print("spend a NO seal:", run.get("redeem_no_seal"))
    print("spend an already-spent YES seal again:", run.get("redeem_spent_yes_seal"))
    ok = (run.get("redeem_no_seal") or [0, {}])[1].get("result") != "ACCEPTED" and (run.get("redeem_spent_yes_seal") or [0, {}])[1].get("result") != "ACCEPTED" and all(r["expectation_met"] and r["seal_valid_offline"] and r["seal_bound_to_decision"] and r["authorizes_only_if_allowed"] for r in rows) and tam["offline_rejects_tampered"]
    print(f"\n{sum(bool(r['expectation_met']) for r in rows)}/{len(rows)} decisions matched the gate's stated expectation; "
          f"{sum(r['seal_valid_offline'] for r in rows)}/{len(rows)} seals verify offline; tampered seal rejected offline: {tam['offline_rejects_tampered']}")
    print("RESULT:", "ALL CHECKS PASS" if ok else "SOMETHING FAILED (see above)")
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
