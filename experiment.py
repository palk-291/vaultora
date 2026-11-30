"""ASRA experiment: attacker has an UNLOCKED session but NOT the master password.
Run the server normally (mode B) and with VAULTORA_BASELINE=1 (mode A), then compare exposures.
Usage: python3 tests/experiment.py <master_password>   (vault must already contain entries)"""
import sys, json, urllib.request, urllib.error
B = "http://127.0.0.1:8080/api/"
def call(p, body=None, tok=""):
    req = urllib.request.Request(B + p, data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Token": tok, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
s, j = call("unlock", {"password": sys.argv[1]}); tok = j["token"]
entries = call("state", tok=tok)[1]["entries"]; exposed = blocked = 0
for e in entries:                                  # attacker never supplies the password
    s, j = call("reveal", {"id": e["id"]}, tok)
    if s == 200: exposed += 1; print("EXPOSED ", e["comp"], e["name"])
    else: blocked += 1; print("BLOCKED ", e["comp"], e["name"], j)
    if s == 403: break                              # session locked down
print(f"\nTotal entries: {len(entries)} | exposed: {exposed} | blocked/locked: {blocked}")
