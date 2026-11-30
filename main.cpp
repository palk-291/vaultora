// VAULTORA - local-first credential vault with Adaptive Secret Release Architecture (ASRA)
// Crypto: libsodium (Argon2id, XChaCha20-Poly1305, BLAKE2b, Ed25519). Server binds to 127.0.0.1 only.
#include <sodium.h>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <mutex>
#include <optional>
using json = nlohmann::json;
using namespace std;

static const char *VAULT = "vault.json", *LOGF = "events.log";
static const int REVEAL_TTL = 12, IDLE_LOCK = 120, COOLDOWN = 10;
static bool BASELINE = false;  // VAULTORA_BASELINE=1 -> conventional single-unlock vault (for the experiment)
static mutex M;

// ---------- helpers ----------
static string b64(const string& s) {
  string o(sodium_base64_ENCODED_LEN(s.size(), sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(o.data(), o.size(), (const unsigned char*)s.data(), s.size(), sodium_base64_VARIANT_ORIGINAL);
  o.resize(strlen(o.c_str()));
  return o;
}
static string unb64(const string& s) {
  string o(s.size(), '\0'); size_t n = 0;
  if (sodium_base642bin((unsigned char*)o.data(), o.size(), s.c_str(), s.size(), nullptr, &n, nullptr,
                        sodium_base64_VARIANT_ORIGINAL) != 0) return "";
  o.resize(n); return o;
}
static string hex(const unsigned char* p, size_t n) { string o(n * 2 + 1, '\0'); sodium_bin2hex(o.data(), o.size(), p, n); o.resize(n * 2); return o; }
static void wipe(string& s) { if (!s.empty()) sodium_memzero(s.data(), s.size()); s.clear(); }
constexpr size_t NB = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, AB = crypto_aead_xchacha20poly1305_ietf_ABYTES;

// Authenticated encryption (stream cipher XChaCha20 + Poly1305 tag). Output = base64(nonce || ciphertext)
static string seal(const unsigned char* k, const string& pt) {
  unsigned char n[NB]; randombytes_buf(n, NB);
  string ct(pt.size() + AB, '\0'); unsigned long long cl;
  crypto_aead_xchacha20poly1305_ietf_encrypt((unsigned char*)ct.data(), &cl, (const unsigned char*)pt.data(), pt.size(), nullptr, 0, nullptr, n, k);
  return b64(string((char*)n, NB) + ct);
}
static optional<string> openb(const unsigned char* k, const string& b) {
  string r = unb64(b); if (r.size() < NB + AB) return nullopt;
  string pt(r.size() - NB - AB, '\0'); unsigned long long pl;
  if (crypto_aead_xchacha20poly1305_ietf_decrypt((unsigned char*)pt.data(), &pl, nullptr, (const unsigned char*)r.data() + NB,
                                                 r.size() - NB, nullptr, 0, (const unsigned char*)r.data(), k) != 0) return nullopt;
  return pt;
}
static bool derive(const string& pw, const string& salt, unsigned char* out) {  // Argon2id
  if (salt.size() != crypto_pwhash_SALTBYTES) return false;
  return crypto_pwhash(out, 32, pw.c_str(), pw.size(), (const unsigned char*)salt.data(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                       crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2ID13) == 0;
}

// ---------- session / state ----------
struct Session {
  unsigned char* mk = (unsigned char*)sodium_malloc(32);  // master key in protected memory
  bool on = false; string token; time_t last = 0, unlockedAt = 0, lastHigh = 0; int fails = 0; deque<time_t> reveals;
} S;
static json V;  // vault file content
static string lastHash = "GENESIS";

// ---------- tamper-evident event log (hash chain) ----------
static string chainHash(const string& prev, const string& line) {
  string in = prev + line; unsigned char h[32];
  crypto_generichash(h, 32, (const unsigned char*)in.data(), in.size(), nullptr, 0);
  return hex(h, 32);
}
static void logEvent(const string& type, const string& detail = "") {
  string line = to_string(time(0)) + "|" + type + "|" + detail;
  lastHash = chainHash(lastHash, line);
  ofstream(LOGF, ios::app) << line << "|" << lastHash << "\n";
}
static pair<bool, int> verifyLog() {
  ifstream f(LOGF); string l, prev = "GENESIS"; int n = 0;
  while (getline(f, l)) {
    size_t p = l.rfind('|'); if (p == string::npos) return {false, n};
    if (chainHash(prev, l.substr(0, p)) != l.substr(p + 1)) return {false, n};
    prev = l.substr(p + 1); n++;
  }
  return {true, n};
}

// ---------- vault integrity (keyed BLAKE2b MAC over the whole file) ----------
static string macOf(json v) {
  v.erase("mac"); string d = v.dump(); unsigned char sub[32], h[32];
  crypto_kdf_derive_from_key(sub, 32, 1, "VLTMAC01", S.mk);
  crypto_generichash(h, 32, (const unsigned char*)d.data(), d.size(), sub, 32);
  return hex(h, 32);
}
static void saveV() { V["mac"] = macOf(V); ofstream(VAULT) << V.dump(1); }
static bool loadV() { ifstream f(VAULT); if (!f) return false; V = json::parse(f, nullptr, false); return !V.is_discarded(); }

static void lockdown(const string& why) {
  sodium_memzero(S.mk, 32); S.on = false; S.token.clear(); S.reveals.clear(); logEvent("LOCK", why);
}
static void startSession() {
  unsigned char t[16]; randombytes_buf(t, 16); S.token = hex(t, 16);
  S.on = true; S.unlockedAt = S.last = time(0); S.fails = 0; S.reveals.clear(); S.lastHigh = 0;
}
static void reply(httplib::Response& r, int code, const json& j) { r.status = code; r.set_content(j.dump(), "application/json"); }
static bool authed(const httplib::Request& q, httplib::Response& r) {
  time_t n = time(0);
  if (S.on && n - S.last > IDLE_LOCK) lockdown("idle timeout");  // automatic session locking
  string t = q.get_header_value("X-Token");
  if (t.empty()) {  // also accept the session cookie (used by the HTTP-cookie practical)
    string c = q.get_header_value("Cookie"); size_t p = c.find("vsid=");
    if (p != string::npos) t = c.substr(p + 5, c.find(';', p) == string::npos ? string::npos : c.find(';', p) - p - 5);
  }
  if (!S.on || t.size() != S.token.size() || sodium_memcmp(t.data(), S.token.data(), t.size()) != 0) { reply(r, 401, {{"error", "locked"}}); return false; }
  S.last = n; return true;
}

// ---------- ASRA: risk score -> required security level ----------
static int riskScore() {
  time_t n = time(0);
  while (!S.reveals.empty() && n - S.reveals.front() > 60) S.reveals.pop_front();
  int s = S.fails * 2 + (int)S.reveals.size();  // failed attempts + reveal burst in last 60 s
  if (n - S.unlockedAt < 10) s += 2;            // reveal right after unlock is suspicious
  return s;
}

#define H [&](const httplib::Request& q, httplib::Response& r)
int main() {
  if (sodium_init() < 0) return 1;
  BASELINE = getenv("VAULTORA_BASELINE") != nullptr;
  { ifstream f(LOGF); string l, last; while (getline(f, l)) last = l; if (!last.empty()) lastHash = last.substr(last.rfind('|') + 1); }
  httplib::Server svr; svr.set_mount_point("/", "./web");

  svr.Post("/api/init", H {  // first-time setup
    lock_guard<mutex> g(M); auto b = json::parse(q.body, nullptr, false);
    if (b.is_discarded()) return reply(r, 400, {{"error", "bad json"}});
    if (ifstream(VAULT)) return reply(r, 409, {{"error", "vault already exists"}});
    string pw = b.value("password", ""); if (pw.size() < 10) return reply(r, 400, {{"error", "password must be 10+ characters"}});
    string salt(crypto_pwhash_SALTBYTES, '\0'); randombytes_buf(salt.data(), salt.size());
    bool ok = derive(pw, salt, S.mk); wipe(pw);
    if (!ok) return reply(r, 500, {{"error", "kdf failed"}});
    V = {{"salt", b64(salt)}, {"check", seal(S.mk, "VAULTORA")}, {"comps", json::object()}, {"entries", json::array()}};
    for (auto& c : vector<pair<string, int>>{{"General", 1}, {"WiFi", 1}, {"Email", 2}, {"Banking", 3}, {"Recovery", 3}}) {
      string ck(32, '\0'); randombytes_buf(ck.data(), 32); V["comps"][c.first] = {{"tier", c.second}, {"key", seal(S.mk, ck)}}; wipe(ck);
    }
    saveV(); startSession(); logEvent("INIT"); reply(r, 200, {{"token", S.token}}); r.set_header("Set-Cookie", "vsid=" + S.token + "; HttpOnly; SameSite=Strict; Path=/");
  });

  svr.Post("/api/unlock", H {
    lock_guard<mutex> g(M); auto b = json::parse(q.body, nullptr, false);
    if (b.is_discarded()) return reply(r, 400, {{"error", "bad json"}});
    if (!loadV()) return reply(r, 404, {{"error", "no vault yet"}});
    unsigned char k[32]; string pw = b.value("password", "");
    bool ok = derive(pw, unb64(V.value("salt", "")), k); wipe(pw);
    if (!ok || !openb(k, V.value("check", ""))) { sodium_memzero(k, 32); S.fails++; logEvent("UNLOCK_FAIL", to_string(S.fails)); return reply(r, 401, {{"error", "wrong password"}}); }
    memcpy(S.mk, k, 32); sodium_memzero(k, 32);
    if (V.value("mac", "") != macOf(V)) { logEvent("TAMPER", "vault MAC mismatch"); lockdown("tamper"); return reply(r, 409, {{"error", "VAULT TAMPERING DETECTED"}}); }
    startSession(); logEvent("UNLOCK"); reply(r, 200, {{"token", S.token}}); r.set_header("Set-Cookie", "vsid=" + S.token + "; HttpOnly; SameSite=Strict; Path=/");
  });

  svr.Post("/api/lock", H { lock_guard<mutex> g(M); if (authed(q, r)) { lockdown("manual"); reply(r, 200, {{"ok", true}}); } });

  svr.Get("/api/state", H {  // labels only; secrets are never sent here
    lock_guard<mutex> g(M); if (!authed(q, r)) return;
    json out = {{"comps", json::object()}, {"entries", json::array()}, {"idle", IDLE_LOCK}, {"ttl", REVEAL_TTL}, {"risk", riskScore()}, {"baseline", BASELINE}};
    for (auto& [n, c] : V["comps"].items()) out["comps"][n] = c["tier"];
    for (size_t i = 0; i < V["entries"].size(); i++) {
      auto m = openb(S.mk, V["entries"][i]["meta"]); if (!m) continue;
      json mj = json::parse(*m);
      out["entries"].push_back({{"id", i}, {"comp", V["entries"][i]["comp"]}, {"name", mj["name"]}, {"user", mj["user"]}});
    }
    reply(r, 200, out);
  });

  svr.Post("/api/add", H {
    lock_guard<mutex> g(M); if (!authed(q, r)) return; auto b = json::parse(q.body, nullptr, false);
    if (b.is_discarded()) return reply(r, 400, {{"error", "bad json"}});
    string comp = b.value("comp", "General"), secret = b.value("secret", "");
    if (!V["comps"].contains(comp)) {  // a new compartment gets its own random key
      string nk(32, '\0'); randombytes_buf(nk.data(), 32); V["comps"][comp] = {{"tier", b.value("tier", 2)}, {"key", seal(S.mk, nk)}}; wipe(nk);
    }
    auto ck = openb(S.mk, V["comps"][comp]["key"]); if (!ck) return reply(r, 500, {{"error", "key unwrap failed"}});
    json meta = {{"name", b.value("name", "")}, {"user", b.value("user", "")}, {"honey", b.value("honey", false)}};
    V["entries"].push_back({{"comp", comp}, {"meta", seal(S.mk, meta.dump())}, {"secret", seal((const unsigned char*)ck->data(), secret)}});
    wipe(*ck); wipe(secret); saveV(); logEvent("ADD", comp); reply(r, 200, {{"ok", true}});
  });

  svr.Post("/api/reveal", H {  // ASRA decision point
    lock_guard<mutex> g(M); if (!authed(q, r)) return; auto b = json::parse(q.body, nullptr, false);
    if (b.is_discarded()) return reply(r, 400, {{"error", "bad json"}});
    size_t id = b.value("id", (size_t)-1); if (id >= V["entries"].size()) return reply(r, 404, {{"error", "no such entry"}});
    auto& e = V["entries"][id]; string comp = e["comp"]; int tier = V["comps"][comp]["tier"];
    auto mraw = openb(S.mk, e["meta"]); if (!mraw) return reply(r, 409, {{"error", "entry tampered"}});
    json meta = json::parse(*mraw);
    int score = riskScore(), level = BASELINE ? 1 : tier + (score >= 4 ? 1 : 0);
    if (meta.value("honey", false)) { logEvent("HONEYPOT_TRIGGERED", meta["name"]); lockdown("honeypot"); return reply(r, 403, {{"error", "locked: suspicious activity"}}); }
    if (level >= 4) { logEvent("ASRA_LOCKDOWN", "risk=" + to_string(score)); lockdown("asra lockdown"); return reply(r, 403, {{"error", "locked: suspicious activity"}}); }
    if (level >= 2) {  // step-up: master password must be re-entered
      string pw = b.value("password", ""); unsigned char k[32];
      if (pw.empty()) return reply(r, 401, {{"need", "password"}, {"level", level}});
      bool ok = derive(pw, unb64(V["salt"]), k) && sodium_memcmp(k, S.mk, 32) == 0; wipe(pw); sodium_memzero(k, 32);
      if (!ok) { S.fails++; logEvent("STEPUP_FAIL", comp); return reply(r, 401, {{"need", "password"}, {"error", "wrong password"}}); }
    }
    time_t n = time(0);
    if (level >= 3 && n - S.lastHigh < COOLDOWN) { logEvent("COOLDOWN_BLOCK", comp); return reply(r, 429, {{"error", "cooldown active, wait a few seconds"}}); }
    auto ck = openb(S.mk, V["comps"][comp]["key"]); if (!ck) return reply(r, 409, {{"error", "key tampered"}});
    auto sec = openb((const unsigned char*)ck->data(), e["secret"]); wipe(*ck);
    if (!sec) { logEvent("TAMPER", "entry decrypt failed"); return reply(r, 409, {{"error", "entry tampered"}}); }
    S.reveals.push_back(n); if (level >= 3) S.lastHigh = n; logEvent("REVEAL", comp + " level=" + to_string(level));
    json out = {{"secret", *sec}, {"ttl", REVEAL_TTL}, {"level", level}, {"risk", score}}; wipe(*sec); reply(r, 200, out);
  });

  svr.Post("/api/backup", H {  // encrypted vault + Ed25519 signature (key derived from master key)
    lock_guard<mutex> g(M); if (!authed(q, r)) return;
    unsigned char seed[crypto_sign_SEEDBYTES], pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES], sig[crypto_sign_BYTES];
    crypto_kdf_derive_from_key(seed, sizeof seed, 2, "VLTSIG01", S.mk); crypto_sign_seed_keypair(pk, sk, seed);
    string d = V.dump(); crypto_sign_detached(sig, nullptr, (const unsigned char*)d.data(), d.size(), sk);
    string fn = "backup_" + to_string(time(0)) + ".vaultora";
    ofstream(fn) << json({{"vault", V}, {"sig", b64(string((char*)sig, sizeof sig))}, {"pk", b64(string((char*)pk, sizeof pk))}}).dump(1);
    sodium_memzero(sk, sizeof sk); sodium_memzero(seed, sizeof seed); logEvent("BACKUP", fn); reply(r, 200, {{"file", fn}});
  });

  svr.Get("/api/events", H {
    lock_guard<mutex> g(M); if (!authed(q, r)) return;
    ifstream f(LOGF); string l; deque<string> d; while (getline(f, l)) { d.push_back(l); if (d.size() > 40) d.pop_front(); }
    auto v = verifyLog(); reply(r, 200, {{"events", d}, {"chain_ok", v.first}, {"count", v.second}});
  });

  puts("VAULTORA running on http://127.0.0.1:8080 (localhost only)");
  svr.listen("127.0.0.1", 8080);
}
