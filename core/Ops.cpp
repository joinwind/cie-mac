#include "Ops.h"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/x509.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

namespace cie {
namespace {
using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
const char kMagic[] = "CIEMAC1\n";
std::string gStoreDir;

X509Ptr parseCert(const Bytes &der) {
    const unsigned char *p = der.data();
    X509Ptr x(d2i_X509(nullptr, &p, (long)der.size()), X509_free);
    if (!x) throw Error(Err::Crypto, "Il certificato della carta non è leggibile");
    return x;
}

std::string nameField(const X509_NAME *n, int nid) {
    int i = X509_NAME_get_index_by_NID(n, nid, -1);
    if (i < 0) return "";
    unsigned char *u = nullptr;
    int len = ASN1_STRING_to_UTF8(&u, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(n, i)));
    std::string s = len > 0 ? std::string((char *)u, (size_t)len) : "";
    OPENSSL_free(u);
    return s;
}

std::string pathFor(const std::string &id) {
    if (!isDigits(id, id.size()) || id.empty()) throw Error(Err::BadArgument, "Identificativo carta non valido");
    return storeDir() + "/" + id;
}

bool readAll(const std::string &path, Bytes &out) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    out.clear();
    uint8_t b[4096]; ssize_t n;
    while ((n = read(fd, b, sizeof b)) > 0 && out.size() < 1 << 20) out.insert(out.end(), b, b + n);
    close(fd);
    return n == 0;
}

// magic, name, newline, sealed blob
bool splitRecord(const Bytes &raw, std::string &name, Bytes &blob) {
    size_t m = sizeof kMagic - 1;
    if (raw.size() < m || memcmp(raw.data(), kMagic, m)) return false;
    auto nl = std::find(raw.begin() + (long)m, raw.end(), '\n');
    if (nl == raw.end()) return false;
    name.assign(raw.begin() + (long)m, nl);
    blob.assign(nl + 1, raw.end());
    return true;
}

void mkdirs(const std::string &dir) {
    for (size_t i = 1; i <= dir.size(); i++)
        if (i == dir.size() || dir[i] == '/') {
            std::string d = dir.substr(0, i);
            if (mkdir(d.c_str(), 0700) && errno != EEXIST) throw Error(Err::Storage, "Impossibile creare " + d);
        }
}

void save(const Card &c, Pairing &p) {
    mkdirs(storeDir());
    chmod(storeDir().c_str(), 0700);
    Bytes clear(p.pinPrefix.begin(), p.pinPrefix.end());
    clear.insert(clear.end(), p.cert.begin(), p.cert.end());
    Bytes blob = c.seal(clear);
    wipe(clear);
    std::string name = p.name;
    std::replace(name.begin(), name.end(), '\n', ' ');
    Bytes raw(kMagic, kMagic + sizeof kMagic - 1);
    raw.insert(raw.end(), name.begin(), name.end());
    raw.push_back('\n');
    raw.insert(raw.end(), blob.begin(), blob.end());
    std::string path = pathFor(p.id), tmp = path + ".tmp";
    unlink(tmp.c_str());
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool ok = fd >= 0 && write(fd, raw.data(), raw.size()) == (ssize_t)raw.size() && fsync(fd) == 0;
    if (fd >= 0) close(fd);
    if (!ok || rename(tmp.c_str(), path.c_str())) { unlink(tmp.c_str()); throw Error(Err::Storage, "Impossibile salvare l'abbinamento"); }
}

Pairing load(const Card &c) {
    Bytes raw, blob; Pairing p; p.id = c.id();
    std::string path = pathFor(p.id);
    if (access(path.c_str(), F_OK)) throw Error(Err::NotPaired, "Questa CIE non è ancora abbinata a questo Mac");
    if (!readAll(path, raw) || !splitRecord(raw, p.name, blob)) throw Error(Err::Storage, "Abbinamento danneggiato: rimuovilo e ripetilo");
    Bytes clear = c.unseal(blob);
    if (clear.size() < 5) throw Error(Err::Storage, "Abbinamento danneggiato: rimuovilo e ripetilo");
    p.pinPrefix.assign(clear.begin(), clear.begin() + 4);
    p.cert.assign(clear.begin() + 4, clear.end());
    wipe(clear);
    return p;
}

// The PIN on the card has already changed here: a stale prefix would burn attempts, so drop it on failure.
void updatePrefix(const Card &c, const std::string &newPin8) {
    if (!isPaired(c.id())) return;
    try {
        Pairing p = load(c);
        wipe(p.pinPrefix);
        p.pinPrefix = newPin8.substr(0, 4);
        save(c, p);
        wipe(p.pinPrefix);
    } catch (Error &) {
        forget(c.id());
        throw Error(Err::Storage, "Il nuovo PIN è attivo, ma l'abbinamento va ripetuto");
    }
}

void requirePin8(const std::string &s, const char *what) {
    if (!isDigits(s, 8)) throw Error(Err::BadArgument, std::string(what) + " deve essere di 8 cifre");
}

bool garbled(const Error &e) { return e.code == Err::Crypto || e.code == Err::CardStatus; }

// A command chain cut in half may swallow the first command after it: allow one refusal.
void reopen(Card &c) {
    try { c.open(); return; } catch (Error &e) { if (!garbled(e)) throw; }
    c.open();
}

// Contactless cards at the edge of the field answer garbage now and then. No PIN has been
// sent at this point, so starting again is harmless.
void openChannel(Card &c) {
    for (int left = 2;; left--) {
        try { c.startSecureChannel(); return; }
        catch (Error &e) { if (!garbled(e) || left == 0) throw; }
        reopen(c);
    }
}

// Exactly one VERIFY. If its answer is unreadable the outcome is unknown: never resend.
void verifyOnce(Card &c, const std::string &pin8) {
    try { c.verifyPin(pin8); }
    catch (Error &e) {
        if (e.code != Err::Crypto) throw;
        throw Error(Err::Comm, std::string("Risposta disturbata durante la verifica del PIN: centra la carta sul lettore e riprova. ") + e.what());
    }
}

// Runs f after a VERIFY the card has accepted; a garbled answer gets one second chance,
// which sends that same proven PIN again.
template <class F> auto afterPin(Card &c, const std::string &pin8, F f) {
    try { return f(); } catch (Error &e) { if (!garbled(e)) throw; }
    reopen(c);
    openChannel(c);
    verifyOnce(c, pin8);
    return f();
}

} // namespace

std::string storeDir() {
    if (!gStoreDir.empty()) return gStoreDir;
    struct passwd *pw = getpwuid(getuid());   // $HOME is the container inside the sandbox
    std::string home = pw && pw->pw_dir ? pw->pw_dir : "";
    if (home.empty()) throw Error(Err::Storage, "Cartella utente non trovata");
    return home + "/Library/Application Support/CIE Mac/Carte";
}
void setStoreDirForTests(const std::string &d) { gStoreDir = d; }

std::vector<PairedCard> pairedCards() {
    std::vector<PairedCard> out;
    DIR *d = opendir(storeDir().c_str());
    if (!d) return out;
    while (dirent *e = readdir(d)) {
        std::string id = e->d_name, name; Bytes raw, blob;
        if (!isDigits(id, id.size()) || !readAll(storeDir() + "/" + id, raw)) continue;
        if (splitRecord(raw, name, blob)) out.push_back({id, name});
    }
    closedir(d);
    std::sort(out.begin(), out.end(), [](auto &a, auto &b) { return a.name < b.name; });
    return out;
}
bool isPaired(const std::string &id) { return access(pathFor(id).c_str(), F_OK) == 0; }
void forget(const std::string &id) {
    if (unlink(pathFor(id).c_str()) && errno != ENOENT) throw Error(Err::Storage, "Impossibile rimuovere l'abbinamento");
}

CertInfo certInfo(const Bytes &der) {
    auto x = parseCert(der);
    const X509_NAME *s = X509_get_subject_name(x.get());
    CertInfo i;
    i.givenName = nameField(s, NID_givenName);
    i.surname = nameField(s, NID_surname);
    i.commonName = nameField(s, NID_commonName);
    i.issuer = nameField(X509_get_issuer_name(x.get()), NID_commonName);
    tm t = {};
    if (ASN1_TIME_to_tm(X509_get0_notAfter(x.get()), &t)) {
        char b[32]; strftime(b, sizeof b, "%d/%m/%Y", &t); i.notAfter = b;
    }
    i.expired = X509_cmp_current_time(X509_get0_notAfter(x.get())) < 0;
    return i;
}

CertParts certParts(const Bytes &der) {
    auto x = parseCert(der);
    auto enc = [](int n, unsigned char *b) { Bytes r; if (n > 0) r.assign(b, b + n); OPENSSL_free(b); return r; };
    CertParts p; unsigned char *b = nullptr; int n;
    n = i2d_X509_NAME(X509_get_subject_name(x.get()), &b); p.subject = enc(n, b); b = nullptr;
    n = i2d_X509_NAME(X509_get_issuer_name(x.get()), &b); p.issuer = enc(n, b); b = nullptr;
    n = i2d_ASN1_INTEGER(X509_get0_serialNumber(x.get()), &b); p.serial = enc(n, b);
    EVP_PKEY *k = X509_get0_pubkey(x.get());
    auto num = [&](const char *name) {
        BIGNUM *v = nullptr; Bytes r;
        if (k && EVP_PKEY_get_bn_param(k, name, &v)) { r.resize((size_t)BN_num_bytes(v)); BN_bn2bin(v, r.data()); }
        BN_free(v);
        return r;
    };
    p.modulus = num(OSSL_PKEY_PARAM_RSA_N);
    p.exponent = num(OSSL_PKEY_PARAM_RSA_E);
    if (p.modulus.empty()) throw Error(Err::Crypto, "Il certificato della carta non contiene una chiave RSA");
    return p;
}

Pairing pairCard(Transport tx, const Bytes &atr, const std::string &pin8, Progress progress) {
    auto say = [&](const char *m) { if (progress) progress(m); };
    requirePin8(pin8, "Il PIN");
    Card c(tx, atr);
    say("Riconoscimento della carta…");
    c.open();
    if (isPaired(c.id())) throw Error(Err::AlreadyPaired, "Questa CIE è già abbinata");
    say("Canale sicuro con la carta…");
    openChannel(c);
    say("Verifica del PIN…");
    verifyOnce(c, pin8);
    say("Lettura del certificato…");
    Pairing p;
    p.id = c.id();
    p.cert = afterPin(c, pin8, [&] { return c.readCertificate(); });
    auto i = certInfo(p.cert);
    p.name = i.givenName.empty() && i.surname.empty() ? i.commonName : i.givenName + " " + i.surname;
    p.pinPrefix = pin8.substr(0, 4);
    save(c, p);
    return p;
}

Pairing loadPairing(Transport tx, const Bytes &atr) { Card c(tx, atr); c.open(); return load(c); }

LiveCard::LiveCard(Transport tx, const Bytes &atr, const std::string &expectedId) : c_(std::move(tx), atr), id_(expectedId) {}
LiveCard::~LiveCard() { wipe(pin_); wipe(entered_); }

void LiveCard::prepare() {
    if (ready_) return;
    if (used_) reopen(c_); else c_.open();
    used_ = true;
    if (c_.id() != id_) throw Error(Err::NotCie, "La carta sul lettore non è quella attesa");
    openChannel(c_);
    ready_ = true;
}

void LiveCard::verify(const std::string &pin) {
    if (!isDigits(pin, 4) && !isDigits(pin, 8)) throw Error(Err::BadArgument, "Il PIN deve essere di 4 o 8 cifre");
    wipe(pin_); wipe(entered_); pin_.clear(); entered_.clear();
    prepare();
    std::string full = pin;
    Pairing p = load(c_);
    if (pin.size() == 4) full = p.pinPrefix + pin;
    wipe(p.pinPrefix);
    CertParts k = certParts(p.cert);
    mod_ = k.modulus; exp_ = k.exponent;
    try { verifyOnce(c_, full); } catch (...) { wipe(full); ready_ = false; throw; }
    pin_ = full; entered_ = pin;
    wipe(full);
}

Bytes LiveCard::sign(const Bytes &di) {
    if (di.empty() || di.size() > 256 - 11) throw Error(Err::BadArgument, "Dati da firmare non validi");
    if (pin_.empty()) throw Error(Err::BadArgument, "PIN non ancora verificato");
    try { return afterPin(c_, pin_, [&] { return c_.sign(di, mod_, exp_); }); }
    catch (...) { ready_ = false; wipe(pin_); pin_.clear(); throw; }
}

void checkPin(Transport tx, const Bytes &atr, const std::string &expectedId, const std::string &pin) {
    LiveCard(std::move(tx), atr, expectedId).verify(pin);
}

Bytes signDigestInfo(Transport tx, const Bytes &atr, const std::string &expectedId, const std::string &pin, const Bytes &di) {
    if (di.empty() || di.size() > 256 - 11) throw Error(Err::BadArgument, "Dati da firmare non validi");
    LiveCard c(std::move(tx), atr, expectedId);
    c.verify(pin);
    return c.sign(di);
}

void changePin(Transport tx, const Bytes &atr, const std::string &oldPin8, const std::string &newPin8) {
    requirePin8(oldPin8, "Il PIN attuale"); requirePin8(newPin8, "Il nuovo PIN");
    if (auto w = pinWeakness(newPin8); !w.empty()) throw Error(Err::BadArgument, w);
    if (oldPin8 == newPin8) throw Error(Err::BadArgument, "Il nuovo PIN è uguale a quello attuale");
    Card c(tx, atr); c.open(); openChannel(c);
    verifyOnce(c, oldPin8);
    c.changePin(oldPin8, newPin8);
    updatePrefix(c, newPin8);
}

void unblockPin(Transport tx, const Bytes &atr, const std::string &puk8, const std::string &newPin8) {
    requirePin8(puk8, "Il PUK"); requirePin8(newPin8, "Il nuovo PIN");
    if (auto w = pinWeakness(newPin8); !w.empty()) throw Error(Err::BadArgument, w);
    Card c(tx, atr); c.open(); openChannel(c);
    c.verifyPuk(puk8);
    c.setPinAfterPuk(newPin8);
    updatePrefix(c, newPin8);
}

std::string pinWeakness(const std::string &p) {
    if (!isDigits(p, 8)) return "Il nuovo PIN deve essere di 8 cifre";
    bool same = true, up = true, down = true;
    for (size_t i = 1; i < p.size(); i++) { same &= p[i] == p[i-1]; up &= p[i] == p[i-1] + 1; down &= p[i] == p[i-1] - 1; }
    if (same) return "Il nuovo PIN non può avere tutte le cifre uguali";
    if (up || down) return "Il nuovo PIN non può essere una sequenza di cifre consecutive";
    return "";
}

Bytes stripPkcs1Padding(const Bytes &b) {
    size_t i = 2;
    if (b.size() < 11 || b[0] != 0 || b[1] != 1) throw Error(Err::BadArgument, "La carta firma solo con PKCS#1 v1.5");
    while (i < b.size() && b[i] == 0xff) i++;
    if (i < 10 || i >= b.size() || b[i] != 0) throw Error(Err::BadArgument, "La carta firma solo con PKCS#1 v1.5");
    return Bytes(b.begin() + (long)i + 1, b.end());
}
} // namespace cie
