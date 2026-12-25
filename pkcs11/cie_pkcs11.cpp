// PKCS#11 module for the CIE (Firefox and other NSS/PKCS#11 programs).
// One fixed slot: its token is whatever paired CIE sits on any reader.
#include "../core/Ops.h"
#include "../core/Pcsc.h"
#define CK_IMPORT_SPEC
#define CK_EXPORT_SPEC __attribute__((visibility("default")))
#define CK_CALL_SPEC
#define CK_DEFINE_FUNCTION(rt, name) rt CK_EXPORT_SPEC name
#define CK_DECLARE_FUNCTION(rt, name) rt CK_EXPORT_SPEC name
#define CK_DECLARE_FUNCTION_POINTER(rt, name) rt(*name)
#define CK_CALLBACK_FUNCTION(rt, name) rt(*name)
#ifndef NULL_PTR
#define NULL_PTR 0
#endif
#include "pkcs11.h"
#include <CommonCrypto/CommonDigest.h>
#include <cstring>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <memory>
#include <map>
#include <mutex>
#include <optional>

using cie::Bytes;
using cie::Err;

namespace {
constexpr CK_SLOT_ID kSlot = 1;
enum : CK_OBJECT_HANDLE { kCert = 1, kPub = 2, kPriv = 3 };

struct Session {
    CK_FLAGS flags = 0;
    bool finding = false, signing = false;
    std::vector<CK_OBJECT_HANDLE> found;
    CK_MECHANISM_TYPE mech = 0;
    Bytes data;
};
struct Token {
    cie::Pairing card;            // pinPrefix is wiped: signing reloads it from the card
    cie::CertParts parts;
    std::string reader; Bytes atr;
    std::string pin;              // empty = not logged in
};

std::recursive_mutex gLock;
bool gInit = false;
std::optional<Token> gToken;
std::string gSeenReader; Bytes gSeenAtr;   // last CIE looked at, paired or not
std::map<CK_SESSION_HANDLE, Session> gSessions;
CK_SESSION_HANDLE gNext = 1;

// Connection and secure channel kept for a few seconds between login and signatures.
struct Live {
    cie::Connection conn; cie::LiveCard card;
    explicit Live(const std::string &id) : conn(cie::findCie()), card(conn.transport(), conn.atr(), id) {}
};
std::unique_ptr<Live> gLive;
unsigned gUse = 0;

void releaseLater() {
    // The pending block must not outlive our code if the host unloads the module.
    static bool pinned = [] { Dl_info i; return dladdr((void *)releaseLater, &i) && dlopen(i.dli_fname, RTLD_NOW | RTLD_NODELETE); }();
    if (!pinned) { gLive.reset(); return; }
    unsigned use = ++gUse;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        std::lock_guard<std::recursive_mutex> l(gLock);
        if (use == gUse) gLive.reset();
    });
}
template <class F> void live(const std::string &id, F f) {
    try { if (!gLive) gLive.reset(new Live(id)); f(gLive->card); } catch (...) { gLive.reset(); throw; }
    releaseLater();
}

void logout() { gLive.reset(); if (gToken) cie::wipe(gToken->pin); }
void dropToken() { logout(); gToken.reset(); gSessions.clear(); }

CK_RV map(const cie::Error &e) {
    switch (e.code) {
    case Err::WrongPin: return CKR_PIN_INCORRECT;
    case Err::PinLocked: return CKR_PIN_LOCKED;
    case Err::BadArgument: return CKR_DATA_INVALID;
    case Err::Comm: case Err::NotCie: return CKR_DEVICE_REMOVED;
    case Err::NotPaired: return CKR_TOKEN_NOT_RECOGNIZED;
    default: return CKR_DEVICE_ERROR;
    }
}

// Reads the pairing only when a card appears; polling sends nothing to it.
bool refresh() {
    cie::ReaderInfo r;
    try { r = cie::findCie(); } catch (cie::Error &) {
        dropToken(); gSeenReader.clear(); gSeenAtr.clear(); return false;
    }
    if (r.name == gSeenReader && r.atr == gSeenAtr) return gToken.has_value();
    dropToken();
    try {
        cie::Connection c(r);
        Token t; t.card = cie::loadPairing(c.transport(), c.atr());
        cie::wipe(t.card.pinPrefix);
        t.parts = cie::certParts(t.card.cert); t.reader = r.name; t.atr = r.atr;
        gToken = std::move(t);
    } catch (cie::Error &e) {
        if (e.code == Err::Comm) return false;     // transient: look again next time
    }
    gSeenReader = r.name; gSeenAtr = r.atr;
    return gToken.has_value();
}

void pad(CK_UTF8CHAR *dst, size_t n, const std::string &s) {
    memset(dst, ' ', n); size_t k = std::min(n, s.size());
    while (k && k < s.size() && ((uint8_t)s[k] & 0xC0) == 0x80) k--;   // do not cut a UTF-8 character
    memcpy(dst, s.data(), k);
}
Bytes ulongBytes(CK_ULONG v) { auto p = (uint8_t *)&v; return Bytes(p, p + sizeof v); }
Bytes boolBytes(bool b) { return {(uint8_t)(b ? CK_TRUE : CK_FALSE)}; }
Bytes str(const std::string &s) { return Bytes(s.begin(), s.end()); }

std::optional<Bytes> attribute(CK_OBJECT_HANDLE h, CK_ATTRIBUTE_TYPE a) {
    const Token &t = *gToken;
    switch (a) {
    case CKA_CLASS: return ulongBytes(h == kCert ? CKO_CERTIFICATE : h == kPub ? CKO_PUBLIC_KEY : CKO_PRIVATE_KEY);
    case CKA_TOKEN: return boolBytes(true);
    case CKA_PRIVATE: return boolBytes(h == kPriv);
    case CKA_MODIFIABLE: return boolBytes(false);
    case CKA_LABEL: return str("CIE " + t.card.name);
    case CKA_ID: return str(t.card.id);
    case CKA_SUBJECT: return t.parts.subject;
    default: break;
    }
    if (h == kCert) switch (a) {
        case CKA_CERTIFICATE_TYPE: return ulongBytes(CKC_X_509);
        case CKA_VALUE: return t.card.cert;
        case CKA_ISSUER: return t.parts.issuer;
        case CKA_SERIAL_NUMBER: return t.parts.serial;
        case CKA_TRUSTED: return boolBytes(false);
        default: return std::nullopt;
    }
    switch (a) {
    case CKA_KEY_TYPE: return ulongBytes(CKK_RSA);
    case CKA_MODULUS: return t.parts.modulus;
    case CKA_PUBLIC_EXPONENT: return t.parts.exponent;
    case CKA_LOCAL: return boolBytes(false);
    case CKA_DERIVE: return boolBytes(false);
    default: break;
    }
    if (h == kPub) switch (a) {
        case CKA_MODULUS_BITS: return ulongBytes(t.parts.modulus.size() * 8);
        case CKA_VERIFY: case CKA_ENCRYPT: case CKA_WRAP: case CKA_VERIFY_RECOVER: return boolBytes(false);
        default: return std::nullopt;
    }
    switch (a) {
    case CKA_SIGN: case CKA_SENSITIVE: case CKA_ALWAYS_SENSITIVE: case CKA_NEVER_EXTRACTABLE: return boolBytes(true);
    case CKA_DECRYPT: case CKA_UNWRAP: case CKA_SIGN_RECOVER: case CKA_EXTRACTABLE: return boolBytes(false);
    case CKA_ALWAYS_AUTHENTICATE: return boolBytes(false);
    default: return std::nullopt;
    }
}

struct Digest { CK_MECHANISM_TYPE mech; const char *prefix; size_t prefixLen; size_t len; unsigned char *(*fn)(const void *, CC_LONG, unsigned char *); };
const Digest kDigests[] = {
    {CKM_SHA1_RSA_PKCS, "\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14", 15, 20, CC_SHA1},
    {CKM_SHA256_RSA_PKCS, "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20", 19, 32, CC_SHA256},
    {CKM_SHA384_RSA_PKCS, "\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30", 19, 48, CC_SHA384},
    {CKM_SHA512_RSA_PKCS, "\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40", 19, 64, CC_SHA512},
};
bool supported(CK_MECHANISM_TYPE m) {
    if (m == CKM_RSA_PKCS) return true;
    for (auto &d : kDigests) if (d.mech == m) return true;
    return false;
}

template <class F> CK_RV guard(F f) {
    std::lock_guard<std::recursive_mutex> l(gLock);
    if (!gInit) return CKR_CRYPTOKI_NOT_INITIALIZED;
    try { return f(); }
    catch (cie::Error &e) { return map(e); }
    catch (std::bad_alloc &) { return CKR_HOST_MEMORY; }
    catch (...) { return CKR_FUNCTION_FAILED; }
}
template <class F> CK_RV withSession(CK_SESSION_HANDLE h, F f) {
    return guard([&]() -> CK_RV {
        auto i = gSessions.find(h);
        if (i == gSessions.end() || !gToken) return CKR_SESSION_HANDLE_INVALID;
        return f(i->second);
    });
}
} // namespace

#define API extern "C" __attribute__((visibility("default"))) CK_RV
#define NOT_SUPPORTED(name, args) API name args { return CKR_FUNCTION_NOT_SUPPORTED; }

API C_Initialize(CK_VOID_PTR a) {
    std::lock_guard<std::recursive_mutex> l(gLock);
    if (gInit) return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    if (a && ((CK_C_INITIALIZE_ARGS_PTR)a)->pReserved) return CKR_ARGUMENTS_BAD;
    gInit = true;
    return CKR_OK;
}
API C_Finalize(CK_VOID_PTR r) {
    if (r) return CKR_ARGUMENTS_BAD;
    return guard([&] { dropToken(); gSeenReader.clear(); gSeenAtr.clear(); gInit = false; return CKR_OK; });
}
API C_GetInfo(CK_INFO_PTR p) {
    return guard([&]() -> CK_RV {
        if (!p) return CKR_ARGUMENTS_BAD;
        memset(p, 0, sizeof *p);
        p->cryptokiVersion = {2, 11}; p->libraryVersion = {1, 0};
        pad(p->manufacturerID, 32, "CIE Mac"); pad(p->libraryDescription, 32, "Modulo PKCS#11 CIE");
        return CKR_OK;
    });
}
API C_GetSlotList(CK_BBOOL present, CK_SLOT_ID_PTR list, CK_ULONG_PTR n) {
    return guard([&]() -> CK_RV {
        if (!n) return CKR_ARGUMENTS_BAD;
        CK_ULONG count = !present || refresh() ? 1 : 0, room = *n;
        *n = count;
        if (!list) return CKR_OK;
        if (room < count) return CKR_BUFFER_TOO_SMALL;
        if (count) list[0] = kSlot;
        return CKR_OK;
    });
}
API C_GetSlotInfo(CK_SLOT_ID s, CK_SLOT_INFO_PTR p) {
    return guard([&]() -> CK_RV {
        if (s != kSlot) return CKR_SLOT_ID_INVALID;
        if (!p) return CKR_ARGUMENTS_BAD;
        memset(p, 0, sizeof *p);
        pad(p->slotDescription, 64, "Lettore CIE"); pad(p->manufacturerID, 32, "CIE Mac");
        p->flags = CKF_REMOVABLE_DEVICE | CKF_HW_SLOT | (refresh() ? CKF_TOKEN_PRESENT : 0);
        return CKR_OK;
    });
}
API C_GetTokenInfo(CK_SLOT_ID s, CK_TOKEN_INFO_PTR p) {
    return guard([&]() -> CK_RV {
        if (s != kSlot) return CKR_SLOT_ID_INVALID;
        if (!p) return CKR_ARGUMENTS_BAD;
        if (!refresh()) return CKR_TOKEN_NOT_PRESENT;
        memset(p, 0, sizeof *p);
        pad(p->label, 32, "CIE " + gToken->card.name); pad(p->manufacturerID, 32, "IPZS");
        pad(p->model, 16, cie::cardTypeName(cie::cardTypeFromATR(gToken->atr))); pad(p->serialNumber, 16, gToken->card.id);
        p->flags = CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED | CKF_WRITE_PROTECTED;
        p->ulMaxSessionCount = CK_EFFECTIVELY_INFINITE; p->ulSessionCount = gSessions.size();
        p->ulMaxRwSessionCount = CK_EFFECTIVELY_INFINITE;
        p->ulMaxPinLen = 8; p->ulMinPinLen = 4;
        p->ulTotalPublicMemory = p->ulFreePublicMemory = p->ulTotalPrivateMemory = p->ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
        pad(p->utcTime, 16, "");
        return CKR_OK;
    });
}
API C_GetMechanismList(CK_SLOT_ID s, CK_MECHANISM_TYPE_PTR list, CK_ULONG_PTR n) {
    return guard([&]() -> CK_RV {
        if (s != kSlot) return CKR_SLOT_ID_INVALID;
        if (!n) return CKR_ARGUMENTS_BAD;
        CK_ULONG room = *n; *n = 5;
        if (!list) return CKR_OK;
        if (room < 5) return CKR_BUFFER_TOO_SMALL;
        list[0] = CKM_RSA_PKCS;
        for (int i = 0; i < 4; i++) list[i + 1] = kDigests[i].mech;
        return CKR_OK;
    });
}
API C_GetMechanismInfo(CK_SLOT_ID s, CK_MECHANISM_TYPE m, CK_MECHANISM_INFO_PTR p) {
    return guard([&]() -> CK_RV {
        if (s != kSlot) return CKR_SLOT_ID_INVALID;
        if (!supported(m)) return CKR_MECHANISM_INVALID;
        if (!p) return CKR_ARGUMENTS_BAD;
        *p = {2048, 2048, CKF_HW | CKF_SIGN};
        return CKR_OK;
    });
}
API C_OpenSession(CK_SLOT_ID s, CK_FLAGS f, CK_VOID_PTR, CK_NOTIFY, CK_SESSION_HANDLE_PTR h) {
    return guard([&]() -> CK_RV {
        if (s != kSlot) return CKR_SLOT_ID_INVALID;
        if (!h) return CKR_ARGUMENTS_BAD;
        if (!(f & CKF_SERIAL_SESSION)) return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
        if (f & CKF_RW_SESSION) return CKR_TOKEN_WRITE_PROTECTED;
        if (!refresh()) return CKR_TOKEN_NOT_PRESENT;
        *h = gNext++; gSessions[*h].flags = f;
        return CKR_OK;
    });
}
API C_CloseSession(CK_SESSION_HANDLE h) {
    return guard([&]() -> CK_RV {
        if (!gSessions.erase(h)) return CKR_SESSION_HANDLE_INVALID;
        if (gSessions.empty()) logout();
        return CKR_OK;
    });
}
API C_CloseAllSessions(CK_SLOT_ID s) {
    return guard([&]() -> CK_RV { if (s != kSlot) return CKR_SLOT_ID_INVALID; gSessions.clear(); logout(); return CKR_OK; });
}
API C_GetSessionInfo(CK_SESSION_HANDLE h, CK_SESSION_INFO_PTR p) {
    return guard([&]() -> CK_RV {
        if (!refresh()) return CKR_DEVICE_REMOVED;
        auto i = gSessions.find(h);
        if (i == gSessions.end()) return CKR_SESSION_HANDLE_INVALID;
        if (!p) return CKR_ARGUMENTS_BAD;
        *p = {kSlot, (CK_STATE)(gToken->pin.empty() ? CKS_RO_PUBLIC_SESSION : CKS_RO_USER_FUNCTIONS), i->second.flags, 0};
        return CKR_OK;
    });
}
API C_Login(CK_SESSION_HANDLE h, CK_USER_TYPE u, CK_UTF8CHAR_PTR pin, CK_ULONG n) {
    return withSession(h, [&](Session &) -> CK_RV {
        if (u != CKU_USER) return CKR_USER_TYPE_INVALID;
        if (!pin) return CKR_ARGUMENTS_BAD;
        if (!gToken->pin.empty()) return CKR_USER_ALREADY_LOGGED_IN;
        std::string s((char *)pin, n);
        if (!cie::isDigits(s, 4) && !cie::isDigits(s, 8)) return n < 4 || n > 8 ? CKR_PIN_LEN_RANGE : CKR_PIN_INCORRECT;
        live(gToken->card.id, [&](cie::LiveCard &c) { c.verify(s); });
        gToken->pin = s;
        cie::wipe(s);
        return CKR_OK;
    });
}
API C_Logout(CK_SESSION_HANDLE h) {
    return withSession(h, [&](Session &) -> CK_RV { if (gToken->pin.empty()) return CKR_USER_NOT_LOGGED_IN; logout(); return CKR_OK; });
}
API C_GetAttributeValue(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o, CK_ATTRIBUTE_PTR a, CK_ULONG n) {
    return withSession(h, [&](Session &) -> CK_RV {
        if (o < kCert || o > kPriv || (o == kPriv && gToken->pin.empty())) return CKR_OBJECT_HANDLE_INVALID;
        if (!a && n) return CKR_ARGUMENTS_BAD;
        CK_RV rv = CKR_OK;
        for (CK_ULONG i = 0; i < n; i++) {
            auto v = attribute(o, a[i].type);
            if (!v) { a[i].ulValueLen = (CK_ULONG)-1; rv = CKR_ATTRIBUTE_TYPE_INVALID; }
            else if (!a[i].pValue) a[i].ulValueLen = v->size();
            else if (a[i].ulValueLen < v->size()) { a[i].ulValueLen = (CK_ULONG)-1; rv = CKR_BUFFER_TOO_SMALL; }
            else { memcpy(a[i].pValue, v->data(), v->size()); a[i].ulValueLen = v->size(); }
        }
        return rv;
    });
}
API C_FindObjectsInit(CK_SESSION_HANDLE h, CK_ATTRIBUTE_PTR a, CK_ULONG n) {
    return withSession(h, [&](Session &s) -> CK_RV {
        if (s.finding) return CKR_OPERATION_ACTIVE;
        if (!a && n) return CKR_ARGUMENTS_BAD;
        s.found.clear();
        for (CK_OBJECT_HANDLE o : {kPriv, kPub, kCert}) {   // popped from the back: certificate first
            if (o == kPriv && gToken->pin.empty()) continue;
            bool ok = true;
            for (CK_ULONG i = 0; i < n && ok; i++) {
                auto v = attribute(o, a[i].type);
                ok = v && v->size() == a[i].ulValueLen && (v->empty() || (a[i].pValue && !memcmp(v->data(), a[i].pValue, v->size())));
            }
            if (ok) s.found.push_back(o);
        }
        s.finding = true;
        return CKR_OK;
    });
}
API C_FindObjects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE_PTR out, CK_ULONG max, CK_ULONG_PTR n) {
    return withSession(h, [&](Session &s) -> CK_RV {
        if (!s.finding) return CKR_OPERATION_NOT_INITIALIZED;
        if (!n || (!out && max)) return CKR_ARGUMENTS_BAD;
        for (*n = 0; *n < max && !s.found.empty(); ++*n) { out[*n] = s.found.back(); s.found.pop_back(); }
        return CKR_OK;
    });
}
API C_FindObjectsFinal(CK_SESSION_HANDLE h) {
    return withSession(h, [&](Session &s) -> CK_RV { if (!s.finding) return CKR_OPERATION_NOT_INITIALIZED; s.finding = false; s.found.clear(); return CKR_OK; });
}
API C_SignInit(CK_SESSION_HANDLE h, CK_MECHANISM_PTR m, CK_OBJECT_HANDLE k) {
    return withSession(h, [&](Session &s) -> CK_RV {
        if (!m) return CKR_ARGUMENTS_BAD;
        if (s.signing) return CKR_OPERATION_ACTIVE;
        if (gToken->pin.empty()) return CKR_USER_NOT_LOGGED_IN;
        if (k != kPriv) return CKR_KEY_HANDLE_INVALID;
        if (!supported(m->mechanism)) return CKR_MECHANISM_INVALID;
        s.signing = true; s.mech = m->mechanism; s.data.clear();
        return CKR_OK;
    });
}
static CK_RV finishSign(Session &s, const Bytes &data, CK_BYTE_PTR sig, CK_ULONG_PTR n) {
    if (!s.signing) return CKR_OPERATION_NOT_INITIALIZED;
    if (!n) return CKR_ARGUMENTS_BAD;
    size_t need = gToken->parts.modulus.size();
    if (!sig) { *n = need; return CKR_OK; }
    if (*n < need) { *n = need; return CKR_BUFFER_TOO_SMALL; }
    s.signing = false;
    if (gToken->pin.empty()) return CKR_USER_NOT_LOGGED_IN;
    Bytes di = data;
    for (auto &d : kDigests) if (d.mech == s.mech) {
        di.assign(d.prefix, d.prefix + d.prefixLen); di.resize(d.prefixLen + d.len);
        d.fn(data.data(), (CC_LONG)data.size(), di.data() + d.prefixLen);
    }
    if (di.empty() || di.size() > need - 11) return CKR_DATA_LEN_RANGE;
    Bytes out;
    try {
        live(gToken->card.id, [&](cie::LiveCard &c) {
            if (!c.verifiedWith(gToken->pin)) c.verify(gToken->pin);
            out = c.sign(di);
        });
    } catch (...) { logout(); throw; }   // never send a doubtful PIN twice
    if (out.size() != need) return CKR_DEVICE_ERROR;
    memcpy(sig, out.data(), need); *n = need;
    return CKR_OK;
}
API C_Sign(CK_SESSION_HANDLE h, CK_BYTE_PTR d, CK_ULONG dn, CK_BYTE_PTR sig, CK_ULONG_PTR n) {
    return withSession(h, [&](Session &s) -> CK_RV { if (!d && dn) return CKR_ARGUMENTS_BAD; return finishSign(s, Bytes(d, d + dn), sig, n); });
}
API C_SignUpdate(CK_SESSION_HANDLE h, CK_BYTE_PTR d, CK_ULONG n) {
    return withSession(h, [&](Session &s) -> CK_RV {
        if (!s.signing) return CKR_OPERATION_NOT_INITIALIZED;
        if (!d && n) return CKR_ARGUMENTS_BAD;
        s.data.insert(s.data.end(), d, d + n);
        return CKR_OK;
    });
}
API C_SignFinal(CK_SESSION_HANDLE h, CK_BYTE_PTR sig, CK_ULONG_PTR n) {
    return withSession(h, [&](Session &s) -> CK_RV { return finishSign(s, s.data, sig, n); });
}
API C_GenerateRandom(CK_SESSION_HANDLE h, CK_BYTE_PTR p, CK_ULONG n) {
    return withSession(h, [&](Session &) -> CK_RV { if (!p && n) return CKR_ARGUMENTS_BAD; Bytes r = cie::randomBytes(n); if (n) memcpy(p, r.data(), n); return CKR_OK; });
}
API C_SeedRandom(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) { return CKR_RANDOM_SEED_NOT_SUPPORTED; }

NOT_SUPPORTED(C_InitToken, (CK_SLOT_ID, CK_UTF8CHAR_PTR, CK_ULONG, CK_UTF8CHAR_PTR))
NOT_SUPPORTED(C_InitPIN, (CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ULONG))
NOT_SUPPORTED(C_SetPIN, (CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ULONG, CK_UTF8CHAR_PTR, CK_ULONG))
NOT_SUPPORTED(C_GetOperationState, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_SetOperationState, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE))
NOT_SUPPORTED(C_CreateObject, (CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR))
NOT_SUPPORTED(C_CopyObject, (CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR))
NOT_SUPPORTED(C_DestroyObject, (CK_SESSION_HANDLE, CK_OBJECT_HANDLE))
NOT_SUPPORTED(C_GetObjectSize, (CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ULONG_PTR))
NOT_SUPPORTED(C_SetAttributeValue, (CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG))
NOT_SUPPORTED(C_EncryptInit, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE))
NOT_SUPPORTED(C_Encrypt, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_EncryptUpdate, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_EncryptFinal, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_DecryptInit, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE))
NOT_SUPPORTED(C_Decrypt, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_DecryptUpdate, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_DecryptFinal, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_DigestInit, (CK_SESSION_HANDLE, CK_MECHANISM_PTR))
NOT_SUPPORTED(C_Digest, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_DigestUpdate, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG))
NOT_SUPPORTED(C_DigestKey, (CK_SESSION_HANDLE, CK_OBJECT_HANDLE))
NOT_SUPPORTED(C_DigestFinal, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_SignRecoverInit, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE))
NOT_SUPPORTED(C_SignRecover, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_VerifyInit, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE))
NOT_SUPPORTED(C_Verify, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG))
NOT_SUPPORTED(C_VerifyUpdate, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG))
NOT_SUPPORTED(C_VerifyFinal, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG))
NOT_SUPPORTED(C_VerifyRecoverInit, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE))
NOT_SUPPORTED(C_VerifyRecover, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_DigestEncryptUpdate, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_DecryptDigestUpdate, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_SignEncryptUpdate, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_DecryptVerifyUpdate, (CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_GenerateKey, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR))
NOT_SUPPORTED(C_GenerateKeyPair, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_ATTRIBUTE_PTR, CK_ULONG, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR, CK_OBJECT_HANDLE_PTR))
NOT_SUPPORTED(C_WrapKey, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR))
NOT_SUPPORTED(C_UnwrapKey, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR))
NOT_SUPPORTED(C_DeriveKey, (CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR))
API C_GetFunctionStatus(CK_SESSION_HANDLE) { return CKR_FUNCTION_NOT_PARALLEL; }
API C_CancelFunction(CK_SESSION_HANDLE) { return CKR_FUNCTION_NOT_PARALLEL; }
NOT_SUPPORTED(C_WaitForSlotEvent, (CK_FLAGS, CK_SLOT_ID_PTR, CK_VOID_PTR))

API C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR out) {
#undef CK_NEED_ARG_LIST
#undef CK_PKCS11_FUNCTION_INFO
#define CK_PKCS11_FUNCTION_INFO(name) name,
    static CK_FUNCTION_LIST list = {{2, 11},
#include "pkcs11f.h"
    };
#undef CK_PKCS11_FUNCTION_INFO
    if (!out) return CKR_ARGUMENTS_BAD;
    *out = &list;
    return CKR_OK;
}
