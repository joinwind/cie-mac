#define __STDC_WANT_LIB_EXT1__ 1
#include <string.h>
#include "CieCard.h"
#include "TerminalKeys.h"

#include <CommonCrypto/CommonCrypto.h>
#include <Security/SecRandom.h>
#include <openssl/bn.h>
#include <algorithm>
#include <cstring>
#include <memory>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

namespace cie {

// ---------------------------------------------------------------- helpers

static void append(Bytes &a, const Bytes &b) { a.insert(a.end(), b.begin(), b.end()); }
static Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes r;
    for (auto &p : parts) append(r, p);
    return r;
}
static Bytes slice(const Bytes &b, size_t from, size_t n = SIZE_MAX) {
    if (from > b.size()) throw Error(Err::Crypto, "Risposta della carta troppo corta");
    return Bytes(b.begin() + from, b.begin() + from + std::min(n, b.size() - from));
}
static Bytes tail(const Bytes &b, size_t n) {
    if (n > b.size()) throw Error(Err::Crypto, "Risposta della carta troppo corta");
    return Bytes(b.end() - n, b.end());
}
static Bytes stripZeros(Bytes b) {
    size_t i = 0;
    while (i < b.size() && b[i] == 0) i++;
    b.erase(b.begin(), b.begin() + i);
    return b;
}
template <size_t N> static Bytes arr(const uint8_t (&a)[N]) { return Bytes(a, a + N); }

// The simulated card in test/ owns a different CA key pair: the real modulus is
// only stored inside real cards.
#ifdef CIE_TESTING
extern Bytes gTestCaPrivExp;
static Bytes extAuthPrivExp() { return gTestCaPrivExp; }
#else
static Bytes extAuthPrivExp() { return arr(kExtAuthPrivExp); }
#endif

void wipe(Bytes &b) { if (!b.empty()) memset_s(b.data(), b.size(), 0, b.size()); b.clear(); }
void wipe(std::string &s) { if (!s.empty()) memset_s(&s[0], s.size(), 0, s.size()); s.clear(); }

bool isDigits(const std::string &s, size_t len) {
    return s.size() == len && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

Bytes sha256(const Bytes &d) {
    Bytes r(CC_SHA256_DIGEST_LENGTH);
    CC_SHA256(d.data(), (CC_LONG)d.size(), r.data());
    return r;
}
Bytes sha512(const Bytes &d) {
    Bytes r(CC_SHA512_DIGEST_LENGTH);
    CC_SHA512(d.data(), (CC_LONG)d.size(), r.data());
    return r;
}
Bytes randomBytes(size_t n) {
    Bytes r(n);
    if (n && SecRandomCopyBytes(kSecRandomDefault, n, r.data()) != errSecSuccess)
        throw Error(Err::Crypto, "Generatore di numeri casuali non disponibile");
    return r;
}

Bytes modExp(const Bytes &base, const Bytes &exp, const Bytes &mod) {
    using BN = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
    std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
    BN b(BN_bin2bn(base.data(), (int)base.size(), nullptr), BN_clear_free);
    BN e(BN_bin2bn(exp.data(), (int)exp.size(), nullptr), BN_clear_free);
    BN m(BN_bin2bn(mod.data(), (int)mod.size(), nullptr), BN_clear_free);
    BN r(BN_new(), BN_clear_free);
    if (!ctx || !b || !e || !m || !r || !BN_is_odd(m.get()))
        throw Error(Err::Crypto, "Parametri crittografici non validi");
    BN_set_flags(e.get(), BN_FLG_CONSTTIME);
    size_t len = stripZeros(mod).size();
    Bytes out(len);
    if (!BN_nnmod(b.get(), b.get(), m.get(), ctx.get()) ||
        !BN_mod_exp(r.get(), b.get(), e.get(), m.get(), ctx.get()) ||
        BN_bn2binpad(r.get(), out.data(), (int)len) != (int)len)
        throw Error(Err::Crypto, "Errore nel calcolo RSA/DH");
    return out;
}

Bytes des3Cbc(const Bytes &k, const Bytes &data, bool enc) {
    if (k.size() != 16 || data.size() % 8) throw Error(Err::Crypto, "Parametri 3DES non validi");
    Bytes key = cat({k, slice(k, 0, 8)}), out(data.size());
    size_t moved = 0;
    auto rc = CCCrypt(enc ? kCCEncrypt : kCCDecrypt, kCCAlgorithm3DES, 0, key.data(), kCCKeySize3DES,
                      nullptr, data.data(), data.size(), out.data(), out.size(), &moved);
    wipe(key);
    if (rc != kCCSuccess || moved != data.size()) throw Error(Err::Crypto, "Errore 3DES");
    return out;
}

// ISO 9797-1 algorithm 3: DES-CBC with K1, last block with 3DES.
Bytes retailMac(const Bytes &k, const Bytes &d) {
    if (k.size() != 16 || d.empty() || d.size() % 8) throw Error(Err::Crypto, "Parametri MAC non validi");
    Bytes iv(8, 0);
    size_t moved = 0;
    if (d.size() > 8) {
        Bytes t(d.size() - 8);
        if (CCCrypt(kCCEncrypt, kCCAlgorithmDES, 0, k.data(), kCCKeySizeDES, nullptr, d.data(), t.size(),
                    t.data(), t.size(), &moved) != kCCSuccess)
            throw Error(Err::Crypto, "Errore MAC");
        iv = tail(t, 8);
    }
    Bytes last = tail(d, 8);
    for (int i = 0; i < 8; i++) last[i] ^= iv[i];
    return des3Cbc(k, last, true);
}

Bytes isoPad(Bytes d, size_t block) {
    d.push_back(0x80);
    while (d.size() % block) d.push_back(0);
    return d;
}
Bytes isoUnpad(Bytes d) {
    while (!d.empty() && d.back() == 0) d.pop_back();
    if (d.empty() || d.back() != 0x80) throw Error(Err::Crypto, "Padding non valido");
    d.pop_back();
    return d;
}

Bytes tlv(uint32_t tag, const Bytes &v) {
    Bytes r;
    for (int s = 24; s >= 0; s -= 8)
        if ((tag >> s) || !s) r.push_back((uint8_t)(tag >> s));
    size_t n = v.size();
    if (n < 0x80) r.push_back((uint8_t)n);
    else if (n < 0x100) { r.push_back(0x81); r.push_back((uint8_t)n); }
    else if (n < 0x10000) { r.push_back(0x82); r.push_back((uint8_t)(n >> 8)); r.push_back((uint8_t)n); }
    else throw Error(Err::BadArgument, "TLV troppo lungo");
    append(r, v);
    return r;
}

// Reads one TLV header; returns false if the buffer does not hold one.
static bool tlvHeader(const Bytes &d, size_t pos, uint32_t &tag, size_t &hdr, size_t &len) {
    size_t i = pos;
    if (i >= d.size()) return false;
    tag = d[i];
    if ((d[i++] & 0x1f) == 0x1f) {
        do {
            if (i >= d.size() || (tag >> 24)) return false;
            tag = (tag << 8) | d[i];
        } while (d[i++] & 0x80);
    }
    if (i >= d.size()) return false;
    uint8_t l = d[i++];
    len = l;
    if (l & 0x80) {
        int n = l & 0x7f;
        if (n > 3) return false;
        if (n == 0) { len = d.size() - i; hdr = i - pos; return true; } // indefinite: rest of buffer
        len = 0;
        while (n--) {
            if (i >= d.size()) return false;
            len = (len << 8) | d[i++];
        }
    }
    hdr = i - pos;
    return true;
}

std::vector<Tlv> parseTlv(const Bytes &d, bool lenient) {
    std::vector<Tlv> out;
    size_t pos = 0;
    while (pos < d.size()) {
        uint32_t tag; size_t hdr, len;
        if ((lenient && d[pos] == 0) || !tlvHeader(d, pos, tag, hdr, len) || len > d.size() - pos - hdr) {
            if (lenient && !out.empty()) break;  // files carry trailing padding
            throw Error(Err::Crypto, "Dati della carta non validi");
        }
        out.push_back({tag, slice(d, pos + hdr, len)});
        pos += hdr + len;
    }
    return out;
}

// Follows the first child `depth` times, returns the elements found there.
static std::vector<Tlv> descend(Bytes d, int depth) {
    for (int i = 0; i < depth; i++) {
        auto t = parseTlv(d);
        if (t.empty()) throw Error(Err::Crypto, "Dati della carta non validi");
        d = t[0].value;
    }
    auto t = parseTlv(d);
    if (t.empty()) throw Error(Err::Crypto, "Dati della carta non validi");
    return t;
}

// -------------------------------------------------------------- card type

static const struct { CardType t; Bytes sig; } kATRs[] = {
    {CardType::NXP,     {0x80,0x31,0x80,0x65,0x49,0x54,0x4E,0x58,0x50}},
    {CardType::Gemalto, {0x80,0x31,0x80,0x65,0xB0,0x85,0x04,0x00,0x11}},
    {CardType::Gemalto, {0x80,0x31,0x80,0x65,0xB0,0x85,0x03,0x00,0xEF}},
    {CardType::STM,     {0x80,0x66,0x47,0x50,0x00,0xB8,0x00,0x7F}},
    {CardType::STM,     {0x80,0x80,0x01,0x01}},
    {CardType::STM,     {0x80,0x01,0x80,0x66,0x47,0x50,0x00,0xB8,0x00,0x94,0x82,0x90,0x00,0xC5}},
    {CardType::Actalis, {0x80,0x01,0x80,0x31,0x80,0x65,0x49,0x54,0x4A,0x34,0x41,0x12,0x0F,0xFF,0x82,0x90,0x00,0x88}},
    {CardType::Actalis, {0x80,0x01,0x80,0x31,0x80,0x65,0x49,0x54,0x4A,0x34,0x43,0x12,0x0F,0xFF,0x82,0x90,0x00,0x8A}},
    {CardType::Actalis, {0x80,0x01,0x80,0x31,0x80,0x65,0x49,0x54,0x4A,0x34,0x4C,0x12,0x0F,0xFF,0x82,0x90,0x00,0x85}},
    {CardType::Bit4id,  {0x80,0x01,0x80,0x31,0x80,0x65,0x49,0x54,0x4A,0x34,0x42,0x12,0x0F,0xFF,0x82,0x90,0x00,0x8B}},
    {CardType::Bit4id,  {0x80,0x01,0x80,0x31,0x80,0x65,0x49,0x54,0x4A,0x34,0x44,0x12,0x0F,0xFF,0x82,0x90,0x00,0x8D}},
    {CardType::Bit4id,  {0x80,0x01,0x80,0x31,0x80,0x65,0x49,0x54,0x4A,0x34,0x49,0x12,0x0F,0xFF,0x82,0x90,0x00,0x80}},
};

CardType cardTypeFromATR(const Bytes &atr) {
    for (auto &a : kATRs)
        if (std::search(atr.begin(), atr.end(), a.sig.begin(), a.sig.end()) != atr.end()) return a.t;
    // Newer JCOP4 applets differ only in the letter after "ITJ4": the family
    // behaves the same, so do not refuse a card just because it is recent.
    static const Bytes itj4 = {0x80,0x31,0x80,0x65,0x49,0x54,0x4A,0x34};
    if (std::search(atr.begin(), atr.end(), itj4.begin(), itj4.end()) != atr.end()) return CardType::Actalis;
    return CardType::Unknown;
}

const char *cardTypeName(CardType t) {
    switch (t) {
        case CardType::Gemalto: return "Gemalto";
        case CardType::STM: return "STM";
        case CardType::NXP: return "NXP";
        case CardType::Actalis: return "Actalis";
        case CardType::Bit4id: return "Bit4id";
        default: return "sconosciuta";
    }
}

// ------------------------------------------------------------------ APDUs

Card::Card(Transport t, const Bytes &atr) : tx_(std::move(t)), type_(cardTypeFromATR(atr)) {
    if (type_ == CardType::Unknown) throw Error(Err::NotCie, "La carta sul lettore non è una CIE riconosciuta");
}
Card::~Card() {
    wipe(cacheKey_); wipe(cacheIv_); wipe(kEnc_); wipe(kMac_); wipe(ssc_);
}

static std::string hex16(uint16_t v) {
    char b[8];
    snprintf(b, sizeof b, "%04X", v);
    return b;
}
void Card::check(const Resp &r, const char *what) const {
    if (r.sw != 0x9000)
        throw Error(Err::CardStatus, std::string(what) + ": la carta ha risposto " + hex16(r.sw), -1, r.sw);
}
void Card::checkPin(const Resp &r, const char *what) const {
    if (r.sw == 0x6983 || r.sw == 0x63C0)
        throw Error(Err::PinLocked, std::string(what) + " bloccato", 0, r.sw);
    if ((r.sw & 0xfff0) == 0x63C0)
        throw Error(Err::WrongPin, std::string(what) + " errato", r.sw & 0xf, r.sw);
    if (r.sw == 0x6300 || r.sw == 0x6700)
        throw Error(Err::WrongPin, std::string(what) + " errato", -1, r.sw);
    check(r, what);
}

Card::Resp Card::raw(const Bytes &apdu) {
    Bytes r = tx_(apdu);
    if (r.size() < 2) throw Error(Err::Comm, "Risposta della carta non valida");
    uint16_t sw = (uint16_t)(r[r.size() - 2] << 8 | r[r.size() - 1]);
    r.resize(r.size() - 2);
    return {r, sw};
}

static Bytes buildApdu(const Bytes &head, const Bytes &data, int le) {
    Bytes a = head;
    if (!data.empty()) { a.push_back((uint8_t)data.size()); append(a, data); }
    if (le >= 0) a.push_back((uint8_t)le);
    return a;
}

// Some readers deliver about 3% of the answers with one wrong byte (measured on a GHI NC001 with
// a CIE: 20 of 616). Nothing protects plain answers, so fixed data is read until two copies agree.
Card::Resp Card::plain(const Bytes &head, const Bytes &data, int le, bool fixedAnswer) {
    bool read = head[1] == 0xCB || head[1] == 0xB0 || head[1] == 0x88;
    if (!read || !fixedAnswer) return plainOnce(head, data, le);
    std::vector<Resp> seen;
    for (int i = 0; i < 8; i++) {
        Resp r = plainOnce(head, data, le);
        for (auto &o : seen) if (o.sw == r.sw && o.data == r.data) return r;
        seen.push_back(r);
    }
    throw Error(Err::Crypto, "Il lettore trasmette dati instabili: centra la carta e riprova");
}

Card::Resp Card::plainOnce(const Bytes &head, const Bytes &data, int le) {
    Resp r;
    size_t i = 0;
    do {
        Bytes part = slice(data, i, 255), h = head;
        i += part.size();
        bool last = i == data.size();
        if (!last) h[0] |= 0x10;
        r = raw(buildApdu(h, part, last ? le : -1));
        if (!last && r.sw != 0x9000) return r;
    } while (i < data.size());
    for (int guard = 0; (r.sw >> 8) == 0x61 && guard < 64; guard++) {
        Resp n = raw({0x00, 0xC0, 0x00, 0x00, (uint8_t)(r.sw & 0xff)});
        append(r.data, n.data);
        r.sw = n.sw;
    }
    return r;
}

void Card::bumpSsc() {
    for (size_t i = ssc_.size(); i-- > 0;)
        if (++ssc_[i]) break;
}

Bytes Card::wrap(const Bytes &head, const Bytes &data, int le) {
    bumpSsc();
    Bytes h = head;
    h[0] |= 0x0C;
    Bytes mac = isoPad(cat({ssc_, h}), 8), body;
    if (!data.empty()) {
        Bytes enc = des3Cbc(kEnc_, isoPad(data, 8), true);
        body = (h[1] & 1) ? tlv(0x85, enc) : tlv(0x87, cat({{0x01}, enc}));
    }
    // A command without data always carries an expected length, as upstream does.
    if (le >= 0 || data.empty()) append(body, {0x97, 0x01, (uint8_t)(le < 0 ? 0 : le)});
    append(mac, body);
    append(body, tlv(0x8E, retailMac(kMac_, isoPad(mac, 8))));
    if (body.size() > 255) throw Error(Err::Crypto, "APDU troppo lunga");
    Bytes a = h;
    a.push_back((uint8_t)body.size());
    append(a, body);
    a.push_back(0);
    return a;
}

// Uses the current counter. Returns false unless the structure and the card's MAC are right.
bool Card::tryUnwrap(const Bytes &d, Resp &out) const {
    Bytes mac = ssc_, enc, got;
    int sw = -1;
    size_t pos = 0;
    while (pos < d.size()) {
        uint32_t tag; size_t hdr, len;
        if (!tlvHeader(d, pos, tag, hdr, len) || len > d.size() - pos - hdr || !len) return false;
        Bytes v = slice(d, pos + hdr, len);
        if (tag == 0x8E) got = v;
        else if (tag == 0x99 || tag == 0x85 || tag == 0x87) {
            append(mac, slice(d, pos, hdr + len));
            if (tag == 0x99 && len == 2) sw = v[0] << 8 | v[1];
            if (tag == 0x85) enc = v;
            if (tag == 0x87) enc = slice(v, 1);
        } else return false;
        pos += hdr + len;
    }
    if (sw < 0 || got.size() != 8 || enc.size() % 8 || got != retailMac(kMac_, isoPad(mac, 8))) return false;
    out = {enc.empty() ? Bytes() : isoUnpad(des3Cbc(kEnc_, enc, false)), (uint16_t)sw};
    return true;
}

// One DES block (the first half of the MAC key), used to walk the MAC chain in both directions.
static Bytes desBlock(const Bytes &k, const Bytes &in, bool enc) {
    Bytes out(8);
    size_t moved = 0;
    if (CCCrypt(enc ? kCCEncrypt : kCCDecrypt, kCCAlgorithmDES, kCCOptionECBMode, k.data(), kCCKeySizeDES, nullptr,
                in.data(), 8, out.data(), 8, &moved) != kCCSuccess)
        throw Error(Err::Crypto, "Errore MAC");
    return out;
}
static Bytes xor8(Bytes a, const uint8_t *b) {
    for (int i = 0; i < 8; i++) a[i] ^= b[i];
    return a;
}

// Finds the single wrong byte a reader may introduce, in one pass. An answer is always
// body | 8E 08 | MAC. Going back from the MAC gives, for each block, the only content that fits:
// the damaged block is the one that differs from it in a single byte. A chance match needs 56
// equal bits, and tryUnwrap() checks the result again.
bool Card::repair(Bytes d, Resp &out) const {
    if (d.size() < 14) return false;
    const size_t n = d.size() - 10;
    d[n] = 0x8E;
    d[n + 1] = 0x08;
    if (tryUnwrap(d, out)) return true;
    auto diff = [](const Bytes &a, const uint8_t *b) { int c = 0; for (int i = 0; i < 8; i++) c += a[i] != b[i]; return c; };

    const Bytes m = isoPad(cat({ssc_, slice(d, 0, n)}), 8);
    const Bytes good = retailMac(kMac_, m);
    if (diff(good, &d[n + 2]) == 1) {                       // the MAC itself was damaged
        std::copy(good.begin(), good.end(), d.begin() + n + 2);
        return tryUnwrap(d, out);
    }
    const size_t blocks = m.size() / 8;
    std::vector<Bytes> before(blocks, Bytes(8, 0));          // chain value entering each block
    for (size_t i = 1; i < blocks; i++) before[i] = desBlock(kMac_, xor8(before[i - 1], &m[8 * (i - 1)]), true);
    Bytes need = des3Cbc(kMac_, slice(d, n + 2, 8), false);  // block ^ chain value that gives this MAC
    for (size_t i = blocks - 1; i >= 1; i--) {               // block 0 is our own counter
        const Bytes fit = xor8(need, before[i].data());
        if (diff(fit, &m[8 * i]) == 1) {
            Bytes fixed = d;
            for (size_t j = 0; j < 8; j++) if (8 * (i - 1) + j < n) fixed[8 * (i - 1) + j] = fit[j];
            if (tryUnwrap(fixed, out)) return true;
        }
        need = desBlock(kMac_, xor8(need, &m[8 * i]), false);
    }
    return false;
}

// Technical detail for a protected response that does not verify: command, status, element
// sizes and which counter value would have matched. Never contains card data or the PIN.
std::string Card::describeFailure(const Bytes &head, const Resp &r, const Bytes &ssc) const {
    char b[64];
    snprintf(b, sizeof b, "[%02X %02X%02X, SW %04X, %zu byte:", head[1], head[2], head[3], r.sw, r.data.size());
    std::string s = b;
    Bytes body, mac; size_t pos = 0; uint32_t tag; size_t hdr, len;
    while (pos < r.data.size() && tlvHeader(r.data, pos, tag, hdr, len)) {
        bool cut = len > r.data.size() - pos - hdr;
        snprintf(b, sizeof b, " %X/%zu%s", tag, len, cut ? "!" : ""); s += b;
        if (tag == 0x99 && !cut && len == 2) { snprintf(b, sizeof b, "=%02X%02X", r.data[pos + hdr], r.data[pos + hdr + 1]); s += b; }
        if (cut) break;
        if (tag == 0x8E) mac = slice(r.data, pos + hdr, len); else append(body, slice(r.data, pos, hdr + len));
        pos += hdr + len;
    }
    for (int d = -8; d <= 8 && !mac.empty(); d++) {
        uint64_t v = 0; for (uint8_t x : ssc) v = v << 8 | x;
        v += (uint64_t)(int64_t)d;
        Bytes c(8); for (int i = 7; i >= 0; i--, v >>= 8) c[(size_t)i] = (uint8_t)v;
        if (retailMac(kMac_, isoPad(cat({c, body}), 8)) == mac) { snprintf(b, sizeof b, ", contatore %+d", d - 1); s += b; }
    }
    return s + "]";
}

Card::Resp Card::secure(const Bytes &head, const Bytes &data, int le) {
    Resp out;
    size_t i = 0;
    do {
        Bytes part = slice(data, i, 0xE7), h = head;
        i += part.size();
        bool last = i == data.size();
        if (!last) h[0] |= 0x10;
        Resp r = raw(wrap(h, part, last ? le : -1));
        for (int guard = 0; (r.sw >> 8) == 0x61 && guard < 64; guard++) {
            uint8_t n = r.sw & 0xff;
            Resp m = raw({(uint8_t)(n ? 0x00 : 0x0C), 0xC0, 0x00, 0x00, n});
            append(r.data, m.data);
            r.sw = m.sw;
        }
        if (r.data.empty()) {   // errors may come back without protection: report them as they are
            if (r.sw == 0x9000) throw Error(Err::Crypto, "Risposta non protetta dalla carta");
            return r;
        }
        const Bytes sscBefore = ssc_;
        bumpSsc();
        if (!tryUnwrap(r.data, out) && !repair(r.data, out)) {
            Error e(Err::Crypto, "Controllo di integrità della risposta fallito " + describeFailure(head, r, sscBefore));
            if (r.sw == 0x9000 || r.sw == 0x6B00 || r.sw == 0x6282) throw e;
            ssc_ = sscBefore;
            return r;
        }
        if (!last && out.sw != 0x9000) return out;
    } while (i < data.size());
    return out;
}

Bytes Card::readFile(uint16_t fid, bool sm) {
    auto send = [&](const Bytes &h, const Bytes &d, int le) { return sm ? secure(h, d, le) : plain(h, d, le); };
    check(send({0x00, 0xA4, 0x02, 0x04}, {(uint8_t)(fid >> 8), (uint8_t)fid}, -1), "Selezione file");
    Bytes out;
    while (out.size() < 0x7f00) {
        Bytes h = {0x00, 0xB0, (uint8_t)(out.size() >> 8), (uint8_t)out.size()};
        Resp r = send(h, {}, 128);
        if ((r.sw >> 8) == 0x6C) r = send(h, {}, r.sw & 0xff);
        if (r.sw != 0x9000 && r.sw != 0x6282 && r.sw != 0x6B00) check(r, "Lettura file");
        if (r.sw != 0x6B00) append(out, r.data);
        if (r.sw != 0x9000 || r.data.empty()) break;
    }
    return out;
}

// --------------------------------------------------------------- open()

void Card::selectIas() {
    if (type_ >= CardType::NXP) check(plain({0x00, 0xA4, 0x00, 0x00}, {}), "Selezione MF");
    else check(plain({0x00, 0xA4, 0x04, 0x0C}, {0xA0,0x00,0x00,0x00,0x30,0x80,0x00,0x00,0x00,0x09,0x81,0x60,0x01}),
               "Selezione IAS");
}
void Card::selectCie() {
    check(plain({0x00, 0xA4, 0x04, 0x0C}, {0xA0, 0x00, 0x00, 0x00, 0x00, 0x39}), "Selezione CIE");
}

void Card::open() {
    wipe(kEnc_); wipe(kMac_); wipe(ssc_);
    selectIas();
    Bytes pan = readFile(0xD003, false);
    static const char *digits = "0123456789ABCDEF";
    id_.clear();
    for (uint8_t b : slice(pan, 5, 6)) { id_ += digits[b >> 4]; id_ += digits[b & 15]; }
    if (id_.size() != 12) throw Error(Err::NotCie, "Numero della CIE non leggibile");

    selectCie();
    auto key = descend(readFile(0x1004, false), 1);
    if (key.size() < 2) throw Error(Err::Crypto, "Chiave della carta non valida");
    dappMod_ = stripZeros(key[0].value);
    dappExp_ = stripZeros(key[1].value);

    check(plain({0x00, 0x22, 0x41, 0xA4}, {0x80, 0x01, 0x02, 0x84, 0x01, 0x83}), "Preparazione chiave cache");
    Resp r = plain({0x00, 0x88, 0x00, 0x00}, Bytes(id_.begin(), id_.end()));
    check(r, "Chiave cache");
    Bytes seed = sha512(r.data);
    wipe(r.data);
    cacheKey_ = slice(seed, 0, 32);
    cacheIv_ = slice(seed, 32, 16);
    wipe(seed);
}

static Bytes aesCbc(const Bytes &key, const Bytes &iv, const Bytes &in, bool enc) {
    Bytes out(in.size());
    size_t moved = 0;
    if (in.empty() || in.size() % 16 ||
        CCCrypt(enc ? kCCEncrypt : kCCDecrypt, kCCAlgorithmAES, 0, key.data(), key.size(), iv.data(), in.data(),
                in.size(), out.data(), out.size(), &moved) != kCCSuccess)
        throw Error(Err::Crypto, "Errore AES");
    return out;
}

// random IV || AES-256-CBC || HMAC-SHA256
Bytes Card::seal(const Bytes &clear) const {
    if (cacheKey_.empty()) throw Error(Err::BadArgument, "Carta non aperta");
    Bytes iv = randomBytes(16), macKey = sha256(cat({cacheKey_, cacheIv_}));
    Bytes out = cat({iv, aesCbc(cacheKey_, iv, isoPad(clear, 16), true)});
    Bytes mac(32);
    CCHmac(kCCHmacAlgSHA256, macKey.data(), macKey.size(), out.data(), out.size(), mac.data());
    append(out, mac);
    return out;
}
Bytes Card::unseal(const Bytes &s) const {
    if (cacheKey_.empty()) throw Error(Err::BadArgument, "Carta non aperta");
    if (s.size() < 64) throw Error(Err::Storage, "Abbinamento danneggiato: ripetilo");
    Bytes body = slice(s, 0, s.size() - 32), macKey = sha256(cat({cacheKey_, cacheIv_})), mac(32);
    CCHmac(kCCHmacAlgSHA256, macKey.data(), macKey.size(), body.data(), body.size(), mac.data());
    if (timingsafe_bcmp(mac.data(), s.data() + body.size(), 32))
        throw Error(Err::Storage, "Abbinamento danneggiato: ripetilo");
    return isoUnpad(aesCbc(cacheKey_, slice(body, 0, 16), slice(body, 16), false));
}

// ------------------------------------------------------- secure channel

void Card::readDhParams() {
    const Bytes h = {0x00, 0xCB, 0x3F, 0xFF};
    if (type_ == CardType::Gemalto) {
        Resp r = plain(h, {0x4D,0x08,0x70,0x06,0xBF,0xA1,0x01,0x02,0xA3,0x80});
        check(r, "Parametri DH");
        auto t = descend(r.data, 3);
        if (t.size() < 3) throw Error(Err::Crypto, "Parametri DH non validi");
        g_ = t[0].value; p_ = t[1].value; q_ = t[2].value;
        return;
    }
    Bytes *dst[] = {&g_, &p_, &q_};
    for (int i = 0; i < 3; i++) {
        Resp r = plain(h, {0x4D,0x0A,0x70,0x08,0xBF,0xA1,0x01,0x04,0xA3,0x02,(uint8_t)(0x97 + i),0x00});
        check(r, "Parametri DH");
        *dst[i] = descend(r.data, 3)[0].value;
    }
}

void Card::readExtAuthKey() {
    Resp r = plain({0x00,0xCB,0x3F,0xFF}, {0x4D,0x09,0x70,0x07,0xBF,0xA0,0x04,0x03,0x7F,0x49,0x80});
    check(r, "Chiave di autenticazione");
    Bytes chr, cha;
    for (auto &t : descend(r.data, 3)) {
        if (t.tag == 0x81) caMod_ = t.value;
        if (t.tag == 0x82) caExp_ = t.value;
        if (t.tag == 0x5F20) chr = t.value;
        if (t.tag == 0x5F4C) cha = t.value;
    }
    if (caMod_.size() < 64 || caExp_.empty() || chr.size() < 5 || cha.size() < 6)
        throw Error(Err::Crypto, "Chiave di autenticazione non valida");
    caCar_ = slice(chr, 4);
    caAid_ = slice(cha, 0, 6);
}

void Card::dhKeyExchange() {
    if (q_.empty() || p_.empty() || g_.empty()) throw Error(Err::Crypto, "Parametri DH non validi");
    Bytes x;
    do x = randomBytes(q_.size()); while (q_[0] < x[0]);
    x.back() |= 1;
    dhPub_ = modExp(g_, x, p_);
    check(plain({0x00,0x22,0x41,0xA6}, cat({tlv(0x80, {0x9B}), tlv(0x83, {0x81}), tlv(0x91, dhPub_)})), "Scambio DH");
    // The card makes a new key at every read (3 s), so two copies never agree. A damaged one is
    // recognised because it falls outside the group of order q.
    const Bytes one = {1};
    const bool group = stripZeros(modExp(g_, q_, p_)) == one;
    for (int left = 2;; left--) {
        Resp r = plain({0x00,0xCB,0x3F,0xFF}, {0x4D,0x04,0xA6,0x02,0x91,0x00}, -1, false);
        check(r, "Scambio DH");
        bool ok = true;
        try { iccPub_ = descend(r.data, 1)[0].value; } catch (Error &) { ok = false; }
        ok = ok && !iccPub_.empty() && (!group || stripZeros(modExp(iccPub_, q_, p_)) == one);
        if (ok) break;
        if (left == 0) throw Error(Err::Crypto, "Scambio di chiavi con la carta non riuscito");
    }
    Bytes secret = modExp(iccPub_, x, p_);
    kEnc_ = slice(sha256(cat({secret, {0,0,0,1}})), 0, 16);
    kMac_ = slice(sha256(cat({secret, {0,0,0,2}})), 0, 16);
    wipe(secret); wipe(x);
    ssc_ = {0,0,0,0,0,0,0,1};
}

void Card::mutualAuth() {
    const Bytes mod = arr(kIfdModulus), pub = arr(kIfdPubExp), priv = arr(kIfdPrivExp), caPriv = extAuthPrivExp();
    const Bytes snIfd = {0x20,0,0,0,0,0,0,0x01};
    const Bytes chr = cat({{0,0,0,0}, snIfd});

    // Terminal certificate, signed with the published CA key (ISO 9796-2 recovery).
    Bytes cv = cat({{0x8A}, caCar_, chr, caAid_, {0x01}, {0x2A,0x81,0x22,0xF4,0x2A,0x02,0x04,0x01}, {0x04}, mod, pub});
    size_t rec = caMod_.size() - 34;
    Bytes toSign = cat({{0x6A}, slice(cv, 0, rec), sha256(cv), {0xBC}});
    Bytes sig = modExp(toSign, caPriv, caMod_);
    if (modExp(sig, caExp_, caMod_) != toSign)
        throw Error(Err::Crypto, "Questa CIE usa una chiave di autenticazione non supportata");
    Bytes cert = tlv(0x7F21, cat({tlv(0x5F37, sig), tlv(0x5F38, slice(cv, rec)), tlv(0x42, caCar_)}));

    check(secure({0x00,0x22,0x81,0xB6}, {0x80,0x01,0x41,0x83,0x01,0x84}, 0), "Autenticazione terminale (1)");
    check(secure({0x00,0x2A,0x00,0xAE}, cert), "Autenticazione terminale (2)");
    check(secure({0x00,0x22,0x81,0xA4}, tlv(0x83, chr)), "Autenticazione terminale (3)");
    Resp ch = secure({0x00,0x84,0x00,0x00}, {}, 8);
    check(ch, "Autenticazione terminale (4)");

    Bytes prnd = randomBytes(mod.size() - 34);
    Bytes h = sha256(cat({prnd, dhPub_, snIfd, ch.data, iccPub_, g_, p_, q_}));
    Bytes resp = modExp(cat({{0x6A}, prnd, h, {0xBC}}), priv, mod);
    check(secure({0x00,0x82,0x00,0x00}, cat({snIfd, resp})), "Autenticazione terminale (5)");

    // A proof that does not verify is asked again on this channel: rebuilding it takes seconds.
    for (int left = 2; !chipAuth(tail(ch.data, 4), left == 0); left--) {}
}

// Returns false if the chip's proof does not verify and another try is allowed.
#ifdef CIE_DIAG
int gDiagRejectProofs = 0;
#endif
bool Card::chipAuth(const Bytes &challengeTail, bool last) {
    check(secure({0x00,0x22,0x41,0xA4}, {0x84,0x01,0x82,0x80,0x01,0x9B}), "Autenticazione carta (1)");
    Bytes rnd = randomBytes(8);
    Resp ia = secure({0x00,0x88,0x00,0x00}, rnd);
    check(ia, "Autenticazione carta (2)");
    if (ia.data.size() <= 8) throw Error(Err::Crypto, "Autenticazione del chip fallita");
    Bytes snIcc = slice(ia.data, 0, 8);
    Bytes m = modExp(slice(ia.data, 8), dappExp_, dappMod_);
    bool ok = m.size() >= 42 && m[0] == 0x6A && m.back() == 0xBC;
    if (ok) {
        Bytes prnd = slice(m, 1, m.size() - 34), h = slice(m, m.size() - 33, 32);
        ok = sha256(cat({prnd, iccPub_, snIcc, rnd, dhPub_, g_, p_, q_})) == h;
    }
#ifdef CIE_DIAG
    if (gDiagRejectProofs > 0) { gDiagRejectProofs--; ok = false; }   // exercises the retry on a real card
#endif
    ssc_ = cat({challengeTail, tail(rnd, 4)});   // the card switches counter whatever we think of the proof
    if (!ok && last) throw Error(Err::Crypto, "Autenticazione del chip fallita");
    return ok;
}

void Card::startSecureChannel() {
    if (dappMod_.empty()) throw Error(Err::BadArgument, "Carta non aperta");
    selectIas();
    selectCie();
    readDhParams();
    readExtAuthKey();
    dhKeyExchange();
    mutualAuth();
}

// ------------------------------------------------------- authenticated ops

static Bytes digits8(const std::string &s, const char *what) {
    if (!isDigits(s, 8)) throw Error(Err::BadArgument, std::string(what) + " deve essere di 8 cifre");
    return Bytes(s.begin(), s.end());
}
void Card::verifyPin(const std::string &pin) {
    Bytes b = digits8(pin, "Il PIN");
    Resp r = secure({0x00,0x20,0x00,0x81}, b);
    wipe(b);
    checkPin(r, "PIN");
}
void Card::verifyPuk(const std::string &puk) {
    Bytes b = digits8(puk, "Il PUK");
    Resp r = secure({0x00,0x20,0x00,0x82}, b);
    wipe(b);
    checkPin(r, "PUK");
}
void Card::changePin(const std::string &o, const std::string &n) {
    Bytes b = cat({digits8(o, "Il PIN"), digits8(n, "Il nuovo PIN")});
    Resp r = secure({0x00,0x24,0x00,0x81}, b);
    wipe(b);
    checkPin(r, "PIN");
}
void Card::setPinAfterPuk(const std::string &n) {
    Bytes b = digits8(n, "Il nuovo PIN");
    Resp r = secure({0x00,0x2C,0x02,0x81}, b);
    wipe(b);
    check(r, "Impostazione nuovo PIN");
}

Bytes Card::readCertificate() {
    Bytes f = readFile(0x1003, true);
    uint32_t tag; size_t hdr, len;
    if (!tlvHeader(f, 0, tag, hdr, len) || tag != 0x30 || len > f.size() - hdr)
        throw Error(Err::Crypto, "Certificato non leggibile");
    return slice(f, 0, hdr + len);
}

Bytes Card::sign(const Bytes &digestInfo, const Bytes &modulus, const Bytes &exponent) {
    if (digestInfo.empty() || digestInfo.size() > 245) throw Error(Err::BadArgument, "Dati da firmare non validi");
    for (int left = 3;; left--) {
        check(secure({0x00,0x22,0x41,0xA4}, {0x80,0x01,0x02,0x84,0x01,0x81}), "Preparazione firma");
        Resp r = secure({0x00,0x88,0x00,0x00}, digestInfo);
        check(r, "Firma");
        if (modulus.empty()) return r.data;
        // Never hand out a signature that does not match the certificate.
        Bytes want = {0x00, 0x01};
        if (r.data.size() == modulus.size() && digestInfo.size() + 11 <= modulus.size()) {
            want.resize(modulus.size() - digestInfo.size() - 1, 0xFF);
            want.push_back(0);
            append(want, digestInfo);
            if (modExp(r.data, exponent, modulus) == want) return r.data;
        }
        if (left == 0) throw Error(Err::Crypto, "La firma della carta non corrisponde al certificato");
    }
}

} // namespace cie
