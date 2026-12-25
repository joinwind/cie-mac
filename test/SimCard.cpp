#include "SimCard.h"
#include <openssl/bn.h>
#include <openssl/des.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/core_names.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
namespace sim {
static Bytes operator+(Bytes a, const Bytes &b) { a.insert(a.end(), b.begin(), b.end()); return a; }
static Bytes sub(const Bytes &b, size_t i, size_t n = SIZE_MAX) {
    if (i > b.size()) throw std::runtime_error("sim: short");
    return Bytes(b.begin() + i, b.begin() + i + std::min(n, b.size() - i));
}
static Bytes sha(const Bytes &d) { Bytes r(32); SHA256(d.data(), d.size(), r.data()); return r; }
static Bytes mexp(const Bytes &b, const Bytes &e, const Bytes &m) {
    BN_CTX *c = BN_CTX_new(); BIGNUM *B = BN_bin2bn(b.data(), (int)b.size(), 0), *E = BN_bin2bn(e.data(), (int)e.size(), 0),
        *M = BN_bin2bn(m.data(), (int)m.size(), 0), *R = BN_new();
    BN_mod_exp(R, B, E, M, c); Bytes r(BN_num_bytes(M)); BN_bn2binpad(R, r.data(), (int)r.size());
    BN_free(B); BN_free(E); BN_free(M); BN_free(R); BN_CTX_free(c); return r;
}
static Bytes T(unsigned tag, const Bytes &v) {
    Bytes r; if (tag > 0xffff) r.push_back(tag >> 16); if (tag > 0xff) r.push_back(tag >> 8); r.push_back(tag);
    if (v.size() > 255) { r.push_back(0x82); r.push_back(v.size() >> 8); } else if (v.size() > 127) r.push_back(0x81);
    r.push_back(v.size()); return r + v;
}
static Bytes find(const Bytes &d, unsigned want) {
    size_t i = 0;
    while (i < d.size()) {
        unsigned t = d[i++]; if ((t & 31) == 31) t = t << 8 | d.at(i++);
        size_t l = d.at(i++); if (l == 0x81) l = d.at(i++); else if (l == 0x82) { l = d.at(i) << 8 | d.at(i + 1); i += 2; }
        if (t == want) return sub(d, i, l);
        i += l;
    }
    return {};
}
static Bytes pad(Bytes d) { d.push_back(0x80); while (d.size() % 8) d.push_back(0); return d; }
static Bytes unpad(Bytes d) { while (d.size() && !d.back()) d.pop_back(); if (d.empty() || d.back() != 0x80) throw std::runtime_error("sim: pad"); d.pop_back(); return d; }
static Bytes tdes(const Bytes &k, const Bytes &d, int enc) {
    DES_key_schedule a, b; DES_cblock ka, kb, iv = {0}; memcpy(ka, &k[0], 8); memcpy(kb, &k[8], 8);
    DES_set_key_unchecked(&ka, &a); DES_set_key_unchecked(&kb, &b); Bytes r(d.size());
    DES_ede3_cbc_encrypt(d.data(), r.data(), (long)d.size(), &a, &b, &a, &iv, enc); return r;
}
static Bytes mac(const Bytes &k, const Bytes &d) { // ISO 9797-1 alg 3, block by block
    DES_key_schedule a, b; DES_cblock ka, kb, x = {0}; memcpy(ka, &k[0], 8); memcpy(kb, &k[8], 8);
    DES_set_key_unchecked(&ka, &a); DES_set_key_unchecked(&kb, &b);
    for (size_t i = 0; i < d.size(); i += 8) { for (int j = 0; j < 8; j++) x[j] ^= d[i + j]; DES_ecb_encrypt(&x, &x, &a, DES_ENCRYPT); }
    DES_ecb_encrypt(&x, &x, &b, DES_DECRYPT); DES_ecb_encrypt(&x, &x, &a, DES_ENCRYPT); return Bytes(x, x + 8);
}
static void inc(Bytes &s) { for (int i = (int)s.size() - 1; i >= 0; i--) if (++s[i]) break; }
static EVP_PKEY *gen(Bytes &n, Bytes &e, Bytes &d) {
    EVP_PKEY *k = EVP_RSA_gen(2048);
    auto get = [&](const char *name) { BIGNUM *b = nullptr; EVP_PKEY_get_bn_param(k, name, &b); Bytes r(BN_num_bytes(b)); BN_bn2bin(b, r.data()); BN_free(b); return r; };
    n = get(OSSL_PKEY_PARAM_RSA_N); e = get(OSSL_PKEY_PARAM_RSA_E); d = get(OSSL_PKEY_PARAM_RSA_D); return k;
}
SimCard::SimCard(Options o) : o_(o) {
    EVP_PKEY_free(gen(caN_, caE_, caD_)); EVP_PKEY_free(gen(dappN_, dappE_, dappD_)); Bytes t; EVP_PKEY_free(gen(srvN_, t, srvD_));
    EVP_PKEY *k = gen(certModulus, keyE_, keyD_);
    X509 *x = X509_new(); X509_set_version(x, 2); ASN1_INTEGER_set(X509_get_serialNumber(x), 4242);
    X509_gmtime_adj(X509_getm_notBefore(x), 0); X509_gmtime_adj(X509_getm_notAfter(x), 86400 * 365);
    X509_set_pubkey(x, k); X509_NAME *nm = X509_get_subject_name(x);
    auto add = [&](const char *f, const char *v) { X509_NAME_add_entry_by_txt(nm, f, MBSTRING_UTF8, (const unsigned char *)v, -1, -1, 0); };
    add("C", "IT"); add("SN", "ROSSI"); add("GN", "MARIO"); add("CN", "RSSMRA80A01H501U/7000000000000001.prova");
    X509_set_issuer_name(x, nm); X509_sign(x, k, EVP_sha256());
    int l = i2d_X509(x, nullptr); cert.resize(l); unsigned char *pp = cert.data(); i2d_X509(x, &pp); X509_free(x); EVP_PKEY_free(k);
    BIGNUM *P = BN_get_rfc3526_prime_2048(nullptr); p_.resize(256); BN_bn2bin(P, p_.data()); BN_free(P);
    g_ = {2}; q_ = Bytes(32, 0xff); RAND_bytes(&q_[1], 31); y_.resize(32); RAND_bytes(y_.data(), 32); y_[0] = 0x11;
    iccPub_ = mexp(g_, y_, p_); chr_ = {0,0,0,0,'I','T','C','A','0','0','0','1'};
}
Bytes SimCard::atr() const {
    if (o_.gemalto) return {0x3B,0x8F,0x80,0x01,0x80,0x31,0x80,0x65,0xB0,0x85,0x04,0x00,0x11,0x12,0x0F,0xFF,0x82,0x90,0x00,0x8A};
    return {0x3B,0x8F,0x80,0x01,0x80,0x31,0x80,0x65,0x49,0x54,0x4A,0x34,0x4C,0x12,0x0F,0xFF,0x82,0x90,0x00,0x85};
}
void SimCard::reset() { sm_ = authTerm_ = authChip_ = pinOk_ = pukOk_ = false; df_ = 0; cur_ = 0; kEnc_.clear(); chain_.clear(); out_.clear(); }
Bytes SimCard::files(uint16_t f, bool &ok) {
    ok = true;
    auto z = [](Bytes b) { return b; };
    if (df_ == 1 && f == 0xD003) return {0x5A,0x0A,0x80,0x38,0x01,0x12,0x34,0x56,0x78,0x90,0x12,0x00};
    if (df_ == 2 && f == 0x1001) { std::string s = "123456789012"; return Bytes(s.begin(), s.end()); }
    if (df_ == 2 && f == 0x1004) return z(T(0x30, T(2, Bytes{0} + dappN_) + T(2, dappE_)) + Bytes(20, 0));
    if (df_ == 2 && f == 0x1003 && sm_ && pinOk_) return cert + Bytes(300, 0);
    ok = false; return {};
}
bool SimCard::verifySignature(const Bytes &s, const Bytes &di) const {
    Bytes m = mexp(s, keyE_, certModulus), want = Bytes{0, 1} + Bytes(256 - 3 - di.size(), 0xff) + Bytes{0} + di; return m == want;
}
Bytes SimCard::process(uint8_t ins, uint8_t p1, uint8_t p2, const Bytes &d, int le, uint16_t &sw, bool sm) {
    sw = 0x9000; uint16_t p = p1 << 8 | p2;
    auto bad = [&](uint16_t s) { sw = s; return Bytes(); };
    if (!sm && ins == 0xA4 && p == 0x0000) { if (o_.gemalto) return bad(0x6A82); reset(); df_ = 1; return {}; }
    if (!sm && ins == 0xA4 && p == 0x040C) {
        if (d == Bytes{0xA0,0,0,0,0x30,0x80,0,0,0,0x09,0x81,0x60,0x01}) { if (!o_.gemalto) return bad(0x6A82); reset(); df_ = 1; return {}; }
        if (d == Bytes{0xA0,0,0,0,0,0x39}) { reset(); df_ = 2; return {}; }
        return bad(0x6A82);
    }
    if (ins == 0xA4 && p == 0x0204) { bool ok; uint16_t f = d.at(0) << 8 | d.at(1); files(f, ok); if (!ok) return bad(f == 0x1003 ? 0x6982 : 0x6A82); cur_ = f; return {}; }
    if (ins == 0xB0) { bool ok; Bytes f = files(cur_, ok); if (!ok) return bad(0x6986);
        if (p >= f.size()) return bad(0x6B00); size_t left = f.size() - p, n = le ? le : 256;
        if (n > left) { if (o_.shortLeError) return bad(0x6C00 | (uint16_t)left); sw = 0x6282; n = left; } return sub(f, p, n); }
    if (ins == 0x22 && p == 0x41A4) { Bytes k = find(d, 0x84); if (k.size() != 1) return bad(0x6A80); seKey_ = k[0]; return {}; }
    if (ins == 0x88 && seKey_ == 0x83) { Bytes m = Bytes{0,1} + Bytes(253 - d.size(), 0xff) + Bytes{0} + d; return faulty(mexp(m, srvD_, srvN_)); }
    if (ins == 0xCB) {
        Bytes c = sub(d, 2);
        if (c == Bytes{0xA6,0x02,0x91,0x00}) { if (!sm_) return bad(0x6985); return T(0xA6, T(0x91, iccPub_)); }
        if (d == Bytes{0x4D,0x09,0x70,0x07,0xBF,0xA0,0x04,0x03,0x7F,0x49,0x80})
            return T(0x70, T(0xBFA004, T(0x7F49, T(0x81, caN_) + T(0x82, caE_) + T(0x5F20, chr_) + T(0x5F4C, {0xA0,0,0,0,0,0x39,0x00}))));
        if (o_.gemalto && d == Bytes{0x4D,0x08,0x70,0x06,0xBF,0xA1,0x01,0x02,0xA3,0x80}) return T(0x70, T(0xBFA101, T(0xA3, T(0x97, g_) + T(0x98, p_) + T(0x99, q_))));
        if (!o_.gemalto && d.size() == 12 && sub(d, 0, 10) == Bytes{0x4D,0x0A,0x70,0x08,0xBF,0xA1,0x01,0x04,0xA3,0x02})
            return T(0x70, T(0xBFA101, T(0xA3, T(d[10], d[10] == 0x97 ? g_ : d[10] == 0x98 ? p_ : q_))));
        return bad(0x6A88);
    }
    if (!sm && ins == 0x22 && p == 0x41A6) {
        if (find(d, 0x80) != Bytes{0x9B} || find(d, 0x83) != Bytes{0x81}) return bad(0x6A80);
        ifdPub_ = find(d, 0x91); if (ifdPub_.size() != 256) return bad(0x6A80); Bytes s = mexp(ifdPub_, y_, p_);
        kEnc_ = sub(sha(s + Bytes{0,0,0,1}), 0, 16); kMac_ = sub(sha(s + Bytes{0,0,0,2}), 0, 16); ssc_ = {0,0,0,0,0,0,0,1}; sm_ = true; return {};
    }
    if (!sm) return bad(0x6982);
    // ---- everything below requires secure messaging
    if (ins == 0x22 && p == 0x81B6) return d == Bytes{0x80,0x01,0x41,0x83,0x01,0x84} ? Bytes() : bad(0x6A80);
    if (ins == 0x2A && p == 0x00AE) {
        Bytes c = find(d, 0x7F21), m = mexp(find(c, 0x5F37), caE_, caN_), rem = find(c, 0x5F38);
        if (m[0] != 0x6A || m.back() != 0xBC || find(c, 0x42) != sub(chr_, 4)) return bad(0x6300);
        Bytes body = sub(m, 1, m.size() - 34) + rem; if (sha(body) != sub(m, m.size() - 33, 32)) return bad(0x6300);
        size_t i = 1 + 8 + 12 + 7 + 9; if (body[0] != 0x8A || body.size() != i + 260) return bad(0x6A80);
        ifdMod_ = sub(body, i, 256); ifdExp_ = sub(body, i + 256); return {};
    }
    if (ins == 0x22 && p == 0x81A4) return find(d, 0x83) == Bytes{0,0,0,0,0x20,0,0,0,0,0,0,1} ? Bytes() : bad(0x6A88);
    if (ins == 0x84) { if (le != 8) return bad(0x6700); challenge_.resize(8); RAND_bytes(challenge_.data(), 8); return challenge_; }
    if (ins == 0x82) {
        if (d.size() != 264) return bad(0x6700); Bytes sn = sub(d, 0, 8), m = mexp(sub(d, 8), ifdExp_, ifdMod_);
        Bytes prnd = sub(m, 1, m.size() - 34); if (m[0] != 0x6A || m.back() != 0xBC || sha(prnd + ifdPub_ + sn + challenge_ + iccPub_ + g_ + p_ + q_) != sub(m, m.size() - 33, 32)) return bad(0x6300);
        authTerm_ = true; return {};
    }
    if (!authTerm_) return bad(0x6982);
    if (ins == 0x88 && seKey_ == 0x82) {
        Bytes sn = {9,8,7,6,5,4,3,2}, prnd(222); RAND_bytes(prnd.data(), 222);
        Bytes m = Bytes{0x6A} + prnd + sha(prnd + iccPub_ + sn + d + ifdPub_ + g_ + p_ + q_) + Bytes{0xBC};
        pendingSsc_ = sub(challenge_, 4) + sub(d, 4); authChip_ = true; return sn + faulty(mexp(m, dappD_, dappN_));
    }
    if (!authChip_) return bad(0x6982);
    if (ins == 0x20) {
        verifyCount++; bool isPuk = p2 == 0x82; int &t = isPuk ? pukTries : pinTries; if (t == 0) return bad(0x6983);
        if (std::string(d.begin(), d.end()) != (isPuk ? puk : pin)) { t--; return bad(0x63C0 | t); }
        t = isPuk ? 10 : 3; (isPuk ? pukOk_ : pinOk_) = true; return {};
    }
    if (ins == 0x24 && p == 0x0081) { if (std::string(d.begin(), d.begin() + 8) != pin) { pinTries--; return bad(0x63C0 | pinTries); } pin.assign(d.begin() + 8, d.end()); return {}; }
    if (ins == 0x2C && p == 0x0281) { if (!pukOk_) return bad(0x6982); pin.assign(d.begin(), d.end()); pinTries = 3; return {}; }
    if (ins == 0x88 && seKey_ == 0x81) { if (!pinOk_) return bad(0x6982); return faulty(mexp(Bytes{0,1} + Bytes(253 - d.size(), 0xff) + Bytes{0} + d, keyD_, certModulus)); }
    return bad(0x6D00);
}
Bytes SimCard::deliver(Bytes r) {
    if (r.size() <= 258 && !(o_.getResponse && r.size() > 2)) return r;
    out_ = r; size_t n = r.size() - 2; return {0x61, (uint8_t)(n > 255 ? 0 : n)};
}
Bytes SimCard::transmit(const Bytes &a) {
    try {
        if (a.size() < 4) return {0x67, 0};
        uint8_t cla = a[0], ins = a[1];
        if (ins == 0xC0) {
            if (out_.empty()) return {0x69, 0x85}; size_t n = std::min<size_t>(a.at(4) ? a[4] : 256, out_.size() - 2); Bytes r = sub(out_, 0, n); out_ = sub(out_, n);
            size_t left = out_.size() - 2; if (left) return r + Bytes{0x61, (uint8_t)(left > 255 ? 0 : left)}; r = r + out_; out_.clear(); return r;
        }
        Bytes d; int le = -1;
        if (a.size() == 5) le = a[4]; else if (a.size() > 5) { d = sub(a, 5, a[4]); if (a.size() == 6u + a[4]) le = a.back(); else if (a.size() != 5u + a[4]) return {0x67, 0}; }
        bool chain = cla & 0x10; uint16_t sw; Bytes r;
        if ((cla & 0x0C) != 0x0C) {
            if (chain) { chain_ = chain_ + d; return {0x90, 0}; }
            d = chain_ + d; chain_.clear(); r = process(ins, a[2], a[3], d, le, sw, false); return deliver(r + Bytes{(uint8_t)(sw >> 8), (uint8_t)sw});
        }
        if (!sm_) return {0x68, 0x82};
        inc(ssc_); Bytes m = pad(ssc_ + sub(a, 0, 4)), e87 = find(d, 0x87), e85 = find(d, 0x85), l = find(d, 0x97), got = find(d, 0x8E);
        if (mac(kMac_, pad(m + sub(d, 0, d.size() - 10))) != got) { fprintf(stderr, "sim: bad command MAC ins %02x\n", ins); reset(); return {0x69, 0x88}; }
        Bytes clear; if (e87.size()) { if (e87[0] != 1 || (ins & 1)) return {0x69, 0x88}; clear = unpad(tdes(kEnc_, sub(e87, 1), 0)); } if (e85.size()) { if (!(ins & 1)) return {0x69, 0x88}; clear = unpad(tdes(kEnc_, e85, 0)); }
        sw = 0x9000; if (chain) chain_ = chain_ + clear; else { clear = chain_ + clear; chain_.clear(); r = process(ins, a[2], a[3], clear, l.size() ? l[0] : -1, sw, true); }
        if (sw != 0x9000 && sw != 0x6282 && sw != 0x6B00) return {(uint8_t)(sw >> 8), (uint8_t)sw};
        inc(ssc_); Bytes body; if (r.size()) { Bytes enc = tdes(kEnc_, pad(r), 1); body = (ins & 1) ? T(0x85, enc) : T(0x87, Bytes{1} + enc); }
        body = body + Bytes{0x99, 2, (uint8_t)(sw >> 8), (uint8_t)sw}; body = body + T(0x8E, mac(kMac_, pad(ssc_ + body)));
        if (pendingSsc_.size()) { ssc_ = pendingSsc_; pendingSsc_.clear(); }
        return deliver(body + Bytes{(uint8_t)(sw >> 8), (uint8_t)sw});
    } catch (std::exception &e) { fprintf(stderr, "sim: %s\n", e.what()); return {0x6F, 0}; }
}
}
