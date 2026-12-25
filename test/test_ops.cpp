// App operations and PKCS#11 module over a fake PC/SC layer.
#include "../core/Ops.h"
#include "../core/Pcsc.h"
#include "fake_pcsc.h"
#define CK_IMPORT_SPEC
#define CK_EXPORT_SPEC
#define CK_CALL_SPEC
#define CK_DECLARE_FUNCTION(rt, name) rt name
#define CK_DECLARE_FUNCTION_POINTER(rt, name) rt(*name)
#define CK_CALLBACK_FUNCTION(rt, name) rt(*name)
#ifndef NULL_PTR
#define NULL_PTR 0
#endif
#include "../pkcs11/pkcs11.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>
namespace cie { Bytes gTestCaPrivExp; }
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
using namespace cie;
template <class F> static Error err(F f) { try { f(); } catch (Error &e) { return e; } printf("FAIL: no error\n"); exit(1); }
template <class F> static auto on(F f) { Connection c(findCie()); return f(c.transport(), c.atr()); }
int main(int argc, char **argv) {   // optional argument: only that variant (0-7)
    const int only = argc > 1 ? atoi(argv[1]) : -1;
    char dir[] = "/tmp/cietestXXXXXX"; CHECK(mkdtemp(dir)); setStoreDirForTests(std::string(dir) + "/a/Carte");
    for (int v = 0; v < 8; v++) {
        if (only >= 0 && v != only) continue;
        gFakeCard = nullptr; CHECK(err([] { findCie(); }).code == Err::NotCie);
        gFakeNoReaders = true; CHECK(listReaders().empty()); gFakeNoReaders = false;
        sim::SimCard s({(v & 1) == 0, (v & 2) != 0, (v & 4) != 0}); gTestCaPrivExp = s.caPrivExp(); gFakeCard = &s;
        CHECK(listReaders().size() == 2 && findCie().name == "GHI NC001"); CHECK(gFakeTransmits == 0 || (v && only < 0));
        const std::string id = "123456789012";
        // PKCS#11 with an unpaired card
        CK_FUNCTION_LIST_PTR f; CHECK(!C_GetFunctionList(&f)); CHECK(f->C_GetSlotList(0, nullptr, nullptr) == CKR_CRYPTOKI_NOT_INITIALIZED);
        CHECK(!f->C_Initialize(nullptr)); CK_ULONG n = 0; CHECK(!f->C_GetSlotList(CK_FALSE, nullptr, &n) && n == 1); CHECK(!f->C_GetSlotList(CK_TRUE, nullptr, &n) && n == 0);
        CHECK(!f->C_Finalize(nullptr));
        // pairing
        int vc = s.verifyCount;
        CHECK(err([] { on([](auto t, auto &a) { return pairCard(t, a, "1234"); }); }).code == Err::BadArgument); CHECK(s.verifyCount == vc);
        auto e = err([] { on([](auto t, auto &a) { return pairCard(t, a, "00000000"); }); }); CHECK(e.code == Err::WrongPin && e.attemptsLeft == 2 && s.verifyCount == vc + 1); CHECK(!isPaired(id));
        gFakeBusy = 2; auto p = on([](auto t, auto &a) { return pairCard(t, a, "12345678"); });
        CHECK(p.id == id && p.cert == s.cert && isPaired(id) && pairedCards().size() == 1 && !p.name.empty() && pairedCards()[0].name == p.name);
        struct stat st; CHECK(!stat((storeDir() + "/" + id).c_str(), &st) && (st.st_mode & 0777) == 0600);
        CHECK(err([] { on([](auto t, auto &a) { return pairCard(t, a, "12345678"); }); }).code == Err::AlreadyPaired);
        // the clear file must not contain the PIN or the certificate
        { FILE *fp = fopen((storeDir() + "/" + id).c_str(), "rb"); std::string raw(1 << 16, 0); raw.resize(fread(raw.data(), 1, raw.size(), fp)); fclose(fp);
          CHECK(raw.find("1234") == std::string::npos && raw.find(std::string(s.cert.begin() + 100, s.cert.begin() + 130)) == std::string::npos); }
        Bytes di = randomBytes(51);
        // Wrong RSA results with status 9000, at every phase: never a wrong signature, never a second VERIFY
        for (int every : {4, 5, 7, 11}) for (int phase = 0; phase < every; phase++) {
            s.reset(); s.faultEvery = every; s.rsaCount = phase; forget(id); auto t = [&](const Bytes &a) { return s.transmit(a); };
            CHECK(pairCard(t, s.atr(), "12345678").cert == s.cert); s.reset(); int before = s.verifyCount;
            LiveCard l(t, s.atr(), id); l.verify("5678"); for (int i = 0; i < 4; i++) { Bytes g = l.sign(di); CHECK(s.verifySignature(g, di)); }
            CHECK(s.verifyCount == before + 1);
        }
        s.faultEvery = 0; s.reset();
        // The real reader: one wrong byte in 3% (and 8%) of all answers, both plain and protected
        for (int pct : {3, 8}) { int done = 0, total = 0, badBytes = 0;
            for (int i = 0; i < 25; i++) { s.reset(); int before = s.verifyCount; total++;
                auto t = [&](const Bytes &a) { Bytes r = s.transmit(a), q = randomBytes(3); if (r.size() > 2 && q[0] % 100 < pct) { r[(q[1] * 256u + q[2]) % (r.size() - 2)] ^= (uint8_t)(1 + q[1] % 255); badBytes++; } return r; };
                try { LiveCard l(t, s.atr(), id); l.verify("5678"); for (int j = 0; j < 3; j++) CHECK(s.verifySignature(l.sign(di), di)); done++; } catch (Error &x) { printf("   %d%%: %s\n", pct, x.what()); }
                CHECK(s.verifyCount - before <= 2 && s.pinTries == 3); }
            printf("   disturbo %d%%: %d byte errati, riusciti %d/%d\n", pct, badBytes, done, total); CHECK(pct > 3 ? done >= 20 : done >= 24); }
        s.reset();
        // Every single byte of the longest protected answer (the signature), one at a time
        { size_t at = 0, len = 1; int hits = 0; bool sm = false; uint8_t ins = 0; size_t off = 0; bool arm = false;
          auto t = [&](const Bytes &a) { Bytes r = s.transmit(a);
              if (a[1] != 0xC0) { ins = a[1]; sm = (a[0] & 0x0C) == 0x0C; off = 0; }
              if (arm && sm && ins == 0x88) { size_t n = r.size() - 2; if (at >= off && at < off + n) { r[at - off] ^= (uint8_t)(1 + at * 7 % 255); hits++; } off += n; len = std::max(len, off); }
              return r; };
          LiveCard l(t, s.atr(), id); l.verify("5678"); arm = true; int before = s.verifyCount;
          for (; at < len; at++) CHECK(s.verifySignature(l.sign(di), di));
          CHECK(len > 256 && hits == (int)len && s.verifyCount == before); }
        // One garbled protected answer at every possible point, for signing and pairing
        for (int op = 0; op < 2; op++) for (int k = 0, hit = 1, ok = 0; ; k++) {
            if (op) forget(id);
            s.reset(); int seen = 0; hit = 0; bool atVerify = false; int before = s.verifyCount; uint8_t ins = 0; bool sm = false;
            auto noisy = [&](const Bytes &a) { Bytes r = s.transmit(a);
                if (a[1] != 0xC0) { ins = a[1]; sm = (a[0] & 0x0C) == 0x0C; }   // GET RESPONSE belongs to the command before it
                if (sm && r.size() > 12 && seen++ == k) { hit = 1; atVerify = ins == 0x20; r[r.size() - 4] ^= 0x40; } return r; };
            bool done = false;
            try { if (op) done = pairCard(noisy, s.atr(), "12345678").cert == s.cert; else done = s.verifySignature(signDigestInfo(noisy, s.atr(), id, "5678", di), di); }
            catch (Error &x) { if (!atVerify) printf("op %d k %d err %d %s\n", op, k, (int)x.code, x.what()); CHECK(atVerify && x.code == Err::Comm); }
            int sent = s.verifyCount - before; CHECK(s.pinTries == 3); CHECK(done || atVerify); CHECK(done && sent == 1); ok += done;
            if (!hit) { CHECK(done && sent == 1 && ok > 5); break; }
        }
        s.reset();
        for (const char *pin : {"5678", "12345678"}) { Bytes sig = on([&](auto t, auto &a) { return signDigestInfo(t, a, id, pin, di); }); CHECK(s.verifySignature(sig, di)); }
        vc = s.verifyCount; CHECK(err([&] { on([&](auto t, auto &a) { return signDigestInfo(t, a, "999999999999", "5678", di); }); }).code == Err::NotCie); CHECK(s.verifyCount == vc);
        CHECK(err([&] { on([&](auto t, auto &a) { return signDigestInfo(t, a, id, "56a8", di); }); }).code == Err::BadArgument); CHECK(s.verifyCount == vc);
        for (int k = 0; k < 40; k += 3) { gFakeFailAt = k; try { on([&](auto t, auto &a) { return signDigestInfo(t, a, id, "5678", di); }); } catch (Error &x) { CHECK(x.code == Err::Comm); } gFakeFailAt = -1; CHECK(gFakeOpen == 0); }
        // PKCS#11
        CHECK(!f->C_Initialize(nullptr)); CK_SLOT_ID slot; n = 1; CHECK(!f->C_GetSlotList(CK_TRUE, &slot, &n) && n == 1);
        CK_TOKEN_INFO ti; CHECK(!f->C_GetTokenInfo(slot, &ti) && (ti.flags & CKF_LOGIN_REQUIRED));
        int tr = gFakeTransmits; CK_SLOT_INFO si; for (int i = 0; i < 20; i++) CHECK(!f->C_GetSlotInfo(slot, &si) && (si.flags & CKF_TOKEN_PRESENT)); CHECK(tr == gFakeTransmits); // polling is silent
        CK_SESSION_HANDLE h; CHECK(!f->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &h));
        CK_OBJECT_CLASS cls = CKO_CERTIFICATE; CK_ATTRIBUTE q = {CKA_CLASS, &cls, sizeof cls}; CK_OBJECT_HANDLE o[4]; CK_ULONG got;
        auto find = [&](CK_OBJECT_CLASS c) { cls = c; CHECK(!f->C_FindObjectsInit(h, &q, 1)); CHECK(!f->C_FindObjects(h, o, 4, &got)); CHECK(!f->C_FindObjectsFinal(h)); return got; };
        CHECK(find(CKO_CERTIFICATE) == 1); CK_ATTRIBUTE val = {CKA_VALUE, nullptr, 0}; CHECK(!f->C_GetAttributeValue(h, o[0], &val, 1)); Bytes cert(val.ulValueLen); val.pValue = cert.data(); CHECK(!f->C_GetAttributeValue(h, o[0], &val, 1) && cert == s.cert);
        CHECK(find(CKO_PRIVATE_KEY) == 0);
        vc = s.verifyCount; CHECK(f->C_Login(h, CKU_USER, (CK_UTF8CHAR_PTR) "0000", 4) == CKR_PIN_INCORRECT); CHECK(s.verifyCount == vc + 1);
        CHECK(f->C_Login(h, CKU_USER, (CK_UTF8CHAR_PTR) "567", 3) == CKR_PIN_LEN_RANGE); CHECK(s.verifyCount == vc + 1);
        CHECK(!f->C_Login(h, CKU_USER, (CK_UTF8CHAR_PTR) "5678", 4)); CHECK(find(CKO_PRIVATE_KEY) == 1); CK_OBJECT_HANDLE key = o[0];
        CK_MECHANISM m = {CKM_RSA_PKCS, nullptr, 0}; CK_BYTE sig[256]; n = 0; CHECK(!f->C_SignInit(h, &m, key)); CHECK(!f->C_Sign(h, di.data(), di.size(), nullptr, &n) && n == 256); CHECK(!f->C_Sign(h, di.data(), di.size(), sig, &n)); CHECK(s.verifySignature(Bytes(sig, sig + n), di));
        m.mechanism = CKM_SHA256_RSA_PKCS; Bytes msg = randomBytes(1000); CHECK(!f->C_SignInit(h, &m, key)); CHECK(!f->C_SignUpdate(h, msg.data(), 400)); CHECK(!f->C_SignUpdate(h, msg.data() + 400, 600)); CHECK(!f->C_SignFinal(h, sig, &n));
        Bytes d2 = {0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20}, hs = sha256(msg); d2.insert(d2.end(), hs.begin(), hs.end()); CHECK(s.verifySignature(Bytes(sig, sig + 256), d2));
        // login and two signatures used one channel and one VERIFY
        CHECK(s.verifyCount == vc + 2);
        // PIN changed elsewhere: one failed attempt, then the cached PIN is gone
        s.reset(); s.pin = "99998888"; m.mechanism = CKM_RSA_PKCS; vc = s.verifyCount; CHECK(!f->C_SignInit(h, &m, key)); CHECK(f->C_Sign(h, di.data(), di.size(), sig, &n) == CKR_PIN_INCORRECT);
        CHECK(f->C_SignInit(h, &m, key) == CKR_USER_NOT_LOGGED_IN); CHECK(s.verifyCount == vc + 1); s.pin = "12345678"; s.pinTries = 3;
        gFakeCard = nullptr; CHECK(!f->C_GetSlotInfo(slot, &si) && !(si.flags & CKF_TOKEN_PRESENT)); CHECK(f->C_GetSessionInfo(h, nullptr) == CKR_DEVICE_REMOVED); gFakeCard = &s;
        CHECK(f->C_FindObjectsInit(h, nullptr, 0) == CKR_SESSION_HANDLE_INVALID); CHECK(!f->C_Finalize(nullptr));
        // PIN change and unblock keep the pairing usable with the last 4 digits
        CHECK(err([] { on([](auto t, auto &a) { changePin(t, a, "12345678", "11111111"); return 0; }); }).code == Err::BadArgument);
        on([](auto t, auto &a) { changePin(t, a, "12345678", "24681357"); return 0; }); on([&](auto t, auto &a) { checkPin(t, a, id, "1357"); return 0; });
        for (int i = 0; i < 3; i++) err([&] { on([&](auto t, auto &a) { checkPin(t, a, id, "0000"); return 0; }); });
        CHECK(err([&] { on([&](auto t, auto &a) { checkPin(t, a, id, "1357"); return 0; }); }).code == Err::PinLocked);
        on([](auto t, auto &a) { unblockPin(t, a, "87654321", "13572468"); return 0; }); on([&](auto t, auto &a) { checkPin(t, a, id, "2468"); return 0; });
        forget(id); CHECK(!isPaired(id) && pairedCards().empty()); CHECK(gFakeOpen == 0);
        printf("variant %d ok (%s)\n", v, p.name.c_str());
    }
    Bytes blk(256, 0xff); blk[0] = 0; blk[1] = 1; blk[204] = 0; CHECK(stripPkcs1Padding(blk).size() == 51); blk[1] = 2; err([&] { stripPkcs1Padding(blk); }); blk.assign(256, 0xff); blk[0] = 0; blk[1] = 1; err([&] { stripPkcs1Padding(blk); });
    std::string rm = std::string("rm -rf ") + dir; system(rm.c_str()); puts("ALL OK");
}
