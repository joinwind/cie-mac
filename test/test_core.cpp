#include "../core/CieCard.h"
#include "SimCard.h"
#include <cstdio>
#include <cstdlib>
namespace cie { Bytes gTestCaPrivExp; }
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
using namespace cie;
template <class F> static Error expectError(F f) { try { f(); } catch (Error &e) { return e; } printf("FAIL: no error\n"); exit(1); }
int main() {
    for (int v = 0; v < 8; v++) {
        sim::SimCard s({(v & 1) == 0, (v & 2) != 0, (v & 4) != 0}); gTestCaPrivExp = s.caPrivExp();
        auto tx = [&](const Bytes &a) { return s.transmit(a); };
        for (int round = 0; round < 25; round++) {   // random keys: catches leading-zero bugs
            Card c(tx, s.atr()); c.open(); CHECK(c.id() == "123456789012");
            Bytes blob = c.seal({1, 2, 3}); CHECK(c.unseal(blob) == (Bytes{1, 2, 3})); blob[20] ^= 1; CHECK(expectError([&] { c.unseal(blob); }).code == Err::Storage);
            c.startSecureChannel(); CHECK(expectError([&] { c.sign({1}); }).statusWord == 0x6982);
            Card d(tx, s.atr()); d.open(); d.startSecureChannel(); d.verifyPin("12345678"); CHECK(d.readCertificate() == s.cert);
            for (size_t n : {51, 83}) { Bytes di = randomBytes(n), sig = d.sign(di); CHECK(s.verifySignature(sig, di)); }
        }
        { Card c(tx, s.atr()); c.open(); c.startSecureChannel(); int before = s.verifyCount;
          auto e = expectError([&] { c.verifyPin("00000000"); }); CHECK(e.code == Err::WrongPin && e.attemptsLeft == 2 && s.verifyCount == before + 1); }
        { Card c(tx, s.atr()); c.open(); c.startSecureChannel(); c.verifyPin("12345678"); c.changePin("12345678", "11112222"); CHECK(s.pin == "11112222"); }
        for (int i = 0; i < 3; i++) { Card c(tx, s.atr()); c.open(); c.startSecureChannel(); expectError([&] { c.verifyPin("99999999"); }); }
        { Card c(tx, s.atr()); c.open(); c.startSecureChannel(); CHECK(expectError([&] { c.verifyPin("11112222"); }).code == Err::PinLocked); }
        { Card c(tx, s.atr()); c.open(); c.startSecureChannel(); c.verifyPuk("87654321"); c.setPinAfterPuk("33334444"); }
        { Card c(tx, s.atr()); c.open(); c.startSecureChannel(); c.verifyPin("33334444"); }
        printf("variant %d ok\n", v);
    }
    CHECK(cardTypeFromATR({0x3b,0xfd,0x13,0x00,0x00,0x81,0x31,0xfe,0x15,0x80,0x73,0xc0,0x21,0xc0,0x57,0x59,0x75,0x62,0x69,0x4b,0x65,0x79,0x40}) == CardType::Unknown);
    printf("ALL OK\n");
}
