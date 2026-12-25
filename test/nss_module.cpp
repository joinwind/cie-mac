// The PKCS#11 module with a paired simulated CIE inside, for test_nss.cpp.
#include "../core/Ops.h"
#include "fake_pcsc.h"
#include <cstdlib>
#include <unistd.h>
namespace cie { Bytes gTestCaPrivExp; }
static sim::SimCard *card;
__attribute__((constructor)) static void setup() {
    cie::setStoreDirForTests(std::string(getenv("TMPDIR")) + "/nss-store");
    card = new sim::SimCard({}); cie::gTestCaPrivExp = card->caPrivExp();
    cie::pairCard([](const cie::Bytes &a) { return card->transmit(a); }, card->atr(), "12345678"); card->reset(); gFakeCard = card;
}
extern "C" __attribute__((visibility("default"))) int simVerify(const uint8_t *s, size_t sn, const uint8_t *d, size_t dn) { return card->verifySignature({s, s + sn}, {d, d + dn}); }
extern "C" __attribute__((visibility("default"))) int simVerifyCount() { return card->verifyCount; }
extern "C" __attribute__((visibility("default"))) void simInsert(int on) { gFakeCard = on ? card : nullptr; }
