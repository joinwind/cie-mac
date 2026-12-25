// Software CIE for tests. Independent from core/: uses OpenSSL EVP/BN only.
#pragma once
#include <cstdint>
#include <string>
#include <vector>
namespace sim {
using Bytes = std::vector<uint8_t>;
struct Options {
    bool gemalto = true;       // DH parameters in one object, IAS AID selection
    bool getResponse = false;  // answer with 61xx and wait for GET RESPONSE
    bool shortLeError = false; // first READ of the last chunk answers 6Cxx
};
class SimCard {
public:
    explicit SimCard(Options o);
    Bytes transmit(const Bytes &apdu);
    void reset();
    Bytes atr() const;
    std::string pin = "12345678", puk = "87654321";
    int pinTries = 3, pukTries = 10;
    int faultEvery = 0, rsaCount = 0; // every n-th RSA result is wrong, still with 9000
    int verifyCount = 0;       // VERIFY commands received: must never grow by itself
    Bytes cert, certModulus;   // DER certificate and its key
    Bytes caPrivExp() const { return caD_; }
    bool verifySignature(const Bytes &sig, const Bytes &digestInfo) const;
private:
    Options o_;
    Bytes caN_, caE_, caD_, dappN_, dappE_, dappD_, keyD_, keyE_, srvD_, srvN_;
    Bytes g_, p_, q_, y_, iccPub_, ifdPub_;
    Bytes kEnc_, kMac_, ssc_, pendingSsc_, chain_, out_, challenge_, ifdMod_, ifdExp_, chr_;
    Bytes files(uint16_t fid, bool &ok);
    uint16_t cur_ = 0; int df_ = 0, seKey_ = 0;
    bool sm_ = false, authTerm_ = false, authChip_ = false, pinOk_ = false, pukOk_ = false;
    Bytes process(uint8_t ins, uint8_t p1, uint8_t p2, const Bytes &data, int le, uint16_t &sw, bool sm);
    Bytes deliver(Bytes r);
    Bytes faulty(Bytes r) { if (faultEvery && ++rsaCount % faultEvery == 0) r[100] ^= 0x15; return r; }
};
}
