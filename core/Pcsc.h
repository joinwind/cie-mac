// PC/SC access. Lists readers without sending anything to the cards in them.
#pragma once
#include "CieCard.h"
#include <memory>
namespace cie {
struct ReaderInfo {
    std::string name;
    bool cardPresent = false;
    Bytes atr;
    CardType type = CardType::Unknown;
};
std::vector<ReaderInfo> listReaders();
// First reader holding a CIE. Throws NotCie. Other cards (e.g. a YubiKey) are never touched.
ReaderInfo findCie();

// Shared connection plus transaction; the card is reset at the end, which drops PIN and keys.
class Connection {
public:
    explicit Connection(const ReaderInfo &r);
    ~Connection();
    Connection(const Connection &) = delete;
    Connection &operator=(const Connection &) = delete;
    Transport transport();
    const Bytes &atr() const;
private:
    struct Impl;
    std::unique_ptr<Impl> p_;
};
} // namespace cie
