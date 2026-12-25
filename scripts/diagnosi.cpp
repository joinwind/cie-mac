// Real card, no PIN: opens it and sets up the secure channel, printing commands and sizes only.
#include "../core/Pcsc.h"
#include <chrono>
#include <cstdio>
#include <unistd.h>
using namespace cie;
int main(int argc, char **argv) {
    int wait = argc > 1 ? atoi(argv[1]) : 0; ReaderInfo r;
    for (;; sleep(1)) { try { r = findCie(); break; } catch (Error &e) { if (wait-- <= 0) { printf("%s\n", e.what()); return 2; } } }
    printf("lettore %s, chip %s, ATR ", r.name.c_str(), cardTypeName(r.type)); for (auto b : r.atr) printf("%02X", b); puts("");
    // usage: diagnosi [seconds to wait] [rounds] [r = same connection after the first]
    int bad = 0, rounds = argc > 2 ? atoi(argv[2]) : 3;
    for (int round = 0; round < rounds; round++) {
        try {
            Connection c(r); auto tx = c.transport(); auto t0 = std::chrono::steady_clock::now();
            Card k([&](const Bytes &a) {
                if (a.size() > 1 && a[1] == 0x20) throw Error(Err::BadArgument, "VERIFY non ammesso nella diagnosi");
                Bytes o = tx(a);
                if (!round && argc < 3) printf("  %02X %02X %02X%02X lc %zu -> %zu byte, SW %02X%02X\n", a[0], a[1], a[2], a[3], a.size(), o.size(), o[o.size() - 2], o[o.size() - 1]);
                return o; }, c.atr());
            k.open(); k.startSecureChannel();
            if (round == 2) { k.open(); k.startSecureChannel(); puts("ripartenza senza reset OK"); }
            printf("giro %d: canale sicuro OK (%lld ms)\n", round + 1, (long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        } catch (Error &e) { bad = 1; printf("giro %d: %s\n", round + 1, e.what()); }
    }
    return bad;
}
