// Loads our module in the NSS library shipped inside Firefox and signs like a TLS client would.
// usage: test_nss <libnss3.dylib> <module.dylib>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include <unistd.h>
#define CHECK(c) do { if (!(c)) { printf("FAIL %d %s (nss %d)\n", __LINE__, #c, err ? err() : 0); return 1; } } while (0)
struct Item { int type; unsigned char *data; unsigned int len; };
struct Node { Node *next, *prev; void *cert; };
static int (*err)(); static char *(*dup_)(const char *); static const char *gPin; static int gAsked;
static char *ask(void *, int retry, void *) { gAsked++; return retry ? nullptr : dup_(gPin); }
int main(int, char **v) {
    void *n = dlopen(v[1], RTLD_NOW); if (!n) { puts(dlerror()); return 1; } void *m = dlopen(v[2], RTLD_NOW); if (!m) { puts(dlerror()); return 1; }
#define F(ret, name, args) auto name = (ret(*) args)dlsym(n, #name); CHECK(name)
    err = (int (*)())dlsym(n, "PORT_GetError_Util"); dup_ = (char *(*)(const char *))dlsym(n, "PORT_Strdup_Util"); CHECK(err && dup_);
    F(int, NSS_NoDB_Init, (const char *)); F(void *, SECMOD_LoadUserModule, (char *, void *, int)); F(void, PK11_SetPasswordFunc, (char *(*)(void *, int, void *)));
    F(Node *, PK11_ListCerts, (int, void *)); F(void *, PK11_FindKeyByAnyCert, (void *, void *)); F(int, PK11_Sign, (void *, Item *, const Item *)); F(int, PK11_SignatureLen, (void *));
    F(void *, PK11_FindSlotByName, (const char *)); F(int, PK11_IsPresent, (void *));
    auto simVerify = (int (*)(const uint8_t *, size_t, const uint8_t *, size_t))dlsym(m, "simVerify"); auto count = (int (*)())dlsym(m, "simVerifyCount"); auto insert = (void (*)(int))dlsym(m, "simInsert");
    CHECK(NSS_NoDB_Init(nullptr) == 0); std::string spec = std::string("name=CIE library=\"") + v[2] + "\"";
    CHECK(SECMOD_LoadUserModule((char *)spec.c_str(), nullptr, 0)); PK11_SetPasswordFunc(ask);
    int base = count(); gPin = "0000";
    Node *l = PK11_ListCerts(1 /* PK11CertListUser */, nullptr); 
    printf("wrong PIN: asked %d, sent to card %d\n", gAsked, count() - base); CHECK(count() - base <= 1);
    gPin = "5678"; l = PK11_ListCerts(2 /* RootUnique */, nullptr); l = PK11_ListCerts(1, nullptr); CHECK(l && l->next != l);
    void *cert = l->next->cert; void *key = PK11_FindKeyByAnyCert(cert, nullptr); CHECK(key); CHECK(PK11_SignatureLen(key) == 256);
    unsigned char di[51] = {0x30, 0x31}, sig[256]; for (int i = 0; i < 3; i++) { di[40] = (unsigned char)i; Item s = {0, sig, 256}, d = {0, di, sizeof di}; CHECK(PK11_Sign(key, &s, &d) == 0); CHECK(s.len == 256 && simVerify(sig, 256, di, sizeof di)); }
    void *slot = PK11_FindSlotByName("CIE MARIO ROSSI"); CHECK(slot && PK11_IsPresent(slot)); insert(0); usleep(1500000); CHECK(!PK11_IsPresent(slot)); insert(1); usleep(1500000); CHECK(PK11_IsPresent(slot));
    puts("ALL OK"); fflush(stdout); _exit(0);
}
