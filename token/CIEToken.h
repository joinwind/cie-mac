// CryptoTokenKit driver: offers the paired CIE to Safari, Chrome and the rest of macOS.
#import <CryptoTokenKit/CryptoTokenKit.h>
@interface CIETokenDriver : TKSmartCardTokenDriver <TKSmartCardTokenDriverDelegate>
@end
#ifdef CIE_TESTING
extern TKSmartCard *(^gTestCardForSession)(TKSmartCardTokenSession *);
#endif
