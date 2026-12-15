#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

void ProbeEnv(void);
void ProbeVNLink(void);
void ProbeVNLinkRace(void);
void ProbeKctlInfo(void);
void ProbeKctlDup(void);
void ProbeVNLink2(void);
void ProbeSndUAF(void);
void ProbeSndReclaim(void);
void ProbeSndReclaim6(void);

NS_ASSUME_NONNULL_END
