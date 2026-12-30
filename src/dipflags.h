#ifndef DOGECOIN_DIPFLAGS_H
#define DOGECOIN_DIPFLAGS_H
// Internal script flag, only after the full-transaction checks in validation.cpp.
static const unsigned int SCRIPT_VERIFY_P2MR = 1U << 16;
bool P2MRScheduled();
class CScript;
bool IsP2MROutput(const CScript& script);
class CMutableTransaction;
bool HasPrematureP2MRPayment(const CMutableTransaction& tx);
class CBlock;
int DipTemplatePrefix(const CBlock& block, int height);
#endif
