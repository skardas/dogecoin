#ifndef DOGECOIN_DIPFLAGS_H
#define DOGECOIN_DIPFLAGS_H
// Internal script flag, only after the full-transaction checks in validation.cpp.
static const unsigned int SCRIPT_VERIFY_P2MR = 1U << 16;
bool P2MRScheduled();
constexpr int PSTB_DELAY = 10; // Regtest only.
enum class PSTBPhase { INACTIVE, PREPARING, MANDATORY };
PSTBPhase PSTBPhaseAt(int height);
class CScript;
bool IsPSTBLegacy(const CScript& script);
bool IsP2MROutput(const CScript& script);
class CMutableTransaction;
bool HasPrematureP2MRPayment(const CMutableTransaction& tx);
class CBlock;
int DipTemplatePrefix(const CBlock& block, int height);
#endif
