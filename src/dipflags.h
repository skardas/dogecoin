#ifndef DOGECOIN_DIPFLAGS_H
#define DOGECOIN_DIPFLAGS_H
#include <stdint.h>
// Experimental relay capability shared with DogeGo (service bit 25, the same
// value as before it moved here from protocol.h). No consensus effect.
static const uint64_t NODE_PSTB = (1 << 25);
// Internal script flag, only after the full-transaction checks in validation.cpp.
static const unsigned int SCRIPT_VERIFY_P2MR = 1U << 16;
bool P2MRScheduled();
// Per-network DIP parameters, read from one place. Public networks have no
// assigned activation heights (0 = unassigned); only regtest takes them from
// the command line. DipDelay is the DIP migration delay N.
int64_t P2MRHeight();
int DipDelay();
const char* DipHrp();
// PSTB heights (0 when unassigned) and the refund delay 30 N.
int64_t PSTBCommitHeight();
int64_t PSTBHeight();
uint32_t RefundDelay();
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
