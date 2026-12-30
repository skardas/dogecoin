#ifndef DOGECOIN_DIPFLAGS_H
#define DOGECOIN_DIPFLAGS_H
// Internal script flag, only after the full-transaction checks in validation.cpp.
static const unsigned int SCRIPT_VERIFY_P2MR = 1U << 16;
bool P2MRScheduled();
class CBlock;
int DipTemplatePrefix(const CBlock& block, int height);
#endif
