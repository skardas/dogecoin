// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

#include "dipinit.h"

#include "chainparams.h"
#include "dipflags.h"
#include "fs.h"
#include "script/dipverify.h"
#include "ui_interface.h"
#include "util.h"
#include "utilstrencodings.h"

#include <string>

namespace dipinit {

// Replaying a chain with a different deployment can change the meaning of
// spent outputs.
bool CheckSchedule()
{
    if (IsArgSet("-pstbcommitheight") || IsArgSet("-pstbheight"))
        return InitError("This build does not implement PSTB");
    int32_t hp = 0;
    if (IsArgSet("-p2mrheight") &&
        (!ParseInt32(GetArg("-p2mrheight", ""), &hp) || hp <= 0 || !P2MRScheduled()))
        return InitError("P2MR requires a DIP regtest build and positive -p2mrheight");
    if (Params().NetworkIDString() != "regtest") return true;

    if (hp && !dip::VerifyBackendSelfTest())
        return InitError("Native P2MR verifier self-test failed");
    if (hp) g_dip_strict_witness = true;
    const fs::path path = GetDataDir() / "dip-heights";
    const std::string schedule = strprintf("p2mr=%d", hp);
    if (fs::exists(path)) {
        fs::ifstream file(path);
        std::string saved;
        if (!std::getline(file, saved) || saved != schedule || file.peek() != EOF || file.bad())
            return InitError("DIP heights changed or missing. Restore the original flags or use a fresh regtest directory.");
    } else if (hp) {
        if (fs::exists(GetDataDir() / "blocks" / "index"))
            return InitError("Use a fresh regtest directory for DIP activation");
        const fs::path tmp = GetDataDir() / "dip-heights.tmp";
        fs::ofstream file(tmp);
        file << schedule << '\n';
        file.close();
        if (!file || !RenameOver(tmp, path)) return InitError("Could not save DIP heights");
    }
    return true;
}

} // namespace dipinit
