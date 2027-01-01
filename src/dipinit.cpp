// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

#include "dipinit.h"

#include "chainparams.h"
#include "dipflags.h"
#include "fs.h"
#include "primitives/transaction.h"
#include "protocol.h"
#include "rpc/server.h"
#include "script/dipverify.h"
#include "script/script.h"
#include "ui_interface.h"
#include "util.h"
#include "utilstrencodings.h"

#include <string>

void RegisterPSTBPackageRPCCommands(CRPCTable& t); // rpc/pstbpackage.cpp

namespace dipinit {

// Replaying a chain with a different deployment can change the meaning of
// spent outputs.
bool CheckSchedule()
{
    int32_t hp = 0;
    if (IsArgSet("-p2mrheight") &&
        (!ParseInt32(GetArg("-p2mrheight", ""), &hp) || hp <= 0 || !P2MRScheduled()))
        return InitError("P2MR requires a DIP regtest build and positive -p2mrheight");
    int32_t hc = 0, hs = 0;
    if (IsArgSet("-pstbcommitheight") || IsArgSet("-pstbheight")) {
        if (!hp || !ParseInt32(GetArg("-pstbcommitheight", ""), &hc) ||
            !ParseInt32(GetArg("-pstbheight", ""), &hs) ||
            hc <= hp || hs <= hc || hs - hc < DipDelay() || hs > int32_t(LOCKTIME_THRESHOLD))
            return InitError("PSTB requires regtest P2MR, then -pstbcommitheight, then -pstbheight at least 10 blocks later (maximum 500000000)");
    }
    if (Params().NetworkIDString() != "regtest") return true;

    if (hp && !dip::VerifyBackendSelfTest())
        return InitError("Native P2MR verifier self-test failed");
    if (hp) g_dip_strict_witness = true;
    // The DIP-PSTB submitpackage RPC, like the DIP wallet RPCs, exists only
    // where a DIP is scheduled. The RPC server has not started yet.
    if (P2MRScheduled()) RegisterPSTBPackageRPCCommands(tableRPC);
    const fs::path path = GetDataDir() / "dip-heights";
    std::string schedule = strprintf("p2mr=%d", hp);
    if (hs) schedule += strprintf(" pstbcommit=%d pstb=%d", hc, hs);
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

void AddLocalServices(ServiceFlags& services)
{
    // Experimental relay capability shared with DogeGo, only with PSTB heights.
    if (PSTBHeight() > 0) services = ServiceFlags(services | NODE_PSTB);
}

} // namespace dipinit
