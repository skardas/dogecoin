// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Regtest DIP start-up checks, moved out of init.cpp. Built only with
// --enable-dip-regtest and called from one #ifdef line in AppInitMain.
#ifndef DOGECOIN_DIPINIT_H
#define DOGECOIN_DIPINIT_H

#include "protocol.h"

namespace dipinit {
// Called under the process lock before opening the block index and before
// the RPC server starts. Also registers submitpackage where a DIP is
// scheduled. Returns false after InitError.
bool CheckSchedule();
// After the base service bits are set: adds NODE_PSTB where PSTB is scheduled.
void AddLocalServices(ServiceFlags& services);
}

#endif // DOGECOIN_DIPINIT_H
