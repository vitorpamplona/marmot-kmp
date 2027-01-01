/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.marmot.features.accountSync

import com.vitorpamplona.marmot.appComponents.DeviceRosterV1
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceGroupManager
import com.vitorpamplona.quartz.nip01Core.core.HexKey

/** [BackupHost] over a client's [MarmotDeviceGroupManager]: its slot, trusted roster, chats, small state and imports. */
class DeviceGroupBackupHost(
    private val groups: MarmotDeviceGroupManager,
) : BackupHost {
    override suspend fun ownSlot(): HexKey = groups.backupSlot()

    override suspend fun roster(): DeviceRosterV1? = groups.trustedRoster()

    override suspend fun backupChats(now: Long): List<Pair<HexKey, List<HistoryEvent>>> = groups.backupChats(now)

    override suspend fun forEachBackupChat(
        now: Long,
        each: suspend (chat: HexKey, history: List<HistoryEvent>) -> Boolean,
    ) = groups.forEachBackupChat(now, each)

    override suspend fun smallStateItems(): List<SmallStateItem> = groups.smallState().items.filter { it !is SmallStateItem.Invite }

    override suspend fun belongsTo(chat: HexKey): Boolean = groups.backupChatNostrId(chat) != null

    override suspend fun importBundle(
        chat: HexKey,
        bundle: HistoryBundles.Parsed,
    ): Boolean = groups.importBackupBundle(chat, bundle) == MarmotDeviceGroupManager.BackupImport.IMPORTED

    override suspend fun reInitLinks(): List<ReInitLink> = groups.backupReInitLinks()

    override suspend fun importBundle(
        chat: HexKey,
        bundle: HistoryBundles.Parsed,
        lineage: List<ReInitLink>,
    ): Boolean = groups.importBackupBundle(chat, bundle, lineage) == MarmotDeviceGroupManager.BackupImport.IMPORTED
}
