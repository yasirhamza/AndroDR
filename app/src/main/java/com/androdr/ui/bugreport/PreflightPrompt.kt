package com.androdr.ui.bugreport

import android.net.Uri

/** What the import preflight asks the user before a tight import starts. */
data class PreflightPrompt(val uri: Uri, val estimateBytes: Long?, val freeBytes: Long?) {
    /** Low space is claimed only when a size estimate exists; otherwise the dialog says the size is unknown. */
    val sizeUnknown: Boolean get() = estimateBytes == null
}
