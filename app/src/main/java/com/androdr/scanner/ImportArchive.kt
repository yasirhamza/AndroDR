package com.androdr.scanner

import android.content.Context
import android.net.Uri
import android.os.CancellationSignal
import android.provider.OpenableColumns
import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import java.io.FileInputStream

/**
 * A picked import's classification (#418), shared by [ImportPreflight] (its stored-size factor, from
 * the central directory) and [ScanOrchestrator.analyzeArtifact] (which analyzer runs, [type]). A ZIP
 * holds its entry names twice: in the central directory, and in the local headers the analyzers
 * stream. A forged ZIP can make the two disagree, so the preflight sized one type while another
 * analyzer ran, or (routing by the directory alone) the routed analyzer found nothing in the stream
 * and the import read clean. [type] therefore rejects an archive whose two classifications differ.
 * Both reads happen on each call: the preflight's directory read is not reused, which costs one
 * bounded re-read per import.
 */
object ImportArchive {
    private const val TAG = "ImportArchive"

    /** The archive's central-directory size and type, or null when that directory cannot be read. */
    @Suppress("TooGenericExceptionCaught")
    suspend fun centralDirectory(context: Context, uri: Uri): ZipCentralDirectory.Contents? =
        withContext(Dispatchers.IO) {
            try {
                // The descriptor the provider handed us is read in place; no path is reopened.
                context.contentResolver.openFileDescriptor(uri, "r")?.use { pfd ->
                    // The stream does not own the descriptor; closing it only releases the channel.
                    FileInputStream(pfd.fileDescriptor).use { ZipCentralDirectory.contents(it.channel) }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "archive size unknown: ${e.javaClass.simpleName}")
                null
            }
        }

    /**
     * What the import is: the bounded stream sniff ([ArtifactSniffer.classifyZip], which caps inflation
     * against a deflate bomb; it reads the local headers, as the analyzers do), cross-checked against
     * the central directory when that is readable. A disagreement is [ArtifactType.UNRECOGNIZED], so the
     * import is rejected instead of running an analyzer that would read nothing.
     */
    suspend fun type(context: Context, uri: Uri): ArtifactType {
        val streamed = withContext(Dispatchers.IO) {
            context.contentResolver.openInputStream(uri)?.use { s -> ArtifactSniffer.classifyZip(s).type }
        } ?: return ArtifactType.UNRECOGNIZED
        val central = centralDirectory(context, uri)?.type ?: return streamed
        if (central != streamed) Log.w(TAG, "central directory ($central) and local headers ($streamed) disagree")
        return if (central == streamed) streamed else ArtifactType.UNRECOGNIZED
    }

    /**
     * The picked file's size in bytes (#490: the total an import's progress is measured against), or
     * null when unknown: the provider's [OpenableColumns.SIZE], else its asset descriptor's length. A
     * missing or negative value is unknown. Each source is guarded on its own, so a provider that
     * refuses the query (e.g. a SecurityException) still gets the descriptor fallback; a failure is
     * logged and read as unknown. Runs interruptibly on IO, and a cancelled [signal] tells a cooperating
     * provider to stop; a caller that must not hang on a provider awaits it with a timeout (#490 F4).
     */
    suspend fun fileSize(context: Context, uri: Uri, signal: CancellationSignal? = null): Long? =
        runInterruptible(Dispatchers.IO) {
        val resolver = context.contentResolver
        sizeAttempt("size column") {
            resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null, signal)?.use { c ->
                val i = c.getColumnIndex(OpenableColumns.SIZE)
                if (i >= 0 && c.moveToFirst() && !c.isNull(i)) c.getLong(i) else null
            }
        } ?: sizeAttempt("descriptor length") {
            resolver.openAssetFileDescriptor(uri, "r", signal)?.use { it.length }
        }
    }

    /** One size source: a negative or absent value, or a failure (logged), is null; cancellation propagates. */
    @Suppress("TooGenericExceptionCaught")
    private inline fun sizeAttempt(source: String, read: () -> Long?): Long? = try {
        read()?.takeIf { it >= 0 }
    } catch (e: CancellationException) {
        throw e
    } catch (e: InterruptedException) {
        throw e // the lookup timed out: no further source is tried
    } catch (e: Exception) {
        Log.w(TAG, "file size unknown from $source: ${e.javaClass.simpleName}")
        null
    }
}
