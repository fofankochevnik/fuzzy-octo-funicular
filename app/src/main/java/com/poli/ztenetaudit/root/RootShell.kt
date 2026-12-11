package com.poli.ztenetaudit.root

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

data class CommandResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String
)

object RootShell {
    private val activeStreamProcess = AtomicReference<Process?>(null)

    fun helperBinaryPath(context: Context): String {
        val libFile = File(context.applicationInfo.nativeLibraryDir, "libzte_wifi_tool.so")
        if (libFile.exists()) return libFile.absolutePath
        return "/data/local/tmp/zte_wifi_tool"
    }

    suspend fun checkRoot(): Boolean = withContext(Dispatchers.IO) {
        val res = exec("id", timeoutMs = 4000)
        res.exitCode == 0 && res.stdout.contains("uid=0")
    }

    suspend fun exec(command: String, timeoutMs: Long = 10000): CommandResult =
        withContext(Dispatchers.IO) {
            runCatching {
                val proc = ProcessBuilder("su", "-c", command).start()
                val outBuf = StringBuilder()
                val errBuf = StringBuilder()
                val tOut = Thread {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { r ->
                        var line: String?
                        while (r.readLine().also { line = it } != null) {
                            outBuf.appendLine(line)
                        }
                    }
                }
                val tErr = Thread {
                    BufferedReader(InputStreamReader(proc.errorStream)).use { r ->
                        var line: String?
                        while (r.readLine().also { line = it } != null) {
                            errBuf.appendLine(line)
                        }
                    }
                }
                tOut.start()
                tErr.start()
                val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
                if (!finished) {
                    proc.destroyForcibly()
                }
                tOut.join(500)
                tErr.join(500)
                CommandResult(
                    exitCode = if (finished) proc.exitValue() else -1,
                    stdout = outBuf.toString().trimEnd(),
                    stderr = errBuf.toString().trimEnd()
                )
            }.getOrElse { e ->
                CommandResult(-1, "", e.message ?: "exec error")
            }
        }

    suspend fun streamCommand(
        command: String,
        onStdoutLine: (String) -> Unit,
        onStderrLine: (String) -> Unit
    ): Int = withContext(Dispatchers.IO) {
        runCatching {
            val proc = ProcessBuilder("su", "-c", command).start()
            activeStreamProcess.set(proc)
            val tErr = Thread {
                BufferedReader(InputStreamReader(proc.errorStream)).use { r ->
                    var line: String?
                    while (r.readLine().also { line = it } != null) {
                        onStderrLine(line ?: "")
                    }
                }
            }
            tErr.start()
            BufferedReader(InputStreamReader(proc.inputStream)).use { r ->
                var line: String?
                while (r.readLine().also { line = it } != null) {
                    onStdoutLine(line ?: "")
                }
            }
            val code = proc.waitFor()
            tErr.join(500)
            activeStreamProcess.compareAndSet(proc, null)
            code
        }.getOrElse {
            activeStreamProcess.set(null)
            -1
        }
    }

    suspend fun stopSniff(helperPath: String) = withContext(Dispatchers.IO) {
        exec("pkill -INT -f zte_wifi_tool; true", timeoutMs = 2500)
        activeStreamProcess.getAndSet(null)?.destroy()
        exec("\"$helperPath\" monitor 0 6 20", timeoutMs = 4000)
    }
}
