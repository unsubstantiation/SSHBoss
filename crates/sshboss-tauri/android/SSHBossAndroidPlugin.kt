package com.fairuniversal.sshboss

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.hardware.fingerprint.FingerprintManager
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.os.IBinder
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.webkit.WebView
import android.widget.Toast
import androidx.activity.result.ActivityResult
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.Plugin
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.KeyStore
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@InvokeArg internal class SafChildrenArgs { var tree_uri: String = ""; var parent_doc_id: String = "" }
@InvokeArg internal class SafDocArgs { var tree_uri: String = ""; var doc_id: String = "" }
@InvokeArg internal class SafReadChunkArgs { var tree_uri: String = ""; var doc_id: String = ""; var offset: Long = 0; var length: Int = 1048576 }
@InvokeArg internal class SafCreateDocArgs { var tree_uri: String = ""; var parent_doc_id: String = ""; var existing_doc_id: String? = null; var name: String = "" }
@InvokeArg internal class SafCreateDirArgs { var tree_uri: String = ""; var parent_doc_id: String = ""; var name: String = "" }
@InvokeArg internal class SafAppendChunkArgs { var tree_uri: String = ""; var doc_id: String = ""; var data_base64: String = "" }
@InvokeArg internal class SafRenameArgs { var tree_uri: String = ""; var doc_id: String = ""; var new_name: String = "" }
@InvokeArg internal class SingleUriArgs { var uri: String = "" }
@InvokeArg internal class ContentReadChunkArgs { var uri: String = ""; var offset: Long = 0; var length: Int = 1048576 }
@InvokeArg internal class OpenExportArgs { var paths: ArrayList<String> = ArrayList(); var mime: String = "application/octet-stream" }
@InvokeArg internal class ForegroundArgs {
  var title: String = ""
  var subtitle: String = ""
  var is_transfer: Boolean = true
  var progress_max: Int = 0
  var progress_value: Int = 0
  var indeterminate: Boolean = false
}
@InvokeArg internal class BiometricCipherArgs { var encrypting: Boolean = false; var iv_base64: String? = null; var payload_base64: String = "" }
@InvokeArg internal class KeystoreBlobArgs { var data_base64: String = "" }
@InvokeArg internal class KeystoreDecryptArgs { var iv_base64: String = ""; var ct_base64: String = "" }
@InvokeArg internal class ClipboardTextArgs { var text: String = "" }
@InvokeArg internal class ToastArgs { var message: String = "" }

/**
 * Hides Android's system navigation bar while SSHBoss is active so the bottom
 * panel switcher, selection bar and terminal extra-key row have the bottom edge
 * to themselves; an edge swipe transiently reveals the system bar on demand.
 */
internal fun hideAndroidNavigationBar(activity: Activity) {
  val window = activity.window ?: return
  val decorView = window.decorView ?: return
  val applyHide = Runnable {
    val currentWindow = activity.window ?: return@Runnable
    val currentDecor = currentWindow.decorView ?: return@Runnable
    val controller = WindowCompat.getInsetsController(currentWindow, currentDecor)
    controller.systemBarsBehavior =
      WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
    controller.hide(WindowInsetsCompat.Type.navigationBars())
  }
  applyHide.run()
  decorView.post(applyHide)
}

/** A distinct provider avoids merging another plugin's FileProvider settings. */
class SSHBossExportProvider : FileProvider()

/**
 * Thin Android OS framework shim behind `sshboss-platform::android::host` and
 * `sshboss-tauri::android`. All share/link manifest persistence, quota/TTL
 * sweeps, SAF segment resolution, external URI validation, biometric file
 * persistence, keystore envelope framing, and notification formatting live in Rust.
 */
@TauriPlugin
class SSHBossAndroidPlugin(private val activity: Activity) : Plugin(activity) {
  private var webViewRef: WebView? = null
  private val initialIntentConsumed = AtomicBoolean(false)
  private val notificationPermissionAsked = AtomicBoolean(false)
  private val intentLock = Any()
  private val queuedSendBatches = ArrayList<ArrayList<String>>()
  private val queuedViewUris = ArrayList<String>()

  private fun <T : Any> runIo(invoke: Invoke, failurePrefix: String, action: () -> T) {
    Thread({
      val result = try { Result.success(action()) }
      catch (e: Exception) { Result.failure(e) }
      activity.runOnUiThread {
        result.fold(
          { invoke.resolveObject(it) },
          { invoke.reject("$failurePrefix: ${it.message}") },
        )
      }
    }, "sshboss-android-io").start()
  }

  override fun load(webView: WebView) {
    webViewRef = webView
    activity.runOnUiThread {
      webView.settings.domStorageEnabled = true
      hideAndroidNavigationBar(activity)
      installNavigationBarInsetsGuard(webView)
    }
    if (initialIntentConsumed.compareAndSet(false, true)) {
      activity.intent?.let(::captureIntent)
    }
  }

  private fun installNavigationBarInsetsGuard(webView: WebView) {
    var wasImeVisible = false
    ViewCompat.setOnApplyWindowInsetsListener(webView) { view, insets ->
      val imeVisible = insets.isVisible(WindowInsetsCompat.Type.ime())
      if (wasImeVisible && !imeVisible) {
        view.post { hideAndroidNavigationBar(activity) }
      }
      wasImeVisible = imeVisible
      ViewCompat.onApplyWindowInsets(view, insets)
    }
    webView.viewTreeObserver?.addOnWindowFocusChangeListener { hasFocus ->
      if (hasFocus) hideAndroidNavigationBar(activity)
    }
  }

  override fun onNewIntent(intent: Intent) {
    captureIntent(intent)
    activity.runOnUiThread {
      webViewRef?.evaluateJavascript(
        "if (window.__TAURI_INTERNALS__) { window.__TAURI_INTERNALS__.invoke('sshboss_drain_android_intents').catch(() => {}); }",
        null,
      )
    }
  }

  private fun captureIntent(intent: Intent) {
    when (intent.action) {
      Intent.ACTION_VIEW -> {
        val uri = intent.dataString ?: return
        synchronized(intentLock) { queuedViewUris.add(uri) }
      }
      Intent.ACTION_SEND, Intent.ACTION_SEND_MULTIPLE -> {
        val uris = linkedSetOf<Uri>()
        intent.data?.let(uris::add)
        intent.clipData?.let { clip -> for (i in 0 until clip.itemCount) clip.getItemAt(i).uri?.let(uris::add) }
        if (intent.action == Intent.ACTION_SEND) {
          val single: Uri? = if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
          } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
          }
          single?.let(uris::add)
        } else {
          @Suppress("DEPRECATION")
          intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)?.forEach(uris::add)
        }
        if (uris.isNotEmpty()) {
          synchronized(intentLock) { queuedSendBatches.add(ArrayList(uris.map(Uri::toString))) }
        }
      }
    }
  }

  @Command
  fun hostPaths(invoke: Invoke) {
    invoke.resolveObject(mapOf(
      "data_dir" to activity.applicationInfo.dataDir,
      "cache_dir" to activity.cacheDir.absolutePath,
      "no_backup_dir" to activity.noBackupFilesDir.absolutePath,
    ))
  }

  @Command
  fun drainIntents(invoke: Invoke) {
    if (initialIntentConsumed.compareAndSet(false, true)) {
      activity.intent?.let(::captureIntent)
    }
    val payload = synchronized(intentLock) {
      val sends = ArrayList(queuedSendBatches)
      val views = ArrayList(queuedViewUris)
      queuedSendBatches.clear()
      queuedViewUris.clear()
      mapOf("send_batches" to sends, "view_uris" to views)
    }
    invoke.resolveObject(payload)
  }

  @Command
  fun showToast(invoke: Invoke) {
    val msg = invoke.parseArgs(ToastArgs::class.java).message
    activity.runOnUiThread {
      Toast.makeText(activity, msg, Toast.LENGTH_LONG).show()
      invoke.resolveObject(mapOf("ok" to true))
    }
  }

  @Command
  fun pickTree(invoke: Invoke) {
    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
      addFlags(
        Intent.FLAG_GRANT_READ_URI_PERMISSION or
          Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
          Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
      )
    }
    startActivityForResult(invoke, intent, "pickTreeResult")
  }

  @ActivityCallback
  fun pickTreeResult(invoke: Invoke, result: ActivityResult) {
    val uri = result.data?.data
    if (result.resultCode != Activity.RESULT_OK || uri == null) {
      invoke.resolveObject(mapOf("cancelled" to true))
      return
    }
    val flags = result.data?.flags ?: 0
    val persistable = flags and (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    try { activity.contentResolver.takePersistableUriPermission(uri, persistable) }
    catch (e: Exception) { invoke.reject("Could not retain folder access: ${e.message}"); return }
    invoke.resolveObject(mapOf("uri" to uri.toString(), "cancelled" to false))
  }

  @Command
  fun safGrants(invoke: Invoke) {
    runIo(invoke, "Cannot read SAF permissions") {
      val grants = activity.contentResolver.persistedUriPermissions.mapNotNull { grant ->
        val uri = grant.uri
        if ((!grant.isReadPermission && !grant.isWritePermission) || !DocumentsContract.isTreeUri(uri)) return@mapNotNull null
        val docId = DocumentsContract.getTreeDocumentId(uri)
        val rootDoc = DocumentsContract.buildDocumentUriUsingTree(uri, docId)
        mapOf(
          "tree_uri" to uri.toString(),
          "tree_doc_id" to docId,
          "display_name" to queryDisplayName(rootDoc),
          "writable" to grant.isWritePermission,
        )
      }
      mapOf("grants" to grants)
    }
  }

  @Command
  fun safChildren(invoke: Invoke) {
    val args = invoke.parseArgs(SafChildrenArgs::class.java)
    runIo(invoke, "Cannot list SAF folder") {
      val tree = Uri.parse(args.tree_uri)
      val queryUri = DocumentsContract.buildChildDocumentsUriUsingTree(tree, args.parent_doc_id)
      val cols = arrayOf(
        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_SIZE,
        DocumentsContract.Document.COLUMN_MIME_TYPE,
        DocumentsContract.Document.COLUMN_LAST_MODIFIED,
      )
      val children = ArrayList<Map<String, Any?>>()
      activity.contentResolver.query(queryUri, cols, null, null, null)?.use { cursor ->
        while (cursor.moveToNext()) {
          val id = cursor.getString(0) ?: continue
          val name = cursor.getString(1)
          val size = if (!cursor.isNull(2)) cursor.getLong(2).coerceAtLeast(0L) else 0L
          val isDir = cursor.getString(3) == DocumentsContract.Document.MIME_TYPE_DIR
          val mtimeSecs = if (!cursor.isNull(4)) cursor.getLong(4) / 1000L else 0L
          children.add(mapOf(
            "doc_id" to id,
            "display_name" to name,
            "size" to size,
            "is_dir" to isDir,
            "mtime_secs" to mtimeSecs,
          ))
        }
      } ?: throw IllegalStateException("provider returned no directory listing")
      mapOf("children" to children)
    }
  }

  @Command
  fun safStat(invoke: Invoke) {
    val args = invoke.parseArgs(SafDocArgs::class.java)
    runIo(invoke, "Cannot read SAF document") {
      val docUri = DocumentsContract.buildDocumentUriUsingTree(Uri.parse(args.tree_uri), args.doc_id)
      val cols = arrayOf(
        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_SIZE,
        DocumentsContract.Document.COLUMN_MIME_TYPE,
        DocumentsContract.Document.COLUMN_LAST_MODIFIED,
      )
      var name: String? = null
      var size = 0L
      var isDir = false
      var mtimeSecs = 0L
      activity.contentResolver.query(docUri, cols, null, null, null)?.use { cursor ->
        if (!cursor.moveToFirst()) throw IllegalStateException("document not found")
        name = cursor.getString(0)
        if (!cursor.isNull(1)) size = cursor.getLong(1).coerceAtLeast(0L)
        isDir = cursor.getString(2) == DocumentsContract.Document.MIME_TYPE_DIR
        if (!cursor.isNull(3)) mtimeSecs = cursor.getLong(3) / 1000L
      } ?: throw IllegalStateException("provider returned no metadata")
      mapOf("doc_id" to args.doc_id, "display_name" to name, "size" to size, "is_dir" to isDir, "mtime_secs" to mtimeSecs)
    }
  }

  @Command
  fun safReadChunk(invoke: Invoke) {
    val args = invoke.parseArgs(SafReadChunkArgs::class.java)
    runIo(invoke, "Cannot read SAF document chunk") {
      val docUri = DocumentsContract.buildDocumentUriUsingTree(Uri.parse(args.tree_uri), args.doc_id)
      mapOf("base64" to readStreamChunk(docUri, args.offset, args.length))
    }
  }

  @Command
  fun safCreateOrTruncate(invoke: Invoke) {
    val args = invoke.parseArgs(SafCreateDocArgs::class.java)
    runIo(invoke, "Cannot create SAF document") {
      val tree = Uri.parse(args.tree_uri)
      val target = if (args.existing_doc_id != null) {
        DocumentsContract.buildDocumentUriUsingTree(tree, args.existing_doc_id!!)
      } else {
        val parent = DocumentsContract.buildDocumentUriUsingTree(tree, args.parent_doc_id)
        DocumentsContract.createDocument(activity.contentResolver, parent, "application/octet-stream", args.name)
          ?: throw IllegalStateException("provider did not create the document")
      }
      activity.contentResolver.openOutputStream(target, "wt")?.close()
        ?: throw IllegalStateException("provider returned no output stream")
      mapOf("doc_id" to DocumentsContract.getDocumentId(target))
    }
  }

  @Command
  fun safCreateDir(invoke: Invoke) {
    val args = invoke.parseArgs(SafCreateDirArgs::class.java)
    runIo(invoke, "Cannot create SAF folder") {
      val parent = DocumentsContract.buildDocumentUriUsingTree(Uri.parse(args.tree_uri), args.parent_doc_id)
      val created = DocumentsContract.createDocument(activity.contentResolver, parent, DocumentsContract.Document.MIME_TYPE_DIR, args.name)
        ?: throw IllegalStateException("provider did not create the directory")
      mapOf("doc_id" to DocumentsContract.getDocumentId(created))
    }
  }

  @Command
  fun safAppendChunk(invoke: Invoke) {
    val args = invoke.parseArgs(SafAppendChunkArgs::class.java)
    runIo(invoke, "Cannot append SAF document chunk") {
      val target = DocumentsContract.buildDocumentUriUsingTree(Uri.parse(args.tree_uri), args.doc_id)
      val bytes = Base64.decode(args.data_base64, Base64.DEFAULT)
      if (bytes.isNotEmpty()) {
        val appended = try {
          activity.contentResolver.openOutputStream(target, "wa")?.use { out ->
            out.write(bytes); out.flush(); true
          } ?: false
        } catch (_: Exception) { false }
        if (!appended) {
          val pfd = activity.contentResolver.openFileDescriptor(target, "rw")
            ?: throw IllegalStateException("provider returned no writable descriptor")
          pfd.use { fd ->
            FileOutputStream(fd.fileDescriptor).use { fos ->
              fos.channel.position(fos.channel.size())
              fos.write(bytes)
              fos.flush()
            }
          }
        }
      }
      mapOf("ok" to true)
    }
  }

  @Command
  fun safDelete(invoke: Invoke) {
    val args = invoke.parseArgs(SafDocArgs::class.java)
    runIo(invoke, "Cannot delete SAF document") {
      val docUri = DocumentsContract.buildDocumentUriUsingTree(Uri.parse(args.tree_uri), args.doc_id)
      if (!DocumentsContract.deleteDocument(activity.contentResolver, docUri)) {
        throw IllegalStateException("provider refused deletion")
      }
      mapOf("ok" to true)
    }
  }

  @Command
  fun safRename(invoke: Invoke) {
    val args = invoke.parseArgs(SafRenameArgs::class.java)
    runIo(invoke, "Cannot rename SAF document") {
      val docUri = DocumentsContract.buildDocumentUriUsingTree(Uri.parse(args.tree_uri), args.doc_id)
      val renamed = DocumentsContract.renameDocument(activity.contentResolver, docUri, args.new_name)
        ?: throw IllegalStateException("provider refused rename")
      mapOf("uri" to renamed.toString())
    }
  }

  @Command
  fun contentMeta(invoke: Invoke) {
    val uri = Uri.parse(invoke.parseArgs(SingleUriArgs::class.java).uri)
    runIo(invoke, "Cannot inspect shared URI") {
      if (uri.scheme != "content") throw IllegalStateException("only content URIs can be shared")
      mapOf("display_name" to queryDisplayName(uri))
    }
  }

  @Command
  fun contentReadChunk(invoke: Invoke) {
    val args = invoke.parseArgs(ContentReadChunkArgs::class.java)
    runIo(invoke, "Cannot read shared URI") {
      val uri = Uri.parse(args.uri)
      if (uri.scheme != "content") throw IllegalStateException("only content URIs can be shared")
      mapOf("base64" to readStreamChunk(uri, args.offset, args.length))
    }
  }

  private fun readStreamChunk(uri: Uri, rawOffset: Long, rawLength: Int): String {
    val want = rawLength.coerceIn(0, 4 * 1024 * 1024)
    val offset = rawOffset.coerceAtLeast(0L)
    if (want == 0) return ""
    val buf = ByteArray(want)
    var totalRead = 0
    val pfd = try { activity.contentResolver.openFileDescriptor(uri, "r") } catch (_: Exception) { null }
    if (pfd != null) {
      pfd.use { fd ->
        FileInputStream(fd.fileDescriptor).use { fis ->
          fis.channel.position(offset)
          while (totalRead < want) {
            val n = fis.read(buf, totalRead, want - totalRead)
            if (n <= 0) break
            totalRead += n
          }
        }
      }
    } else {
      activity.contentResolver.openInputStream(uri)?.use { stream ->
        var remaining = offset
        while (remaining > 0) {
          val skipped = stream.skip(remaining)
          if (skipped <= 0) {
            if (stream.read() < 0) break
            remaining -= 1
          } else {
            remaining -= skipped
          }
        }
        if (remaining == 0L) {
          while (totalRead < want) {
            val n = stream.read(buf, totalRead, want - totalRead)
            if (n <= 0) break
            totalRead += n
          }
        }
      } ?: throw IllegalStateException("provider returned no stream")
    }
    val slice = if (totalRead == buf.size) buf else buf.copyOf(totalRead)
    return Base64.encodeToString(slice, Base64.NO_WRAP)
  }

  private fun queryDisplayName(uri: Uri): String? =
    activity.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
      ?.use { c -> if (c.moveToFirst()) c.getString(0) else null }

  @Command
  fun openExport(invoke: Invoke) {
    val args = invoke.parseArgs(OpenExportArgs::class.java)
    try {
      val exportRoot = File(activity.cacheDir, "outgoing-shares").canonicalFile.toPath()
      val files = args.paths.map { raw ->
        val file = File(raw).canonicalFile
        if (!file.toPath().startsWith(exportRoot) || !file.isFile) {
          throw IllegalStateException("a staged file is missing or invalid")
        }
        file
      }
      if (files.isEmpty()) throw IllegalStateException("select between 1 and 32 distinct files")
      val uris = files.map { FileProvider.getUriForFile(activity, activity.packageName + ".outgoing", it) }
      val clip = ClipData.newRawUri("SSHBoss", uris.first())
      uris.drop(1).forEach { clip.addItem(ClipData.Item(it)) }
      val send = Intent(if (uris.size == 1) Intent.ACTION_SEND else Intent.ACTION_SEND_MULTIPLE).apply {
        type = args.mime
        if (uris.size == 1) putExtra(Intent.EXTRA_STREAM, uris.first())
        else putParcelableArrayListExtra(Intent.EXTRA_STREAM, ArrayList(uris))
        clipData = clip
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
      }
      activity.runOnUiThread {
        try {
          val chooser = Intent.createChooser(send, null).apply {
            clipData = clip
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
          }
          activity.startActivity(chooser)
          invoke.resolveObject(mapOf("success" to true))
        } catch (e: Exception) { invoke.reject("Cannot open share chooser: ${e.message}") }
      }
    } catch (e: Exception) { invoke.reject("Cannot prepare share: ${e.message}") }
  }

  @Command
  fun openExternalUri(invoke: Invoke) {
    val raw = invoke.parseArgs(SingleUriArgs::class.java).uri
    val uri = Uri.parse(raw)
    val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: ""
    if (scheme !in setOf("http", "https", "rdp", "vnc", "spice") || uri.host.isNullOrBlank()) {
      invoke.reject("External URI is invalid or uses an unsupported scheme")
      return
    }
    activity.runOnUiThread {
      try {
        activity.startActivity(Intent(Intent.ACTION_VIEW, uri))
        invoke.resolveObject(mapOf("opened" to true))
      } catch (e: Exception) {
        invoke.reject("No Android app can open this URI: ${e.message}")
      }
    }
  }

  @Command
  fun foregroundStart(invoke: Invoke) {
    val args = invoke.parseArgs(ForegroundArgs::class.java)
    try {
      if (Build.VERSION.SDK_INT >= 33 &&
          activity.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
          notificationPermissionAsked.compareAndSet(false, true)) {
        activity.requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 7302)
      }
      val intent = buildServiceIntent(SSHBossTransferService.ACTION_START, args)
      if (Build.VERSION.SDK_INT >= 26) ContextCompat.startForegroundService(activity, intent) else activity.startService(intent)
      invoke.resolveObject(mapOf("running" to true))
    } catch (e: Exception) { invoke.reject("Cannot start transfer service: ${e.message}") }
  }

  @Command
  fun foregroundUpdate(invoke: Invoke) {
    val args = invoke.parseArgs(ForegroundArgs::class.java)
    try {
      activity.startService(buildServiceIntent(SSHBossTransferService.ACTION_UPDATE, args))
    } catch (_: Exception) {}
    invoke.resolveObject(mapOf("success" to true))
  }

  @Command
  fun foregroundStop(invoke: Invoke) {
    try { activity.stopService(Intent(activity, SSHBossTransferService::class.java)) } catch (_: Exception) {}
    invoke.resolveObject(mapOf("running" to false))
  }

  private fun buildServiceIntent(actionName: String, args: ForegroundArgs): Intent =
    Intent(activity, SSHBossTransferService::class.java).apply {
      action = actionName
      putExtra("title", args.title)
      putExtra("subtitle", args.subtitle)
      putExtra("is_transfer", args.is_transfer)
      putExtra("progress_max", args.progress_max)
      putExtra("progress_value", args.progress_value)
      putExtra("indeterminate", args.indeterminate)
    }

  private val biometricAlias = "sshboss_biometric_password_v1"
  private val biometricAad = "SSHBoss biometric vault password v1".toByteArray(Charsets.US_ASCII)

  @Suppress("DEPRECATION")
  private fun isBiometricAvailable(): Boolean {
    if (Build.VERSION.SDK_INT < 28) return false
    if (Build.VERSION.SDK_INT >= 30) {
      val manager = activity.getSystemService(BiometricManager::class.java) ?: return false
      return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
    }
    if (Build.VERSION.SDK_INT >= 29) {
      val manager = activity.getSystemService(BiometricManager::class.java) ?: return false
      return manager.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS
    }
    val manager = activity.getSystemService(FingerprintManager::class.java) ?: return false
    return manager.isHardwareDetected && manager.hasEnrolledFingerprints()
  }

  private fun biometricKey(create: Boolean): SecretKey {
    val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val existing = (store.getEntry(biometricAlias, null) as? KeyStore.SecretKeyEntry)?.secretKey
    if (existing != null) return existing
    if (!create) throw IllegalStateException("Biometric key is unavailable; use your vault password")
    val builder = KeyGenParameterSpec.Builder(biometricAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(true)
    if (Build.VERSION.SDK_INT >= 30) {
      builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    } else {
      @Suppress("DEPRECATION")
      builder.setUserAuthenticationValidityDurationSeconds(-1)
    }
    return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
      init(builder.build())
      generateKey()
    }
  }

  @Command
  fun biometricAvailable(invoke: Invoke) {
    val ok = try { isBiometricAvailable() } catch (_: Exception) { false }
    invoke.resolveObject(mapOf("available" to ok))
  }

  @Command
  fun biometricDeleteKey(invoke: Invoke) {
    try {
      KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry(biometricAlias) }
      invoke.resolveObject(mapOf("success" to true))
    } catch (_: Exception) { invoke.reject("Could not disable biometric unlock") }
  }

  @Command
  fun biometricCipher(invoke: Invoke) {
    val args = invoke.parseArgs(BiometricCipherArgs::class.java)
    if (Build.VERSION.SDK_INT < 28 || !isBiometricAvailable()) {
      invoke.reject("Strong biometrics are unavailable; use your vault password")
      return
    }
    val finished = AtomicBoolean(false)
    val fail = { message: String -> if (finished.compareAndSet(false, true)) invoke.reject(message) }
    activity.runOnUiThread {
      try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (args.encrypting) {
          cipher.init(Cipher.ENCRYPT_MODE, biometricKey(true))
        } else {
          val iv = Base64.decode(args.iv_base64 ?: "", Base64.DEFAULT)
          if (iv.size != 12) throw IllegalStateException("Invalid IV")
          cipher.init(Cipher.DECRYPT_MODE, biometricKey(false), GCMParameterSpec(128, iv, 0, 12))
        }
        val builder = BiometricPrompt.Builder(activity)
          .setTitle(if (args.encrypting) "Enable biometric vault unlock" else "Unlock SSHBoss vault")
          .setSubtitle("Your vault password remains available as a fallback")
          .setNegativeButton("Use password", activity.mainExecutor) { _, _ ->
            fail("Biometric authentication cancelled; use your vault password")
          }
        if (Build.VERSION.SDK_INT >= 30) builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        builder.build().authenticate(
          BiometricPrompt.CryptoObject(cipher),
          CancellationSignal(),
          activity.mainExecutor,
          object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationError(code: Int, message: CharSequence) {
              fail("Biometric authentication cancelled or unavailable; use your vault password")
            }
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
              if (finished.get()) return
              val input = Base64.decode(args.payload_base64, Base64.DEFAULT)
              var output: ByteArray? = null
              try {
                val authenticated = result.cryptoObject?.cipher ?: throw IllegalStateException("Missing authenticated cipher")
                authenticated.updateAAD(biometricAad)
                val ivB64 = if (args.encrypting) {
                  val iv = authenticated.iv ?: throw IllegalStateException("Missing IV")
                  Base64.encodeToString(iv, Base64.NO_WRAP)
                } else null
                output = authenticated.doFinal(input)
                val outB64 = Base64.encodeToString(output, Base64.NO_WRAP)
                if (finished.compareAndSet(false, true)) {
                  invoke.resolveObject(mapOf("iv_base64" to ivB64, "output_base64" to outB64))
                }
              } catch (_: Exception) {
                fail("Biometric credential unavailable; use your vault password")
              } finally {
                input.fill(0)
                if (!args.encrypting) output?.fill(0)
              }
            }
          },
        )
      } catch (_: Exception) {
        fail("Biometric credential unavailable; use your vault password")
      }
    }
  }

  private val keystoreLock = Any()
  private val keystoreAlias = "sshboss_master_key_v1"
  private val keystoreAad = "SSHBKST1".toByteArray(Charsets.US_ASCII)

  private fun getOrCreateKeystoreKey(): SecretKey = synchronized(keystoreLock) {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val existing = (ks.getEntry(keystoreAlias, null) as? KeyStore.SecretKeyEntry)?.secretKey
    if (existing != null) return existing
    val spec = KeyGenParameterSpec.Builder(keystoreAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .build()
    KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run { init(spec); generateKey() }
  }

  @Command
  fun keystoreEncrypt(invoke: Invoke) {
    val args = invoke.parseArgs(KeystoreBlobArgs::class.java)
    runIo(invoke, "Cannot wrap vault key in Android Keystore") {
      val plaintext = Base64.decode(args.data_base64, Base64.DEFAULT)
      try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKeystoreKey())
        cipher.updateAAD(keystoreAad)
        val iv = cipher.iv ?: throw IllegalStateException("Android Keystore cipher omitted IV")
        val ct = cipher.doFinal(plaintext)
        mapOf("iv_base64" to Base64.encodeToString(iv, Base64.NO_WRAP), "ct_base64" to Base64.encodeToString(ct, Base64.NO_WRAP))
      } finally { plaintext.fill(0) }
    }
  }

  @Command
  fun keystoreDecrypt(invoke: Invoke) {
    val args = invoke.parseArgs(KeystoreDecryptArgs::class.java)
    runIo(invoke, "Cannot unwrap vault key from Android Keystore") {
      val iv = Base64.decode(args.iv_base64, Base64.DEFAULT)
      val ct = Base64.decode(args.ct_base64, Base64.DEFAULT)
      val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
      val secret = (ks.getEntry(keystoreAlias, null) as? KeyStore.SecretKeyEntry)?.secretKey
        ?: throw IllegalStateException("Android Keystore master key entry is missing")
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, iv, 0, iv.size))
      cipher.updateAAD(keystoreAad)
      val pt = cipher.doFinal(ct)
      try { mapOf("base64" to Base64.encodeToString(pt, Base64.NO_WRAP)) }
      finally { pt.fill(0) }
    }
  }

  @Command
  fun readClipboard(invoke: Invoke) {
    activity.runOnUiThread {
      try {
        val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clip = cm?.primaryClip
        val text = if (clip != null && clip.itemCount > 0) clip.getItemAt(0)?.coerceToText(activity)?.toString() ?: "" else ""
        invoke.resolveObject(mapOf("text" to text))
      } catch (e: Exception) { invoke.reject("Cannot read clipboard: ${e.message}") }
    }
  }

  @Command
  fun writeClipboard(invoke: Invoke) {
    val args = invoke.parseArgs(ClipboardTextArgs::class.java)
    activity.runOnUiThread {
      try {
        val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
          ?: throw IllegalStateException("ClipboardManager unavailable")
        cm.setPrimaryClip(ClipData.newPlainText("SSHBoss", args.text))
        invoke.resolveObject(mapOf("success" to true))
      } catch (e: Exception) { invoke.reject("Cannot write clipboard: ${e.message}") }
    }
  }
}

class SSHBossTransferService : Service() {
  private val channelId = "sshboss-transfers"
  private var foreground = false
  override fun onCreate() { super.onCreate(); createChannel() }
  override fun onBind(intent: Intent?): IBinder? = null
  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    when (intent?.action) {
      ACTION_START -> {
        startServiceForeground(renderNotification(intent))
      }
      ACTION_UPDATE -> {
        val n = renderNotification(intent)
        if (!foreground) startServiceForeground(n)
        else (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).notify(NOTIFICATION_ID, n)
      }
      ACTION_STOP -> { foreground = false; stopForeground(STOP_FOREGROUND_REMOVE); stopSelf() }
    }
    return START_NOT_STICKY
  }
  override fun onTimeout(startId: Int) { foreground = false; stopForeground(STOP_FOREGROUND_REMOVE); stopSelf(startId) }
  override fun onDestroy() { foreground = false; super.onDestroy() }
  private fun startServiceForeground(notification: Notification) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
    } else {
      startForeground(NOTIFICATION_ID, notification)
    }
    foreground = true
  }
  private fun createChannel() {
    if (Build.VERSION.SDK_INT >= 26) {
      (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
        .createNotificationChannel(NotificationChannel(channelId, "Background sessions & transfers", NotificationManager.IMPORTANCE_LOW))
    }
  }
  private fun renderNotification(intent: Intent): Notification {
    val title = intent.getStringExtra("title") ?: "SSHBoss transfers"
    val subtitle = intent.getStringExtra("subtitle") ?: "Active session kept connected in background"
    val isTransfer = intent.getBooleanExtra("is_transfer", true)
    val progressMax = intent.getIntExtra("progress_max", 0)
    val progressVal = intent.getIntExtra("progress_value", 0)
    val indeterminate = intent.getBooleanExtra("indeterminate", false)
    val builder = NotificationCompat.Builder(this, channelId)
      .setSmallIcon(if (isTransfer) android.R.drawable.stat_sys_upload else android.R.drawable.stat_notify_sync_noanim)
      .setContentTitle(title)
      .setContentText(subtitle)
      .setCategory(NotificationCompat.CATEGORY_SERVICE)
      .setOngoing(true)
      .setOnlyAlertOnce(true)
    packageManager.getLaunchIntentForPackage(packageName)?.let { launchIntent ->
      launchIntent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
      val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or
        (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0)
      builder.setContentIntent(PendingIntent.getActivity(this, 0, launchIntent, pendingFlags))
    }
    if (progressMax > 0 || indeterminate) builder.setProgress(progressMax, progressVal, indeterminate)
    return builder.build()
  }
  companion object {
    const val ACTION_START = "com.fairuniversal.sshboss.TRANSFER_START"
    const val ACTION_UPDATE = "com.fairuniversal.sshboss.TRANSFER_UPDATE"
    const val ACTION_STOP = "com.fairuniversal.sshboss.TRANSFER_STOP"
    const val NOTIFICATION_ID = 7301
  }
}
