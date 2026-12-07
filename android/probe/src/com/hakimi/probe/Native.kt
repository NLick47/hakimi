package com.hakimi.probe

/**
 * JNI surface of the shared Rust core. The static native method names are
 * resolved against this class, so keep the package and class name stable when
 * the UI changes.
 */
object Native {
    init {
        System.loadLibrary("hakimi_android")
    }

    @JvmStatic external fun init(dataDir: String): Boolean

    @JvmStatic external fun startProxy(): Boolean

    @JvmStatic external fun stopProxy()

    // ---- TUN transparent forwarding (no CA required) ----
    @JvmStatic external fun startTun(fd: Int): Boolean

    @JvmStatic external fun stopTun()

    @JvmStatic external fun isTunRunning(): Boolean

    /** Lock-free core listener health, safe to call from the main thread. */
    @JvmStatic external fun isProxyRunning(): Boolean

    @JvmStatic external fun shutdown()

    @JvmStatic external fun status(): String

    /** Core version baked into the native library, available before startup. */
    @JvmStatic external fun version(): String

    @JvmStatic external fun config(): String

    @JvmStatic external fun defaultCatalogUrls(): String

    /** The shipped `pixiv` image relay rule as JSON. */
    @JvmStatic external fun defaultImageRelay(): String

    @JvmStatic external fun applyConfig(json: String): Boolean

    @JvmStatic external fun setGroupEnabled(id: String, enabled: Boolean): Boolean

    @JvmStatic external fun upsertGroup(json: String): Boolean

    @JvmStatic external fun removeGroup(id: String): Boolean

    // ---- 手动 IP ----
    @JvmStatic external fun userIps(): String

    @JvmStatic external fun maxUserIpsPerHost(): Int

    @JvmStatic external fun normalizeUserIpHost(raw: String): String

    @JvmStatic external fun parseUserIpTokens(text: String): String

    @JvmStatic external fun upsertUserIp(json: String): Boolean

    @JvmStatic external fun removeUserIp(host: String): Boolean

    @JvmStatic external fun importUserIps(text: String): String

    @JvmStatic external fun previewUserIps(text: String, replace: Boolean): String

    @JvmStatic external fun applyUserIps(json: String): String

    @JvmStatic external fun probeUserIp(host: String, ip: String): String

    @JvmStatic external fun exportSites(ids: String, network: Boolean): String

    @JvmStatic external fun importSites(raw: String): String

    @JvmStatic external fun probeSweep(): Boolean

    @JvmStatic external fun refreshCatalogs(force: Boolean): String

    @JvmStatic external fun exportDiagnostics(): String

    @JvmStatic external fun caPem(): String

    @JvmStatic external fun logPath(): String

    @JvmStatic external fun setCaTrusted(trusted: Boolean)

    @JvmStatic external fun lastError(): String

    @JvmStatic external fun diagnose(domain: String): String
}
