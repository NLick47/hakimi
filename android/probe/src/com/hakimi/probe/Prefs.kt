package com.hakimi.probe

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.provider.Settings
import java.util.UUID

/** Persistent control state shared by the UI and both foreground services. */
object Prefs {
    const val MODE_PROXY = "proxy"
    const val MODE_VPN = "vpn"
    const val MODE_TUN = "tun"

    const val VPN_MIN_SDK = Build.VERSION_CODES.Q
    const val TUN_MIN_SDK = Build.VERSION_CODES.O

    const val SCOPE_ALL = "all"
    const val SCOPE_EXCLUDE = "exclude"
    const val SCOPE_ONLY = "only"

    private const val FILE = "hakimi"
    private const val DESIRED = "desired_running"
    private const val GUIDE_VERSION = "guide_version"
    private const val GUIDE_CURRENT = 3
    private const val MODE = "run_mode"
    private const val SCOPE = "vpn_scope"
    private const val EXCLUDED_APPS = "vpn_excluded_apps"
    private const val ALLOWED_APPS = "vpn_allowed_apps"
    private const val CA_EXPORT_NAME = "ca_export_name"
    private const val AWAITING_CA_INSTALL = "awaiting_ca_install"
    private const val UPDATE_CHECKED_AT = "update_checked_at"
    private const val UPDATE_LATEST = "update_latest"
    private const val UPDATE_NOTIFIED = "update_notified"

    fun get(context: Context): SharedPreferences =
        context.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    fun desired(context: Context): Boolean = get(context).getBoolean(DESIRED, false)

    fun guideDone(context: Context): Boolean =
        get(context).getInt(GUIDE_VERSION, 0) >= GUIDE_CURRENT

    fun setGuideDone(context: Context, done: Boolean) {
        val edit = get(context).edit()
        if (done) edit.putInt(GUIDE_VERSION, GUIDE_CURRENT) else edit.remove(GUIDE_VERSION)
        edit.commit()
    }

    /** Control flags are written synchronously: a sticky restart may read them immediately. */
    fun setDesired(context: Context, desired: Boolean) {
        get(context).edit().putBoolean(DESIRED, desired).commit()
    }

    fun vpnSupported(): Boolean = Build.VERSION.SDK_INT >= VPN_MIN_SDK

    fun tunSupported(): Boolean = Build.VERSION.SDK_INT >= TUN_MIN_SDK

    fun mode(context: Context): String {
        val saved = get(context).getString(MODE, null)
            ?: return if (vpnSupported()) {
                MODE_VPN
            } else {
                MODE_PROXY
            }
        return when (saved) {
            MODE_VPN -> MODE_VPN
            MODE_TUN -> MODE_TUN
            else -> MODE_PROXY
        }
    }

    fun setMode(context: Context, mode: String) {
        val valid = when (mode) {
            MODE_VPN -> MODE_VPN
            MODE_TUN -> MODE_TUN
            else -> MODE_PROXY
        }
        get(context).edit().putString(MODE, valid).commit()
    }

    /** Packages whose traffic bypasses the VPN entirely. Empty means none. */
    fun excludedApps(context: Context): Set<String> =
        get(context).getStringSet(EXCLUDED_APPS, null)?.toSet() ?: emptySet()

    fun setExcludedApps(context: Context, packages: Set<String>) {
        get(context).edit().putStringSet(EXCLUDED_APPS, packages.toSet()).commit()
    }

    /**
     * Which apps the VPN captures. An install that never touched the scope
     * keeps its exclusion list, so the stored value only overrides the legacy
     * inference once the user actually picks a scope.
     */
    fun scope(context: Context): String {
        val saved = get(context).getString(SCOPE, null)
        if (saved == SCOPE_ONLY) return SCOPE_ONLY
        return SCOPE_ALL
    }

    fun setScope(context: Context, scope: String) {
        get(context).edit().putString(SCOPE, scope).commit()
    }

    /** The allowlist used when the scope is [SCOPE_ONLY]; empty means none. */
    fun allowedApps(context: Context): Set<String> =
        get(context).getStringSet(ALLOWED_APPS, null)?.toSet() ?: emptySet()

    fun setAllowedApps(context: Context, packages: Set<String>) {
        get(context).edit().putStringSet(ALLOWED_APPS, packages.toSet()).commit()
    }

    /** Turns a legacy exclusion list into the equivalent allowlist once. */
    fun migrateScope(context: Context) {
        if (get(context).getString(SCOPE, null) != SCOPE_EXCLUDE) return
        val excluded = excludedApps(context)
        val allowed = InstalledApps.launchable(context)
            .map { it.packageName }
            .filterNot { it in excluded }
            .toSet()
        setAllowedApps(context, allowed)
        setScope(context, SCOPE_ONLY)
        get(context).edit().remove(EXCLUDED_APPS).apply()
    }

    /**
     * First run starts narrow: capturing every app breaks anything that does not
     * read the system proxy. An install that already keeps an exclusion list has
     * made its own choice and keeps it.
     */
    fun seedScope(context: Context) {
        migrateScope(context)
        if (get(context).contains(SCOPE)) return
        setScope(context, SCOPE_ALL)
    }

    /** Last CA file this device exported, used to keep the install sheet honest. */
    fun caExportName(context: Context): String =
        get(context).getString(CA_EXPORT_NAME, "") ?: ""

    fun setCaExportName(context: Context, name: String) {
        get(context).edit().putString(CA_EXPORT_NAME, name).commit()
    }

    /** True while the user is away in the system certificate installer. */
    fun awaitingCaInstall(context: Context): Boolean =
        get(context).getBoolean(AWAITING_CA_INSTALL, false)

    fun setAwaitingCaInstall(context: Context, awaiting: Boolean) {
        get(context).edit().putBoolean(AWAITING_CA_INSTALL, awaiting).commit()
    }

    /** When the last update check finished (successful or not); 0 means never. */
    fun updateCheckedAt(context: Context): Long =
        get(context).getLong(UPDATE_CHECKED_AT, 0L)

    fun setUpdateCheckedAt(context: Context, at: Long) {
        get(context).edit().putLong(UPDATE_CHECKED_AT, at).apply()
    }

    /** Latest version known to be newer than this install; empty when up to date. */
    fun updateLatest(context: Context): String =
        get(context).getString(UPDATE_LATEST, "") ?: ""

    fun setUpdateLatest(context: Context, version: String) {
        get(context).edit().putString(UPDATE_LATEST, version).apply()
    }

    /** Last version the automatic check already announced, so it only toasts once. */
    fun updateNotified(context: Context): String =
        get(context).getString(UPDATE_NOTIFIED, "") ?: ""

    fun setUpdateNotified(context: Context, version: String) {
        get(context).edit().putString(UPDATE_NOTIFIED, version).apply()
    }

    fun systemAlwaysOn(context: Context): Boolean = runCatching {
        Settings.Secure.getString(context.contentResolver, "always_on_vpn_app") == context.packageName
    }.getOrDefault(false)

    fun token(): String = UUID.randomUUID().toString()
}
