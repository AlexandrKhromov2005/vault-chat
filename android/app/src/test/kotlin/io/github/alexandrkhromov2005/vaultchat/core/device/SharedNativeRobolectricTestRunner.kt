package io.github.alexandrkhromov2005.vaultchat.core.device

import org.junit.runners.model.FrameworkMethod
import org.robolectric.RobolectricTestRunner
import org.robolectric.internal.bytecode.InstrumentationConfiguration

/**
 * UniFFI stores callback vtables process-wide in the host Rust library. Different
 * Robolectric sandboxes must not each initialize their own handle registry for
 * those same vtables. Share the generated bindings and JNA with the parent JVM;
 * Android storage and application code still run in the real Robolectric sandbox.
 */
class SharedNativeRobolectricTestRunner(testClass: Class<*>) : RobolectricTestRunner(testClass) {
    override fun createClassLoaderConfig(method: FrameworkMethod): InstrumentationConfiguration =
        InstrumentationConfiguration.Builder(super.createClassLoaderConfig(method))
            .doNotAcquirePackage("uniffi.vault_e2ee")
            .doNotAcquirePackage("com.sun.jna")
            .build()
}
