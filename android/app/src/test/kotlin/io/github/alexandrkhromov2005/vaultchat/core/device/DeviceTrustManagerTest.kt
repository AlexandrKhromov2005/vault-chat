package io.github.alexandrkhromov2005.vaultchat.core.device

import org.junit.Assert.fail
import org.junit.Test

class DeviceTrustManagerTest {
    @Test
    fun protectedDeviceTrustManagerIsAvailable() {
        try {
            Class.forName("io.github.alexandrkhromov2005.vaultchat.core.device.DeviceTrustManager")
        } catch (error: ClassNotFoundException) {
            fail("Android protected DeviceTrust orchestration is missing")
        }
    }
}
