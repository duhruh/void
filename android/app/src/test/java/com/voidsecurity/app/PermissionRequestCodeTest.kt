package com.voidsecurity.app

import android.Manifest
import android.app.Application
import androidx.activity.result.contract.ActivityResultContracts
import androidx.fragment.app.FragmentActivity
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class PermissionRequestCodeTest {

    @Test
    fun fragmentActivitySupportsActivityResultPermissionRequestCodesAbove16Bits() {
        val controller = Robolectric.buildActivity(FragmentActivity::class.java).create()
        val activity = controller.get()
        val launcher = activity.registerForActivityResult(ActivityResultContracts.RequestPermission()) { }
        controller.start().resume()
        // Before upgrading androidx.fragment past 1.2.5, ActivityResultRegistry request codes (>= 0x10000)
        // threw IllegalArgumentException("Can only use lower 16 bits for requestCode").
        launcher.launch(Manifest.permission.CAMERA)
        assertTrue(true)
    }
}
