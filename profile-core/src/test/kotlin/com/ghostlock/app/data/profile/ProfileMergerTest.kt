package com.ghostlock.app.data.profile

import com.ghostlock.app.data.asValueMap
import com.ghostlock.app.data.valueMapOf
import org.junit.Assert.assertEquals
import org.junit.Test

class ProfileMergerTest {
    @Test
    fun `sparse route group is filled field-wise from the preset`() {
        val profile = valueMapOf(
            "execution" to valueMapOf(
                "routes" to valueMapOf(
                    "select_stack" to valueMapOf("enter_delay_us" to 1L),
                ),
            ),
        )
        val preset = valueMapOf("enter_delay_us" to 50000L, "timeout_us" to 200000L)
        ProfileMerger.fillRouteExecutionDefaults(profile, mapOf("select_stack" to preset))

        val group = profile["execution"].asValueMap()!!["routes"].asValueMap()!!
            .get("select_stack").asValueMap()!!
        assertEquals(1L, group["enter_delay_us"])   // explicit value preserved
        assertEquals(200000L, group["timeout_us"])  // missing field filled from preset
    }

    @Test
    fun `resolving a profile does not mutate shared execution presets`() {
        val tuning = valueMapOf("heap" to valueMapOf("prepare_max_attempts" to 4L))
        val first = ProfileMerger.resolveMerged(
            deviceRelease = "arm32",
            builtin = valueMapOf(
                "kernel_major" to 5L,
                "execution" to valueMapOf("heap" to valueMapOf("prepare_max_attempts" to 64L)),
            ),
            imported = null,
            overrides = null,
            tuningExecution = tuning,
            pair = CpuPairView(0, 2),
            routePresets = emptyMap(),
        )
        val second = ProfileMerger.resolveMerged(
            deviceRelease = "legacy",
            builtin = valueMapOf("kernel_major" to 5L),
            imported = null,
            overrides = null,
            tuningExecution = tuning,
            pair = CpuPairView(0, 1),
            routePresets = emptyMap(),
        )
        val firstHeap = first["execution"].asValueMap()!!["heap"].asValueMap()!!
        val secondHeap = second["execution"].asValueMap()!!["heap"].asValueMap()!!
        val sharedHeap = tuning["heap"].asValueMap()!!
        assertEquals(64L, firstHeap["prepare_max_attempts"])
        assertEquals(4L, secondHeap["prepare_max_attempts"])
        assertEquals(4L, sharedHeap["prepare_max_attempts"])
    }

    @Test
    fun `route preset assignment does not alias the shared preset`() {
        val profile = valueMapOf("execution" to valueMapOf())
        val preset = valueMapOf("enter_delay_us" to 50000L)
        ProfileMerger.fillRouteExecutionDefaults(profile, mapOf("select_stack" to preset))
        val group = profile["execution"].asValueMap()!!["routes"].asValueMap()!!
            .get("select_stack").asValueMap()!!
        group["enter_delay_us"] = 1L
        assertEquals(50000L, preset["enter_delay_us"])
    }

    @Test
    fun `cpu pair outranks an imported selected_cpus`() {
        val imported = valueMapOf(
            "execution" to valueMapOf(
                "selected_cpus" to valueMapOf("main" to 7L, "consumer" to 8L),
            ),
        )
        val builtin = valueMapOf(
            "release" to "r",
            "kernel_major" to 6L,
            "execution" to valueMapOf(),
        )
        val resolved = ProfileMerger.resolveMerged(
            deviceRelease = "r",
            builtin = builtin,
            imported = imported,
            overrides = null,
            tuningExecution = null,
            pair = CpuPairView(3, 4),
            routePresets = emptyMap(),
        )
        val selected = resolved["execution"].asValueMap()!!["selected_cpus"].asValueMap()!!
        assertEquals(3L, selected["main"])
        assertEquals(4L, selected["consumer"])
    }
}
