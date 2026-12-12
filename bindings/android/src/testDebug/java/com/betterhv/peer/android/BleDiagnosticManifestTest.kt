package com.betterhv.peer.android

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class BleDiagnosticManifestTest {
  private val androidNamespace = "http://schemas.android.com/apk/res/android"
  private val activity = ".BleEchoDiagnosticActivity"

  @Test fun androidRejectsCallersWithoutDumpBeforeDeliveringAnIntent() {
    val debug = manifest("debug")
    val diagnostic = components(debug, "activity").single { it.android("name") == activity }
    assertEquals("android.permission.DUMP", diagnostic.android("permission"))
    assertTrue(components(debug, "activity-alias").none { it.android("targetActivity").endsWith(activity) })
  }

  @Test fun authorizedShellCanTargetTheDebugComponentAndMainDoesNotExposeIt() {
    val diagnostic = components(manifest("debug"), "activity").single { it.android("name") == activity }
    assertEquals("true", diagnostic.android("exported"))
    val main = manifest("main")
    assertTrue(components(main, "activity").none { it.android("name").endsWith(activity) })
    assertTrue(components(main, "activity-alias").none { it.android("targetActivity").endsWith(activity) })
  }

  private fun manifest(sourceSet: String): Element {
    val files = File("wifi-direct-demo/src/$sourceSet/AndroidManifest.xml")
    return DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
      .newDocumentBuilder().parse(files).documentElement
  }

  private fun components(manifest: Element, tag: String): List<Element> {
    val nodes = manifest.getElementsByTagName(tag)
    return List(nodes.length) { nodes.item(it) as Element }
  }

  private fun Element.android(attribute: String): String = getAttributeNS(androidNamespace, attribute)
}
