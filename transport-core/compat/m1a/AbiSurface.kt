import java.lang.reflect.Modifier
import java.util.jar.JarFile
import kotlin.reflect.KCallable
import kotlin.reflect.KVisibility
import kotlin.reflect.full.declaredMembers

fun main(args: Array<String>) {
  val source = "com/betterhv/transport/core/"
  val list = JarFile(args.single()).use { jar ->
    jar.entries().asSequence().map { it.name }.filter { it.startsWith(source) && it.endsWith(".class") }
      .map { it.removeSuffix(".class").replace('/', '.') }.sorted().toList()
  }
  for (name in list) {
    val type = Class.forName(name, false, Thread.currentThread().contextClassLoader)
    if (!visible(type.modifiers) || type.isSynthetic || type.isAnonymousClass || type.isLocalClass ||
      type.enclosingMethod != null
    ) continue
    val ancestry = listOfNotNull(type.genericSuperclass) + type.genericInterfaces
    val typeNames = type.typeParameters.joinToString { parameter ->
      parameter.name + ":" + parameter.bounds.joinToString { it.typeName }
    }
    println("class $name ${type.modifiers} ${ancestry.joinToString { it.typeName }} <$typeNames>")
    type.declaredConstructors.filter { visible(it.modifiers) }.forEach {
      println("ctor ${it.toGenericString()} synthetic=${it.isSynthetic}")
    }
    type.declaredMethods.filter { visible(it.modifiers) }.forEach {
      println("method ${it.toGenericString()} default=${it.isDefault} bridge=${it.isBridge} synthetic=${it.isSynthetic}")
    }
    type.declaredFields.filter { visible(it.modifiers) }.forEach {
      val constant = Modifier.isStatic(it.modifiers) && Modifier.isFinal(it.modifiers) &&
        (it.type.isPrimitive || it.type == String::class.java)
      println("field ${it.toGenericString()}${if (constant) " value=${it.get(null)}" else ""}")
    }
    val metadata = type.getAnnotation(Metadata::class.java) ?: continue
    println("metadata $name ${metadata.kind} ${metadata.metadataVersion.joinToString(".")}")
    if (metadata.kind != 1) continue
    val kotlinType = type.kotlin
    if (!visibleKotlin(kotlinType.visibility)) continue
    println("kotlin class $name ${kotlinType.visibility} data=${kotlinType.isData} value=${kotlinType.isValue}")
    (kotlinType.constructors + kotlinType.declaredMembers).filter { visibleKotlin(it.visibility) }
      .forEach { kotlinMember(name, it) }
  }
}

private fun kotlinMember(owner: String, member: KCallable<*>) {
  val parameters = member.parameters.joinToString { parameter ->
    "${parameter.kind}:${parameter.name}:${parameter.type}:${parameter.isOptional}:${parameter.isVararg}"
  }
  val generics = member.typeParameters.joinToString { parameter ->
    "${parameter.name}:${parameter.variance}:${parameter.isReified}:${parameter.upperBounds}"
  }
  println("kotlin $owner ${member.name} ${member.visibility} <$generics> ($parameters) : " +
    "${member.returnType} suspend=${member.isSuspend}")
}

private fun visible(flags: Int): Boolean = Modifier.isPublic(flags) || Modifier.isProtected(flags)
private fun visibleKotlin(visibility: KVisibility?): Boolean =
  visibility == KVisibility.PUBLIC || visibility == KVisibility.PROTECTED
