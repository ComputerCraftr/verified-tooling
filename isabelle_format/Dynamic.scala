// SPDX-License-Identifier: BSD-3-Clause
import isabelle.*
import java.nio.file.{Files, Paths}
import scala.jdk.CollectionConverters.*
import scala.language.unsafeNulls

object Dynamic_Equivalence {
  private def roots(path: String): List[Sessions.Entry] =
    Sessions.parse_root(Path.explode(path)).map {
      case c: Sessions.Chapter_Def => c.copy(pos = Position.none)
      case c: Sessions.Chapter_Entry => c
      case s: Sessions.Session_Entry => s.copy(
        pos = Position.none,
        theories = s.theories.map { case (opts, entries) =>
          (opts, entries.map { case ((name, _), global) => ((name, Position.none), global) })
        },
        document_theories = s.document_theories.map { case (name, _) => (name, Position.none) })
      case _ => error("unsupported ROOT entry")
    }

  private def spans(syntax: Outer_Syntax, text: String): List[(String, Option[String], List[(String, String)])] = {
    val parsed = syntax.parse_spans(text)
    if (parsed.flatMap(_.content).exists(_.is_error)) error("invalid theory token")
    parsed.map { span =>
      val kind = span.kind match {
        case command: Command_Span.Command_Span => ("command:" + command.name, command.keyword_kind)
        case Command_Span.Ignored_Span => ("ignored", None)
        case Command_Span.Malformed_Span => error("unresolved command span")
        case other => (other.toString, other.keyword_kind)
      }
      (kind._1, kind._2, span.content.filterNot(_.is_space).map(t => (t.kind.toString, t.source)))
    }.filterNot(_._3.isEmpty)
  }

  private def theories(root: String, session: String): Map[String, List[(String, Option[String], List[(String, String)])]] = {
    val selection = Sessions.load_structure(Options.init(), dirs = List(Path.explode(root)))
      .selection(Sessions.Selection(sessions = List(session)))
    val info = selection(session)
    val parent = info.parent.getOrElse(error("session parent required"))
    val bases = Sessions.deps(selection).check_errors
    val background = Sessions.Background(base = bases(parent), sessions_structure = selection)
    val resources = new Resources(background, background, Logger.none)
    val deps = resources.build_dependencies(info).check_errors
    val names = deps.theories.filter(n => selection.theory_qualifier(n) == session)
    if (names.isEmpty || names.map(_.theory).distinct.size != names.size) error("empty or duplicate theory set")
    val rootDir = Paths.get(root).toRealPath()
    val walk = Files.walk(rootDir)
    val expected = try walk.iterator().asScala.map { p =>
      if (Files.isSymbolicLink(p)) error("symlink in theory tree: " + p)
      p
    }.filter(p => p.toString.endsWith(".thy")).map { p =>
      if (!Files.isRegularFile(p)) error("unsafe theory: " + p)
      p.toRealPath()
    }.toSet finally walk.close()
    val resolved = names.map(_.path.file.toPath.toRealPath()).toSet
    if (resolved != expected) error("unresolved or extraneous theories in session directory")
    names.map { name =>
      val file = name.path.file.toPath
      if (!Files.isRegularFile(file) || Files.isSymbolicLink(file)) error("missing/unsafe theory: " + file)
      val text = Files.readString(file)
      (name.theory, spans(deps.get_syntax(name), text))
    }.toMap
  }

  def main(args: Array[String]): Unit = {
    if (args.length != 3 && args.length != 4) error("usage: Dynamic.scala OLD_DIR NEW_DIR SESSION [EXPECTED_COMMAND]")
    val oldRoot = Paths.get(args(0)); val newRoot = Paths.get(args(1))
    if (roots(oldRoot.resolve("ROOT").toString) != roots(newRoot.resolve("ROOT").toString))
      error("ROOT structure changed")
    val oldRoots = oldRoot.resolve("ROOTS"); val newRoots = newRoot.resolve("ROOTS")
    if (Files.exists(oldRoots) != Files.exists(newRoots)) error("ROOTS presence changed")
    if (Files.exists(oldRoots) && Sessions.parse_roots(Path.explode(oldRoots.toString)) !=
        Sessions.parse_roots(Path.explode(newRoots.toString))) error("ROOTS structure changed")
    val oldTheory = theories(args(0), args(2)); val newTheory = theories(args(1), args(2))
    if (args.length == 4 && !oldTheory.valuesIterator.flatten.exists(_._1 == "command:" + args(3)))
      error("expected imported command was not recognized")
    if (oldTheory.keySet != newTheory.keySet) error("resolved theory set changed")
    for ((name, value) <- oldTheory) if (value != newTheory(name)) error("theory tokens/spans changed: " + name)
    println("Matched " + oldTheory.size + " dynamically resolved theories and ROOT structure")
  }
}
